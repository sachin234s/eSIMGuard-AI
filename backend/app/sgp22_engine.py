"""GSMA SGP.22 ES2+ / ES9+ / ES10b orchestration pipeline combining deterministic + AI gates."""

from __future__ import annotations

import uuid
from typing import Any

from .ai_analyzer import analyze_with_ai
from .config import get_settings
from .crypto_engine import crypto_authority
from .schemas import (
    DecisionType,
    DeterministicCheckResult,
    ProtocolStepResult,
    ProvisioningEvaluationRequest,
    ProvisioningEvaluationResponse,
)
from .security import detect_prompt_injection
from .tca_parser import compute_tca_diff, lint_tca_profile


# In-memory session & replay stores for hackathon demo & copilot follow-up questions
SESSION_STORE: dict[str, dict[str, Any]] = {}
SEEN_TRANSACTIONS: set[str] = set()


def _run_sgp22_deterministic_checks(
    req: ProvisioningEvaluationRequest,
    crypto_attestation: dict[str, Any],
) -> list[DeterministicCheckResult]:
    checks: list[DeterministicCheckResult] = []

    pki_ok = bool(crypto_attestation["dp_pki_verified"] and crypto_attestation["euicc_pki_verified"])
    checks.append(
        DeterministicCheckResult(
            rule_id="SGP22-PKI-001",
            severity="CRITICAL",
            category="CRYPTO_SGP22",
            passed=pki_ok,
            message=(
                "GSMA CI -> SM-DP+ & eUICC ECDSA P-256 mutual challenge-response verified."
                if pki_ok
                else "eUICC CI certificate chain or euiccSignature1 verification FAILED."
            ),
            affected_pe_ids=[],
        )
    )

    vel_ok = req.es9_telemetry.euicc_swaps_last_48h < 2 and req.es9_telemetry.confirmation_code_failures < 3
    checks.append(
        DeterministicCheckResult(
            rule_id="SGP22-VEL-002",
            severity="HIGH",
            category="TELECOM_POLICY",
            passed=vel_ok,
            message=(
                "EID swap velocity and confirmation-code retry counters within safe bounds."
                if vel_ok
                else (
                    f"Abnormal EID activity: swaps_48h={req.es9_telemetry.euicc_swaps_last_48h}, "
                    f"cc_failures={req.es9_telemetry.confirmation_code_failures}."
                )
            ),
            affected_pe_ids=[],
        )
    )

    # Guardrail 1: Active prompt-injection & XML delimiter breakout detection
    untrusted_fields: dict[str, str] = {
        "session_notes": req.es9_telemetry.session_notes,
        "lpa_user_agent": req.es9_telemetry.lpa_user_agent,
        "scenario_name": req.scenario_name,
    }
    for pe in req.tca_profile.elements:
        for fk in ("applet_name", "ef_name"):
            if fk in pe.fields:
                untrusted_fields[f"{pe.pe_id}.{fk}"] = str(pe.fields[fk])

    inj_hits = detect_prompt_injection(untrusted_fields)
    checks.append(
        DeterministicCheckResult(
            rule_id="SGP22-INJ-003",
            severity="CRITICAL",
            category="TELECOM_POLICY",
            passed=len(inj_hits) == 0,
            message=(
                "No adversarial prompt-injection or delimiter-breakout patterns detected in telemetry."
                if not inj_hits
                else f"Adversarial prompt-injection attempt detected ({', '.join(inj_hits)})."
            ),
            affected_pe_ids=[],
        )
    )

    # Guardrail 3: Cross-interface EID/ICCID binding, TTL freshness, and tx replay check
    tx_id = str(crypto_attestation.get("transaction_id", ""))
    tx_fresh = bool(tx_id) and tx_id not in SEEN_TRANSACTIONS
    if tx_id:
        SEEN_TRANSACTIONS.add(tx_id)
    binding_ok = (
        req.es2_order.eid == req.es9_telemetry.eid
        and req.es2_order.iccid == req.tca_profile.iccid
        and req.es2_order.activation_code_ttl_sec > 0
        and tx_fresh
    )
    checks.append(
        DeterministicCheckResult(
            rule_id="SGP22-BIND-004",
            severity="CRITICAL",
            category="CRYPTO_SGP22",
            passed=binding_ok,
            message=(
                "ES2+ order EID/ICCID, activation TTL, and ES9+ transaction freshness verified."
                if binding_ok
                else "Cross-interface EID/ICCID mismatch, expired activation TTL, or replayed transaction_id."
            ),
            affected_pe_ids=[],
        )
    )

    return checks


def evaluate_provisioning_session(req: ProvisioningEvaluationRequest) -> ProvisioningEvaluationResponse:
    """Execute end-to-end SM-DP+ provisioning firewall + AI gate + DPI trust minting."""
    settings = get_settings()
    session_id = f"SESS-{uuid.uuid4().hex[:10].upper()}"

    # 1. Real ECDSA P-256 SGP.22 Mutual Authentication
    crypto_attestation = crypto_authority.perform_sgp22_mutual_auth(
        eid=req.es9_telemetry.eid,
        ci_pki_valid=req.es9_telemetry.euicc_ci_pki_valid,
    )

    # 2. Deterministic Checks (SGP.22 + TCA v3.1)
    tca_diffs = compute_tca_diff(req.tca_profile, req.baseline_profile)
    det_checks = _run_sgp22_deterministic_checks(req, crypto_attestation) + lint_tca_profile(
        req.tca_profile,
        req.baseline_profile,
    )

    det_score = 0
    hard_critical_fail = False
    for chk in det_checks:
        if not chk.passed:
            if chk.severity == "CRITICAL":
                det_score += 45
                hard_critical_fail = True
            elif chk.severity == "HIGH":
                det_score += 28
            elif chk.severity == "MEDIUM":
                det_score += 15
            else:
                det_score += 8
    det_score = min(100, det_score)

    # 3. AI Semantic Risk Reasoning (Gemini 4 Hydrogen or fallback)
    ai_verdict, interaction_id, ai_latency_ms = analyze_with_ai(
        req,
        det_checks,
        tca_diffs,
        crypto_attestation,
    )

    # 4. Defense-in-Depth Fusion: deterministic hard failures ALWAYS enforce at least QUARANTINE
    composite_score = max(det_score, round(0.45 * det_score + 0.55 * ai_verdict.ai_risk_score))
    if hard_critical_fail or composite_score >= settings.esimguard_quarantine_threshold or ai_verdict.verdict == "QUARANTINE":
        final_decision: DecisionType = "QUARANTINE"
    elif composite_score >= settings.esimguard_stepup_threshold or ai_verdict.verdict == "STEP_UP_AUTH":
        final_decision = "STEP_UP_AUTH"
    else:
        final_decision = "ALLOW"

    bpp_released = final_decision == "ALLOW"

    # 5. Mint Hardware-Anchored DPI Trust Credential only when ALLOW
    dpi_cred = (
        crypto_authority.mint_dpi_trust_token(
            eid=req.es9_telemetry.eid,
            iccid=req.tca_profile.iccid,
            profile=req.tca_profile,
            composite_risk_score=composite_score,
        )
        if bpp_released
        else None
    )

    # 6. Build visual protocol trace (MNO <-> SM-DP+ <-> LPA <-> eUICC <-> DPI)
    pki_ok = bool(crypto_attestation["dp_pki_verified"] and crypto_attestation["euicc_pki_verified"])
    tca_ok = all(c.passed for c in det_checks if c.category == "TCA_V31_SPEC" or c.rule_id.startswith("TCA-"))

    trace: list[ProtocolStepResult] = [
        ProtocolStepResult(
            step_number=1,
            interface="ES2+",
            actor_from="MNO BSS",
            actor_to="SM-DP+",
            operation="DownloadOrder & ConfirmOrder",
            status="WARNING" if req.es2_order.customer_channel == "SUPPORT_OVERRIDE" else "PASSED",
            latency_ms=18,
            payload_summary={
                "eid_suffix": req.es2_order.eid[-8:],
                "iccid": req.es2_order.iccid,
                "origin": f"{req.es2_order.order_origin_country} ({req.es2_order.order_origin_asn})",
                "channel": req.es2_order.customer_channel,
            },
            crypto_verified=True,
        ),
        ProtocolStepResult(
            step_number=2,
            interface="ES10b",
            actor_from="LPA",
            actor_to="eUICC",
            operation="GetEUICCChallenge & GetEUICCInfo1",
            status="PASSED",
            latency_ms=9,
            payload_summary={
                "euicc_challenge": crypto_attestation["euicc_challenge_hex"][:16] + "...",
                "lpa_agent": req.es9_telemetry.lpa_user_agent,
            },
            crypto_verified=True,
        ),
        ProtocolStepResult(
            step_number=3,
            interface="ES9+",
            actor_from="LPA",
            actor_to="SM-DP+",
            operation="InitiateAuthentication & AuthenticateClient",
            status="PASSED" if pki_ok else "BLOCKED",
            latency_ms=26,
            payload_summary={
                "transaction_id": crypto_attestation["transaction_id"],
                "lpa_country": req.es9_telemetry.lpa_ip_country,
                "lpa_asn": req.es9_telemetry.lpa_asn,
                "euicc_pki_verified": pki_ok,
            },
            crypto_verified=pki_ok,
        ),
        ProtocolStepResult(
            step_number=4,
            interface="TCA-LINT",
            actor_from="Profile Vault",
            actor_to="SM-DP+ Policy Engine",
            operation="TCA v3.1 Profile Element Inspection",
            status="PASSED" if tca_ok else "BLOCKED",
            latency_ms=11,
            payload_summary={
                "tca_version": req.tca_profile.tca_version,
                "element_count": len(req.tca_profile.elements),
                "baseline_diffs": len(tca_diffs),
            },
            crypto_verified=tca_ok,
        ),
        ProtocolStepResult(
            step_number=5,
            interface="AI-GATE",
            actor_from="SM-DP+ Firewall",
            actor_to="eSIMGuard AI Gate",
            operation=f"Hybrid Risk Reasoning ({ai_verdict.engine_mode})",
            status="PASSED" if final_decision == "ALLOW" else ("WARNING" if final_decision == "STEP_UP_AUTH" else "BLOCKED"),
            latency_ms=ai_latency_ms,
            payload_summary={
                "decision": final_decision,
                "composite_risk_score": composite_score,
                "ai_confidence": ai_verdict.confidence,
                "classification": ai_verdict.threat_classification,
            },
            crypto_verified=bpp_released,
        ),
        ProtocolStepResult(
            step_number=6,
            interface="DPI-TRUST",
            actor_from="SM-DP+ Trust Broker",
            actor_to="eUICC / Sovereign DPI",
            operation="GetBoundProfilePackage + Mint ES256 Trust Token" if bpp_released else "QUARANTINED: BPP Release Aborted",
            status="PASSED" if bpp_released else "BLOCKED",
            latency_ms=14,
            payload_summary={
                "bpp_released": bpp_released,
                "trust_token_issued": dpi_cred is not None,
                "assurance": dpi_cred.assurance_level if dpi_cred else "REJECTED",
            },
            crypto_verified=bpp_released,
        ),
    ]

    response = ProvisioningEvaluationResponse(
        session_id=session_id,
        scenario_name=req.scenario_name,
        final_decision=final_decision,
        composite_risk_score=composite_score,
        deterministic_score=det_score,
        ai_verdict=ai_verdict,
        deterministic_checks=det_checks,
        protocol_trace=trace,
        crypto_attestation=crypto_attestation,
        dpi_trust_credential=dpi_cred,
        bpp_released=bpp_released,
        interaction_id=interaction_id,
        ai_latency_ms=ai_latency_ms,
    )

    SESSION_STORE[session_id] = response.model_dump()
    return response
