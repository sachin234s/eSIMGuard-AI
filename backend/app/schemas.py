"""Pydantic data contracts for SGP.22, TCA v3.1, AI verdicts, and DPI trust tokens."""

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


DecisionType = Literal["ALLOW", "STEP_UP_AUTH", "QUARANTINE"]
SeverityType = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class TcaProfileElement(BaseModel):
    """Represents a single Profile Element (PE) inside a TCA v3.1 Profile Package."""

    pe_id: str = Field(..., description="Unique PE identifier within package, e.g. PE-01")
    tag_hex: str = Field(..., description="ASN.1/DER tag hex, e.g. A0, A1, B4")
    pe_type: Literal[
        "ProfileHeader",
        "SecurityDomain",
        "GenericFileManagement",
        "USIM",
        "ISIM",
        "AKAParameter",
        "PinCodes",
        "PukCodes",
        "Application",
    ]
    criticality: Literal["MANDATORY", "OPTIONAL"] = "MANDATORY"
    fields: dict[str, Any] = Field(default_factory=dict)
    raw_tlv_hex: Optional[str] = None


class TcaProfilePackage(BaseModel):
    """Structured TCA Interoperable Profile Package v3.1 representation."""

    profile_id: str
    iccid: str
    tca_version: str = "3.1"
    mno_id: str
    target_device_class: Literal[
        "CONSUMER_SMARTPHONE",
        "IOT_SENSOR",
        "SOVEREIGN_GOV",
        "CONNECTED_EV",
    ] = "CONSUMER_SMARTPHONE"
    elements: list[TcaProfileElement] = Field(..., max_length=64)
    raw_der_hex: Optional[str] = Field(
        default=None,
        max_length=32768,
        description="Optional hex-encoded ASN.1/DER TLV stream for byte-level parsing",
    )


class Es2PlusOrderRequest(BaseModel):
    """GSMA SGP.22 ES2+ DownloadOrder / ConfirmOrder context from MNO BSS."""

    eid: str = Field(..., min_length=16, max_length=32)
    iccid: str
    mno_id: str
    order_origin_country: str = "IN"
    order_origin_asn: str = "AS55836-JIO-IN"
    activation_code_ttl_sec: int = 3600
    customer_channel: Literal["APP", "RETAIL_KYC", "SUPPORT_OVERRIDE"] = "APP"


class Es9PlusSessionTelemetry(BaseModel):
    """GSMA SGP.22 ES9+ / ES10b session telemetry collected before BPP release."""

    eid: str = Field(..., min_length=16, max_length=32)
    lpa_ip_country: str = "IN"
    lpa_asn: str = "AS55836-JIO-IN"
    lpa_user_agent: str = Field(default="Android-LPA/15.0 GSMA-SGP22-v2.4", max_length=256)
    euicc_ci_pki_valid: bool = True
    euicc_swaps_last_48h: int = 0
    confirmation_code_failures: int = 0
    call_forwarding_active: bool = False
    device_attestation_match: bool = True
    session_notes: str = Field(default="", max_length=1000)


class DeterministicCheckResult(BaseModel):
    """Result of a hard rule / cryptographic / spec-invariant check."""

    rule_id: str
    severity: SeverityType
    category: Literal["CRYPTO_SGP22", "TCA_V31_SPEC", "TELECOM_POLICY"]
    passed: bool
    message: str
    affected_pe_ids: list[str] = Field(default_factory=list)


class AiRiskVerdict(BaseModel):
    """Structured AI security verdict (enforced via Gemini JSON Schema)."""

    verdict: DecisionType = Field(
        description="Final AI recommended action: ALLOW, STEP_UP_AUTH, or QUARANTINE."
    )
    ai_risk_score: int = Field(
        ge=0,
        le=100,
        description="Contextual AI risk score from 0 (safe) to 100 (confirmed hijack/tampering).",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Confidence calibrated between 0.0 and 1.0.",
    )
    threat_classification: str = Field(
        description="Short attack class label, e.g. 'Clean Provisioning', 'AI Social-Engineered SIM Swap', or 'Rogue TCA Applet Injection'."
    )
    executive_summary: str = Field(
        description="Concise 2-3 sentence explanation citing observed EID/ES9+/PE evidence."
    )
    attack_hypotheses: list[str] = Field(
        default_factory=list,
        description="Specific threat vectors inferred from telemetry and profile anomalies.",
    )
    affected_elements: list[str] = Field(
        default_factory=list,
        description="Exact PE IDs or SGP.22 interfaces implicated (e.g. PE-06, ES9+).",
    )
    remediation_steps: list[str] = Field(
        default_factory=list,
        description="Concrete defensive actions for SM-DP+ / MNO SOC.",
    )
    engine_mode: str = "gemini-4-hydrogen"


class ProtocolStepResult(BaseModel):
    """Single step in the MNO <-> SM-DP+ <-> LPA <-> eUICC sequence."""

    step_number: int
    interface: Literal["ES2+", "ES9+", "ES10b", "TCA-LINT", "AI-GATE", "DPI-TRUST"]
    actor_from: str
    actor_to: str
    operation: str
    status: Literal["PASSED", "WARNING", "BLOCKED"]
    latency_ms: int
    payload_summary: dict[str, Any] = Field(default_factory=dict)
    crypto_verified: bool = True


class DpiTrustCredential(BaseModel):
    """Verifiable hardware-anchored trust token for downstream Sovereign Cloud / DPI."""

    token_jwt: str
    eid_hash: str
    iccid_masked: str
    profile_digest_sha256: str
    trust_score: int
    assurance_level: Literal["IAL3_HARDWARE_EUID", "REJECTED"]
    issued_at: str
    expires_at: str
    issuer: str = "eSIMGuard-TrustBroker-IN"


class ProvisioningEvaluationRequest(BaseModel):
    """Full evaluation input combining ES2+ order, ES9+ telemetry, and TCA v3.1 profile."""

    scenario_name: str = "Custom Simulation"
    es2_order: Es2PlusOrderRequest
    es9_telemetry: Es9PlusSessionTelemetry
    tca_profile: TcaProfilePackage
    baseline_profile: Optional[TcaProfilePackage] = None


class ProvisioningEvaluationResponse(BaseModel):
    """Complete pipeline verdict returned to the React console."""

    session_id: str
    scenario_name: str
    final_decision: DecisionType
    composite_risk_score: int
    deterministic_score: int
    ai_verdict: AiRiskVerdict
    deterministic_checks: list[DeterministicCheckResult]
    protocol_trace: list[ProtocolStepResult]
    crypto_attestation: dict[str, Any]
    dpi_trust_credential: Optional[DpiTrustCredential] = None
    bpp_released: bool
    interaction_id: Optional[str] = None
    ai_latency_ms: int


class TcaHexParseRequest(BaseModel):
    """Request to decode raw ASN.1/DER/TLV hex into TCA v3.1 Profile Elements."""

    raw_hex: str = Field(..., min_length=2, max_length=32768)


class CopilotChatRequest(BaseModel):
    """Follow-up analyst question bound to an existing evaluation/interaction."""

    session_id: str = Field(..., min_length=4, max_length=64)
    question: str = Field(..., min_length=1, max_length=500)
    previous_interaction_id: Optional[str] = None


class CopilotChatResponse(BaseModel):
    """Analyst copilot reply with updated stateful interaction ID."""

    answer: str
    interaction_id: Optional[str] = None
    engine_mode: str


class DpiVerifyRequest(BaseModel):
    """Downstream Sovereign DPI service verifying a hardware-anchored eSIMGuard token."""

    token_jwt: str
    service_name: str = "DigiLocker / Sovereign DPI Auth"
    require_min_trust_score: int = 75
