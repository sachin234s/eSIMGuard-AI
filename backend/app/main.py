"""FastAPI entrypoint for eSIMGuard backend."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from .ai_analyzer import ask_copilot
from .config import get_settings
from .crypto_engine import crypto_authority
from .scenarios import get_demo_scenarios
from .schemas import (
    CopilotChatRequest,
    CopilotChatResponse,
    DpiVerifyRequest,
    ProvisioningEvaluationRequest,
    ProvisioningEvaluationResponse,
    TcaHexParseRequest,
)
from .sgp22_engine import SESSION_STORE, evaluate_provisioning_session
from .tca_parser import parse_tca_tlv_hex

app = FastAPI(
    title="eSIMGuard API",
    description="AI-Resilient SM-DP+ Provisioning Firewall & Hardware-Anchored Trust Layer",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check() -> dict[str, str | bool]:
    """Return service health and whether live Gemini API key is configured."""
    settings = get_settings()
    key = settings.gemini_api_key.strip()
    gemini_ready = bool(key) and key != "your_gemini_api_key_here" and not settings.esimguard_offline_mode
    return {
        "status": "ok",
        "service": "eSIMGuard",
        "model": settings.esimguard_model,
        "gemini_live_enabled": gemini_ready,
    }


@app.get("/api/v1/scenarios")
def list_scenarios() -> dict[str, ProvisioningEvaluationRequest]:
    """Return built-in SGP.22 + TCA v3.1 simulation scenarios."""
    return get_demo_scenarios()


@app.post("/api/v1/evaluate", response_model=ProvisioningEvaluationResponse)
def evaluate_session(req: ProvisioningEvaluationRequest) -> ProvisioningEvaluationResponse:
    """Run full SGP.22 PKI + TCA v3.1 lint + AI risk gate evaluation."""
    return evaluate_provisioning_session(req)


@app.post("/api/v1/tca/parse-hex")
def parse_tca_hex(req: TcaHexParseRequest) -> dict[str, object]:
    """Decode raw ASN.1/DER/TLV hex stream into TCA v3.1 Profile Elements."""
    try:
        elements = parse_tca_tlv_hex(req.raw_hex)
        return {"element_count": len(elements), "elements": [e.model_dump() for e in elements]}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/trust/verify")
def verify_dpi_trust(req: DpiVerifyRequest) -> dict[str, object]:
    """Verify an ES256 hardware-anchored DPI Trust Credential issued by eSIMGuard."""
    result = crypto_authority.verify_dpi_trust_token(
        token_jwt=req.token_jwt,
        min_trust_score=req.require_min_trust_score,
    )
    result["service_name"] = req.service_name
    return result


@app.post("/api/v1/copilot/chat", response_model=CopilotChatResponse)
def copilot_chat(req: CopilotChatRequest) -> CopilotChatResponse:
    """Stateful SOC Analyst Copilot grounded in an evaluated provisioning session."""
    context = SESSION_STORE.get(req.session_id)
    if context is None:
        raise HTTPException(status_code=404, detail=f"Unknown session_id: {req.session_id}")
    return ask_copilot(
        question=req.question,
        session_context=context,
        previous_interaction_id=req.previous_interaction_id,
    )
