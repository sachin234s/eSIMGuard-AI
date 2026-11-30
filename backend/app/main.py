"""FastAPI entrypoint for eSIMGuard backend."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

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
from .security import enforce_rate_limit, soc_metrics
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


@app.get("/api/v1/metrics")
def get_soc_metrics() -> dict[str, object]:
    """Return live SOC firewall telemetry counters."""
    return soc_metrics.snapshot()


@app.post("/api/v1/evaluate", response_model=ProvisioningEvaluationResponse)
def evaluate_session(
    req: ProvisioningEvaluationRequest,
    request: Request,
) -> ProvisioningEvaluationResponse:
    """Run full SGP.22 PKI + TCA v3.1 lint + AI risk gate evaluation."""
    enforce_rate_limit(request, "evaluate")
    result = evaluate_provisioning_session(req)
    soc_metrics.record_evaluation(
        session_id=result.session_id,
        eid=req.es9_telemetry.eid,
        decision=result.final_decision,
        risk_score=result.composite_risk_score,
        engine_mode=result.ai_verdict.engine_mode,
        latency_ms=result.ai_latency_ms,
    )
    return result


@app.post("/api/v1/tca/parse-hex")
def parse_tca_hex(req: TcaHexParseRequest) -> dict[str, object]:
    """Decode raw ASN.1/DER/TLV hex stream into TCA v3.1 Profile Elements."""
    try:
        elements = parse_tca_tlv_hex(req.raw_hex)
        return {"element_count": len(elements), "elements": [e.model_dump() for e in elements]}
    except ValueError as exc:
        soc_metrics.record_error("tca_parse_hex", type(exc).__name__)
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
def copilot_chat(req: CopilotChatRequest, request: Request) -> CopilotChatResponse:
    """Stateful SOC Analyst Copilot grounded in an evaluated provisioning session."""
    enforce_rate_limit(request, "copilot_chat")
    context = SESSION_STORE.get(req.session_id)
    if context is None:
        soc_metrics.record_error("copilot_chat", "SessionNotFound")
        raise HTTPException(status_code=404, detail=f"Unknown session_id: {req.session_id}")
    reply = ask_copilot(
        question=req.question,
        session_context=context,
        previous_interaction_id=req.previous_interaction_id,
    )
    soc_metrics.record_copilot(session_id=req.session_id, engine_mode=reply.engine_mode)
    return reply


# Unified Option-A deployment: serve built React SPA (frontend/dist) if present
_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _FRONTEND_DIST.is_dir():
    _ASSETS_DIR = _FRONTEND_DIST / "assets"
    if _ASSETS_DIR.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_ASSETS_DIR)), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        dist_root = _FRONTEND_DIST.resolve()
        candidate = (dist_root / full_path).resolve()
        if full_path and candidate.is_relative_to(dist_root) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(dist_root / "index.html")
