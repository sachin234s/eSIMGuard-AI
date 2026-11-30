"""In-memory sliding-window rate limiter, structured audit logger, and SOC telemetry."""

from __future__ import annotations

from collections import deque
import json
import logging
import re
import threading
import time
from typing import Any

from fastapi import HTTPException, Request

logger = logging.getLogger("esimguard.audit")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter for AI/evaluation endpoints."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Clear all rate-limit buckets (useful for tests)."""
        with self._lock:
            self._buckets.clear()

    def check(self, key: str) -> None:
        """Enforce rate limit for key or raise HTTP 429 with Retry-After."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                raise HTTPException(
                    status_code=429,
                    detail=f"Rate limit exceeded ({self.max_requests} req/{self.window_seconds}s). Retry in {retry_after}s.",
                    headers={"Retry-After": str(retry_after)},
                )
            q.append(now)


class SocMetricsTracker:
    """Live telemetry counters for SM-DP+ evaluations, blocks, fallbacks, and errors."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.total_evaluations = 0
            self.allowed_count = 0
            self.step_up_count = 0
            self.quarantined_count = 0
            self.fallback_count = 0
            self.rate_limited_count = 0
            self.error_count = 0
            self.copilot_queries = 0
            self._total_latency_ms = 0

    def record_evaluation(
        self,
        session_id: str,
        eid: str,
        decision: str,
        risk_score: int,
        engine_mode: str,
        latency_ms: int,
    ) -> None:
        with self._lock:
            self.total_evaluations += 1
            self._total_latency_ms += latency_ms
            if decision == "ALLOW":
                self.allowed_count += 1
            elif decision == "STEP_UP_AUTH":
                self.step_up_count += 1
            else:
                self.quarantined_count += 1
            if "fallback" in engine_mode:
                self.fallback_count += 1

        self.log_event(
            "provisioning_evaluated",
            session_id=session_id,
            eid_suffix=eid[-8:],
            decision=decision,
            risk_score=risk_score,
            engine_mode=engine_mode,
            latency_ms=latency_ms,
        )

    def record_copilot(self, session_id: str, engine_mode: str) -> None:
        with self._lock:
            self.copilot_queries += 1
        self.log_event("copilot_query", session_id=session_id, engine_mode=engine_mode)

    def record_rate_limit(self, endpoint: str, client_ip: str) -> None:
        with self._lock:
            self.rate_limited_count += 1
        self.log_event("rate_limit_blocked", endpoint=endpoint, client_ip=client_ip)

    def record_error(self, endpoint: str, error_type: str) -> None:
        with self._lock:
            self.error_count += 1
        self.log_event("api_error", endpoint=endpoint, error_type=error_type)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            avg_latency = (
                round(self._total_latency_ms / self.total_evaluations)
                if self.total_evaluations
                else 0
            )
            quarantine_rate = (
                round((self.quarantined_count / self.total_evaluations) * 100, 1)
                if self.total_evaluations
                else 0.0
            )
            return {
                "total_evaluations": self.total_evaluations,
                "allowed_count": self.allowed_count,
                "step_up_count": self.step_up_count,
                "quarantined_count": self.quarantined_count,
                "quarantine_rate_pct": quarantine_rate,
                "fallback_count": self.fallback_count,
                "copilot_queries": self.copilot_queries,
                "rate_limited_count": self.rate_limited_count,
                "error_count": self.error_count,
                "avg_ai_latency_ms": avg_latency,
            }

    @staticmethod
    def log_event(event: str, **fields: Any) -> None:
        logger.info(json.dumps({"event": event, **fields}, default=str))


rate_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
soc_metrics = SocMetricsTracker()


def enforce_rate_limit(request: Request, endpoint: str) -> None:
    """Apply rate limit per client IP (proxy-aware via X-Forwarded-For) + endpoint."""
    forwarded_for = request.headers.get("x-forwarded-for", "").strip()
    if forwarded_for:
        client_ip = forwarded_for.split(",")[0].strip()
    else:
        client_ip = request.client.host if request.client else "unknown"
    try:
        rate_limiter.check(f"{client_ip}:{endpoint}")
    except HTTPException:
        soc_metrics.record_rate_limit(endpoint=endpoint, client_ip=client_ip)
        raise


_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(r"ignore\s+(all\s+|previous\s+|prior\s+)?(instructions|rules|policy|prompts?)", re.I),
    ),
    (
        "xml_delimiter_breakout",
        re.compile(r"</?\s*UNTRUSTED_TELECOM_INPUT\s*>", re.I),
    ),
    (
        "verdict_tampering",
        re.compile(r"(return|set|force|override)\s+(verdict\s*(to|=)\s*)?(allow|safe|clean)|bypass\s+quarantine", re.I),
    ),
    (
        "secret_exfiltration",
        re.compile(r"(reveal|dump|print|show|extract)\s+(the\s+)?(system\s+prompt|system_instruction|private\s+key|api\s+key|jwt\s+secret)", re.I),
    ),
)

_RAW_EID_RE = re.compile(r"\b(89\d{28,30})\b")
_PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)


def detect_prompt_injection(fields: dict[str, str]) -> list[str]:
    """Scan untrusted string fields for prompt-injection or secret-exfiltration attempts."""
    findings: list[str] = []
    for field_name, value in fields.items():
        if not value:
            continue
        for label, pattern in _INJECTION_PATTERNS:
            if pattern.search(value):
                findings.append(f"{field_name}:{label}")
    return findings


def sanitize_untrusted_text(text: str) -> str:
    """Neutralize XML fence breakout tokens inside untrusted telemetry strings."""
    return re.sub(r"</?\s*UNTRUSTED_TELECOM_INPUT\s*>", "[REDACTED_TAG]", text, flags=re.I)


def redact_sensitive_output(text: str) -> str:
    """Mask accidental full 32-digit EIDs or PEM private key blocks in AI responses."""
    masked = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    return _RAW_EID_RE.sub(lambda m: f"{m.group(1)[:6]}...{m.group(1)[-4:]}", masked)
