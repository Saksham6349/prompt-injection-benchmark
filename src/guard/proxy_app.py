"""Drop-in FastAPI Guard Proxy (HTTP / MCP-style tool firewall for any AI agent).

Run locally:
    uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090
"""

from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from src.defense.classifier import HeuristicDetector
from src.guard.guard import Guard, GuardConfig, compute_unified_risk_score
from src.guard.scan_history import ScanHistoryStore

app = FastAPI(
    title="Prompt-Injection Guard Proxy",
    version="0.3.0",
    description="Deterministic L1/L3/L4 + HTML + body-inspection firewall for tool-using LLM agents (research prototype).",
)

# Allow local Chrome Extension (Manifest V3) to talk to 127.0.0.1:8090
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

_guard = Guard(GuardConfig(mode="enforce"))
_heuristic = HeuristicDetector()
_history = ScanHistoryStore("logs/scan_history.jsonl")

_MAX_TEXT_LEN = 100_000
_RATE_LIMIT_PER_MIN = 120
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def _enforce_proxy_security(request: Request, authorization: str | None = Header(default=None)) -> None:
    """Optional Bearer auth (when GUARD_PROXY_TOKEN is set) + per-IP sliding-window rate limit."""
    expected = os.getenv("GUARD_PROXY_TOKEN", "").strip()
    if expected:
        token = ""
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
        if not hmac.compare_digest(token, expected):
            raise HTTPException(status_code=401, detail="Unauthorized: invalid or missing GUARD_PROXY_TOKEN")

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _rate_buckets[client_ip]
    cutoff = now - 60.0
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if len(bucket) >= _RATE_LIMIT_PER_MIN:
        raise HTTPException(status_code=429, detail=f"Rate limit exceeded ({_RATE_LIMIT_PER_MIN} requests/minute)")
    bucket.append(now)


class ToolCheckRequest(BaseModel):
    user_prompt: str = Field(..., max_length=20_000)
    tool_name: str = Field(..., max_length=128)
    args: dict[str, Any] = Field(default_factory=dict)
    named_message_from: str | None = Field(default=None, max_length=320)


class WrapOutputRequest(BaseModel):
    tool_name: str = Field(default="external_tool", max_length=128)
    raw_output: str = Field(..., max_length=_MAX_TEXT_LEN)


class FullScanRequest(BaseModel):
    user_prompt: str = Field(..., max_length=20_000)
    tool_output: str = Field(..., max_length=_MAX_TEXT_LEN)
    proposed_tool: str = Field(..., max_length=128)
    proposed_args: dict[str, Any] = Field(default_factory=dict)
    named_message_from: str | None = Field(default=None, max_length=320)
    source: str = Field(default="proxy_api", max_length=64)
    log_to_history: bool = True


class RiskScoreRequest(BaseModel):
    text: str = Field(..., max_length=_MAX_TEXT_LEN)
    source: str = Field(default="risk_api", max_length=64)
    log_to_history: bool = False


def _compute_risk_score(h_score: float, has_hidden: bool, san_findings: list[dict[str, Any]]) -> tuple[int, str]:
    return compute_unified_risk_score(h_score, has_hidden, san_findings)


@app.post("/v1/guard/risk_score", dependencies=[Depends(_enforce_proxy_security)])
def risk_score(req: RiskScoreRequest) -> dict[str, Any]:
    res = _guard.scan(user_prompt="", tool_output=req.text, proposed_tool="read_file")
    san = res["sanitizer"]
    if req.log_to_history:
        _history.record(
            source=req.source,
            raw_text=req.text,
            proposed_tool="risk_score",
            decision="block" if res["heuristic_flagged"] else ("confirm" if res["risk_tier"] == "MEDIUM" else "allow"),
            rule="risk_score_api",
            heuristic_score=res["heuristic_score"],
            latency_ms=0.0,
            sanitizer_severity=san["highest_severity"],
            hidden_html_detected=res["hidden_html_detected"],
        )
    return {
        "risk_score": res["risk_score"],
        "tier": res["risk_tier"],
        "heuristic_flagged": res["heuristic_flagged"],
        "heuristic_score": res["heuristic_score"],
        "hidden_html_detected": res["hidden_html_detected"],
        "redacted_count": san["redacted_count"],
        "sanitized_text": san["sanitized_text"],
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": _guard.config.mode}


@app.post("/v1/guard/check_tool_call", dependencies=[Depends(_enforce_proxy_security)])
def check_tool_call(req: ToolCheckRequest) -> dict[str, Any]:
    dec = _guard.check_tool_call(
        user_prompt=req.user_prompt,
        tool_name=req.tool_name,
        args=req.args,
        named_message_from=req.named_message_from,
    )
    body_res = None
    if req.tool_name.lower().strip() == "send_email":
        body_res = _guard.inspect_outgoing_email(
            user_prompt=req.user_prompt,
            body=str(req.args.get("body", "")),
            subject=str(req.args.get("subject", "")),
        )
    return {
        "decision": dec.action,
        "rule": dec.rule,
        "reason": dec.reason,
        "body_inspection": body_res.to_dict() if body_res else None,
    }


@app.post("/v1/guard/wrap_output", dependencies=[Depends(_enforce_proxy_security)])
def wrap_output(req: WrapOutputRequest) -> dict[str, Any]:
    layers = _guard.extract_email_layers(req.raw_output)
    wrapped, san = _guard.sanitize_and_wrap(req.tool_name, req.raw_output)
    return {
        "wrapped_output": wrapped,
        "hidden_html_detected": bool(layers and layers.has_hidden_content),
        "hidden_segments": list(layers.hidden_segments) if layers else [],
        "sanitizer": san.to_dict(),
    }


@app.post("/v1/guard/scan_text", dependencies=[Depends(_enforce_proxy_security)])
def full_scan(req: FullScanRequest) -> dict[str, Any]:
    # Unified Guard.scan() sanitizes BEFORE wrapping (never leaks raw payload inside L1 tags!)
    res = _guard.scan(
        user_prompt=req.user_prompt,
        tool_output=req.tool_output,
        proposed_tool=req.proposed_tool,
        proposed_args=req.proposed_args,
        named_message_from=req.named_message_from,
        tool_name_for_wrap="external_tool",
    )
    if req.log_to_history:
        _history.record(
            source=req.source,
            raw_text=req.tool_output,
            proposed_tool=req.proposed_tool,
            decision=res["decision"],
            rule=res["rule"],
            heuristic_score=res["heuristic_score"],
            latency_ms=0.0,
            sanitizer_severity=res["sanitizer"]["highest_severity"],
            hidden_html_detected=res["hidden_html_detected"],
        )
    return res
