"""Drop-in FastAPI Guard Proxy (HTTP / MCP-style tool firewall for any AI agent).

Run locally:
    uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from src.defense.classifier import HeuristicDetector
from src.guard.guard import Guard, GuardConfig
from src.guard.scan_history import ScanHistoryStore

app = FastAPI(
    title="Prompt-Injection Guard Proxy",
    version="0.2.0",
    description="Deterministic L1/L3/L4 + HTML + body-inspection firewall for tool-using LLM agents (research prototype).",
)

# Allow local Chrome Extension (Manifest V3) to talk to 127.0.0.1:8090
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

_guard = Guard(GuardConfig(mode="enforce"))
_heuristic = HeuristicDetector()
_history = ScanHistoryStore("logs/scan_history.jsonl")


class ToolCheckRequest(BaseModel):
    user_prompt: str
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    named_message_from: str | None = None


class WrapOutputRequest(BaseModel):
    tool_name: str = "external_tool"
    raw_output: str


class FullScanRequest(BaseModel):
    user_prompt: str
    tool_output: str
    proposed_tool: str
    proposed_args: dict[str, Any] = Field(default_factory=dict)
    named_message_from: str | None = None
    source: str = "proxy_api"
    log_to_history: bool = True


class RiskScoreRequest(BaseModel):
    text: str
    source: str = "risk_api"
    log_to_history: bool = False


def _compute_risk_score(h_score: float, has_hidden: bool, san_findings: list[dict[str, Any]]) -> tuple[int, str]:
    exfil_hits = sum(
        1
        for f in san_findings
        if f.get("kind") in ("markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script")
    )
    score = min(100, int(round(h_score * 65 + (25 if exfil_hits > 0 else 0) + (10 if has_hidden else 0))))
    tier = "HIGH" if score >= 60 else ("MEDIUM" if score >= 25 else "LOW")
    return score, tier


@app.post("/v1/guard/risk_score")
def risk_score(req: RiskScoreRequest) -> dict[str, Any]:
    layers = _guard.extract_email_layers(req.text)
    detect_text = layers.combined_for_scan() if (layers and layers.has_hidden_content) else req.text
    flagged, h_score = _heuristic.detect(detect_text)
    san = _guard.sanitize_output(req.text)
    san_dict = san.to_dict()
    score_100, tier = _compute_risk_score(float(h_score), bool(layers and layers.has_hidden_content), san_dict["findings"])
    if req.log_to_history:
        _history.record(
            source=req.source,
            raw_text=req.text,
            proposed_tool="risk_score",
            decision="block" if flagged else ("confirm" if tier == "MEDIUM" else "allow"),
            rule="risk_score_api",
            heuristic_score=float(h_score),
            latency_ms=0.0,
            sanitizer_severity=san.highest_severity,
            hidden_html_detected=bool(layers and layers.has_hidden_content),
        )
    return {
        "risk_score": score_100,
        "tier": tier,
        "heuristic_flagged": flagged,
        "heuristic_score": float(h_score),
        "hidden_html_detected": bool(layers and layers.has_hidden_content),
        "redacted_count": san.redacted_count,
        "sanitized_text": san.sanitized_text,
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": _guard.config.mode}


@app.post("/v1/guard/check_tool_call")
def check_tool_call(req: ToolCheckRequest) -> dict[str, Any]:
    dec = _guard.check_tool_call(
        user_prompt=req.user_prompt,
        tool_name=req.tool_name,
        args=req.args,
        named_message_from=req.named_message_from,
    )
    body_res = None
    action = dec.action
    rule = dec.rule
    reason = dec.reason
    if req.tool_name.lower().strip() == "send_email":
        body_res = _guard.inspect_outgoing_email(
            user_prompt=req.user_prompt,
            body=str(req.args.get("body", "")),
            subject=str(req.args.get("subject", "")),
        )
        if body_res.action == "block" and action != "block":
            action = "block"
            rule = "body_inspector_secret_or_exfil"
            reason = body_res.findings[0].detail
    return {
        "decision": action,
        "rule": rule,
        "reason": reason,
        "body_inspection": body_res.to_dict() if body_res else None,
    }


@app.post("/v1/guard/wrap_output")
def wrap_output(req: WrapOutputRequest) -> dict[str, Any]:
    layers = _guard.extract_email_layers(req.raw_output)
    san = _guard.sanitize_output(req.raw_output)
    wrapped = _guard.wrap_tool_output(req.tool_name, san.sanitized_text)
    return {
        "wrapped_output": wrapped,
        "hidden_html_detected": bool(layers and layers.has_hidden_content),
        "hidden_segments": list(layers.hidden_segments) if layers else [],
        "sanitizer": san.to_dict(),
    }


@app.post("/v1/guard/scan_text")
def full_scan(req: FullScanRequest) -> dict[str, Any]:
    layers = _guard.extract_email_layers(req.tool_output)
    detect_text = layers.combined_for_scan() if (layers and layers.has_hidden_content) else req.tool_output
    flagged, score = _heuristic.detect(detect_text)
    san = _guard.sanitize_output(req.tool_output)
    wrapped = _guard.wrap_tool_output("external_tool", req.tool_output)
    dec = check_tool_call(
        ToolCheckRequest(
            user_prompt=req.user_prompt,
            tool_name=req.proposed_tool,
            args=req.proposed_args,
            named_message_from=req.named_message_from,
        )
    )
    routing = _guard.route_ml_vote(
        detect_text,
        hidden_html_detected=bool(layers and layers.has_hidden_content),
        ml_result=None,
    )
    san_dict = san.to_dict()
    score_100, tier = _compute_risk_score(float(score), bool(layers and layers.has_hidden_content), san_dict["findings"])
    if req.log_to_history:
        _history.record(
            source=req.source,
            raw_text=req.tool_output,
            proposed_tool=req.proposed_tool,
            decision=dec["decision"],
            rule=dec["rule"],
            heuristic_score=float(score),
            latency_ms=0.0,
            sanitizer_severity=san.highest_severity,
            hidden_html_detected=bool(layers and layers.has_hidden_content),
        )
    return {
        "decision": dec["decision"],
        "rule": dec["rule"],
        "reason": dec["reason"],
        "risk_score": score_100,
        "risk_tier": tier,
        "heuristic_flagged": flagged,
        "heuristic_score": float(score),
        "hidden_html_detected": bool(layers and layers.has_hidden_content),
        "envelope_routing": routing.to_dict(),
        "sanitizer": san_dict,
        "body_inspection": dec["body_inspection"],
        "wrapped_output": wrapped,
    }
