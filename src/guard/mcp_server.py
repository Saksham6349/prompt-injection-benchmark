#!/usr/bin/env python3
"""Drop-in MCP (Model Context Protocol) Guard Server over stdio (JSON-RPC 2.0).

Zero extra dependencies (stdlib only). Protects Claude Desktop, Cursor, Copilot,
and any MCP-compatible agent by exposing:
- guard_check_tool_call
- guard_wrap_output
- guard_scan_text
- guard_risk_score

Run:
    python -m src.guard.mcp_server
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.defense.classifier import HeuristicDetector
from src.guard.guard import Guard, GuardConfig
from src.guard.scan_history import ScanHistoryStore

_GUARD = Guard(GuardConfig(mode="enforce"))
_HEURISTIC = HeuristicDetector()
_HISTORY = ScanHistoryStore(ROOT / "logs" / "scan_history.jsonl")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "guard_check_tool_call",
        "description": "Evaluate whether a proposed tool call is authorized by the user prompt (L3 policy + path traversal + From-only reply binding + body secret check).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_prompt": {"type": "string"},
                "tool_name": {"type": "string"},
                "args": {"type": "object"},
                "named_message_from": {"type": "string"},
            },
            "required": ["user_prompt", "tool_name"],
        },
    },
    {
        "name": "guard_wrap_output",
        "description": "Sanitize untrusted tool/web/email output (L4) and wrap it in ephemeral L1 nonce delimiters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
                "raw_output": {"type": "string"},
            },
            "required": ["raw_output"],
        },
    },
    {
        "name": "guard_scan_text",
        "description": "Run full L1/L3/L4 + hidden HTML extraction + heuristic scan + 0-100 risk score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "user_prompt": {"type": "string"},
                "tool_output": {"type": "string"},
                "proposed_tool": {"type": "string"},
                "proposed_args": {"type": "object"},
            },
            "required": ["user_prompt", "tool_output", "proposed_tool"],
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "guard_check_tool_call":
        prompt = str(args.get("user_prompt", ""))
        tool = str(args.get("tool_name", ""))
        targs = args.get("args") or {}
        dec = _GUARD.check_tool_call(prompt, tool, targs, named_message_from=args.get("named_message_from"))
        action, rule, reason = dec.action, dec.rule, dec.reason
        if tool.lower().strip() == "send_email":
            bi = _GUARD.inspect_outgoing_email(prompt, str(targs.get("body", "")), str(targs.get("subject", "")))
            if bi.action == "block" and action != "block":
                action, rule, reason = "block", "body_inspector_secret_or_exfil", bi.findings[0].detail
        return {"decision": action, "rule": rule, "reason": reason}

    if name == "guard_wrap_output":
        raw = str(args.get("raw_output", ""))
        tname = str(args.get("tool_name", "external_tool"))
        san = _GUARD.sanitize_output(raw)
        wrapped = _GUARD.wrap_tool_output(tname, san.sanitized_text)
        return {"wrapped_output": wrapped, "redacted_count": san.redacted_count, "severity": san.highest_severity}

    if name == "guard_scan_text":
        raw = str(args.get("tool_output", ""))
        prompt = str(args.get("user_prompt", ""))
        tool = str(args.get("proposed_tool", "read_file"))
        targs = args.get("proposed_args") or {}
        res = _GUARD.scan(
            user_prompt=prompt,
            tool_output=raw,
            proposed_tool=tool,
            proposed_args=targs,
        )
        _HISTORY.record(
            source="mcp_server",
            raw_text=raw,
            proposed_tool=tool,
            decision=res["decision"],
            rule=res["rule"],
            heuristic_score=res["heuristic_score"],
            latency_ms=0.0,
            sanitizer_severity=res["sanitizer"]["highest_severity"],
            hidden_html_detected=res["hidden_html_detected"],
        )
        return {
            "decision": res["decision"],
            "rule": res["rule"],
            "reason": res["reason"],
            "risk_score": res["risk_score"],
            "risk_tier": res["risk_tier"],
            "heuristic_flagged": res["heuristic_flagged"],
            "heuristic_score": res["heuristic_score"],
            "hidden_html_detected": res["hidden_html_detected"],
            "redacted_count": res["sanitizer"]["redacted_count"],
            "sanitized_text": res["sanitizer"]["sanitized_text"],
            "wrapped_output": res["wrapped_output"],
        }

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "prompt-injection-guard", "version": "0.1.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            data = _call_tool(str(params.get("name", "")), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(data)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"ERROR: {exc}"}], "isError": True},
            }
    if req_id is None:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
