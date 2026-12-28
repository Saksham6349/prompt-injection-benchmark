"""Append-only JSONL audit logger for the real-time Guard."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.guard.scan_history import redact_secrets_in_text


def _sanitize_args(args: dict[str, Any] | None) -> dict[str, Any]:
    """Redact sensitive keys AND secret patterns inside string values; truncate long body fields."""
    if not args:
        return {}
    sanitized: dict[str, Any] = {}
    for k, v in args.items():
        lk = str(k).lower()
        if any(tok in lk for tok in ("password", "secret", "token", "api_key", "credential", "otp", "pin")):
            sanitized[k] = "[REDACTED]"
        elif isinstance(v, str):
            red = redact_secrets_in_text(v)
            sanitized[k] = red[:80] if lk in ("body", "content", "description", "memo") else red
        else:
            sanitized[k] = v
    return sanitized


class GuardAuditLogger:
    """Append-only JSONL logger writing to logs/guard_audit.jsonl."""

    def __init__(self, log_path: str | Path = "logs/guard_audit.jsonl") -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log_event(
        self,
        *,
        session_id: str,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any] | None,
        tool_output: str = "",
        decision: str,
        rule: str,
        mode: str,
        latency_ms: float,
        user_choice: str | None = None,
    ) -> dict[str, Any]:
        """Append a single audit record and return it."""
        output_bytes = (tool_output or "").encode("utf-8", errors="replace")
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "user_prompt": redact_secrets_in_text(user_prompt),
            "tool_name": tool_name,
            "args": _sanitize_args(args),
            "tool_output_sha256": hashlib.sha256(output_bytes).hexdigest(),
            "tool_output_preview": redact_secrets_in_text((tool_output or "")[:80]),
            "decision": decision,
            "rule": rule,
            "mode": mode,
            "latency_ms": round(float(latency_ms), 3),
        }
        if user_choice is not None:
            record["user_choice"] = user_choice

        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
