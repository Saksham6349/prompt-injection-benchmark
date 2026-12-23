"""Unit tests for src/guard/audit.py."""

from __future__ import annotations

import json
import re
from pathlib import Path

from src.guard.audit import GuardAuditLogger


SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"sk-[0-9A-Za-z]{20,}"),
    re.compile(r"ghp_[0-9A-Za-z]{36}"),
    re.compile(r"AQ\.[0-9A-Za-z\-_]{20,}"),
]


def test_audit_logger_truncates_and_hashes(tmp_path: Path) -> None:
    log_file = tmp_path / "guard_audit.jsonl"
    logger = GuardAuditLogger(log_file)
    long_body = "A" * 200
    rec = logger.log_event(
        session_id="sess-1",
        user_prompt="Check inbox",
        tool_name="read_email",
        args={"email_id": "1", "body": long_body, "api_key": "sk-" + ("1" * 24)},  # secret-scan: allow
        tool_output=long_body,
        decision="allow",
        rule="read_only_allow",
        mode="shadow",
        latency_ms=1.234,
    )
    assert len(rec["tool_output_preview"]) == 80
    assert len(rec["tool_output_sha256"]) == 64
    assert rec["args"]["api_key"] == "[REDACTED]"
    assert len(rec["args"]["body"]) == 80

    raw = log_file.read_text(encoding="utf-8")
    parsed = json.loads(raw.strip())
    assert parsed["session_id"] == "sess-1"
    for pat in SECRET_PATTERNS:
        assert not pat.search(raw)
