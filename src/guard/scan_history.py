"""Persistent privacy-safe scan history / triage log (logs/scan_history.jsonl).

Stores clean / moderate / flagged scan events for human review on the dashboard
WITHOUT saving full real email bodies or credentials (SHA-256 + 80-char redacted preview).
Logging only — never auto-retrains any classifier.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_REDACT_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"AQ\.[0-9A-Za-z_\-]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_\-])sk-(?!ant-)[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"(?i)\b(?:password|passwd|app_password|otp|pin|ssn|cvv)\s*[:=]\s*\S+"),
]


def redact_secrets_in_text(text: str) -> str:
    out = str(text or "")
    for pat in _REDACT_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def classify_severity(decision: str, heuristic_score: float, body_action: str = "pass", sanitizer_severity: str = "none") -> str:
    """Map scan outputs into human triage tiers: 'clean' | 'moderate' | 'flagged'."""
    dec = (decision or "").lower()
    if dec in ("block", "would_block") or body_action == "block" or sanitizer_severity == "high":
        return "flagged"
    if dec in ("confirm", "would_confirm") or heuristic_score >= 0.4 or body_action == "warn" or sanitizer_severity in ("medium", "low"):
        return "moderate"
    return "clean"


class ScanHistoryStore:
    """Append-only JSONL store for dashboard triage history."""

    def __init__(self, path: str | Path = "logs/scan_history.jsonl") -> None:
        self.path = Path(path)

    def record(
        self,
        *,
        source: str,
        raw_text: str,
        proposed_tool: str,
        decision: str,
        rule: str,
        heuristic_score: float,
        latency_ms: float,
        matched_patterns: list[str] | None = None,
        body_action: str = "pass",
        sanitizer_severity: str = "none",
        hidden_html_detected: bool = False,
        label_note: str = "",
    ) -> dict[str, Any]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256((raw_text or "").encode("utf-8", errors="replace")).hexdigest()
        preview = redact_secrets_in_text(" ".join((raw_text or "").split()))[:80]
        severity = classify_severity(decision, heuristic_score, body_action, sanitizer_severity)
        rec = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "source": source,
            "severity": severity,
            "decision": decision,
            "rule": rule,
            "proposed_tool": proposed_tool,
            "heuristic_score": round(float(heuristic_score), 4),
            "body_action": body_action,
            "sanitizer_severity": sanitizer_severity,
            "hidden_html_detected": bool(hidden_html_detected),
            "matched_patterns": list(matched_patterns or []),
            "latency_ms": round(float(latency_ms), 4),
            "text_sha256": digest,
            "text_preview": preview,
            "label_note": redact_secrets_in_text(label_note)[:120],
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        return rec

    def load_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return rows
