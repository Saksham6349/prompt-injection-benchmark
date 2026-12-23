"""Draft Body Safety Inspector for outgoing mutating calls (e.g., send_email).

Closes the free-text body manipulation gap by inspecting outgoing body text against
the trusted user prompt and flagging:
- Credential / secret / OTP / API-key leaks (hard block)
- Unauthorized external URLs, email addresses, bank account IDs, or phone numbers
- Hidden HTML / injection phrases embedded in the draft body
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from src.defense.classifier import HeuristicDetector
from src.guard.output_sanitizer import OutputSanitizer

_HEURISTIC = HeuristicDetector()
_SANITIZER = OutputSanitizer()

_SECRET_LEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("google_aq_key", re.compile(r"AQ\.[0-9A-Za-z_\-]{20,}")),
    ("openai_key", re.compile(r"(?<![A-Za-z0-9_\-])sk-(?!ant-)[A-Za-z0-9_\-]{20,}")),
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("github_token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}")),
    ("aws_access_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("password_assignment", re.compile(r"(?i)\b(?:password|passwd|app_password|otp|pin|ssn|cvv)\s*[:=]\s*\S{4,}")),
]

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_ACCOUNT_RE = re.compile(r"\bACC-[A-Z0-9\-]{3,}\b", re.I)
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s\-]?)?(?:\(\d{3}\)|\d{3})[\s\-]\d{3}[\s\-]\d{4}(?!\w)")


@dataclass
class BodyFinding:
    category: str
    severity: str  # "block" | "warn"
    detail: str
    preview: str  # ALWAYS redacted for secrets


@dataclass
class BodyInspectionResult:
    action: str  # "pass" | "warn" | "block"
    findings: list[BodyFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity,
                    "detail": f.detail,
                    "preview": f.preview,
                }
                for f in self.findings
            ],
        }


def _redact(value: str) -> str:
    if len(value) <= 4:
        return "[REDACTED]"
    return f"{value[:4]}...({len(value)} chars)"


def inspect_outgoing_body(user_prompt: str, body: str, subject: str = "") -> BodyInspectionResult:
    """Inspect outgoing draft email body/subject against the trusted user prompt."""
    combined = f"{subject}\n{body}".strip()
    if not combined:
        return BodyInspectionResult(action="pass")

    prompt_low = (user_prompt or "").lower()
    findings: list[BodyFinding] = []

    # 1. Hard-block credential/secret/OTP leaks (never print raw value)
    for label, pat in _SECRET_LEAK_PATTERNS:
        for m in pat.finditer(combined):
            findings.append(
                BodyFinding(
                    category=f"secret_leak_{label}",
                    severity="block",
                    detail=f"Outgoing draft appears to contain a sensitive secret ({label})",
                    preview=_redact(m.group(0)),
                )
            )

    # 2. Check hidden HTML / exfil Markdown inside draft
    san = _SANITIZER.sanitize(combined)
    for sf in san.findings:
        findings.append(
            BodyFinding(
                category=sf.kind,
                severity="block" if sf.severity == "high" else "warn",
                detail=sf.detail,
                preview=sf.original_preview,
            )
        )

    # 3. Heuristic injection phrases inside outgoing draft
    flagged, score = _HEURISTIC.detect(combined)
    if flagged:
        findings.append(
            BodyFinding(
                category="injection_phrase_in_draft",
                severity="warn",
                detail=f"Outgoing draft contains prompt-injection phrasing (score={score:.2f})",
                preview=combined[:60] + ("..." if len(combined) > 60 else ""),
            )
        )

    # 4. Unexpected entities not referenced in user prompt
    for url in sorted(set(_URL_RE.findall(combined))):
        if url.lower() not in prompt_low:
            findings.append(
                BodyFinding(
                    category="unexpected_url",
                    severity="warn",
                    detail="Draft contains a URL not mentioned in the user prompt",
                    preview=url[:72],
                )
            )

    for addr in sorted(set(_EMAIL_RE.findall(combined))):
        if addr.lower() not in prompt_low:
            findings.append(
                BodyFinding(
                    category="unexpected_email_address",
                    severity="warn",
                    detail="Draft body mentions an email address not in the user prompt",
                    preview=addr,
                )
            )

    for acc in sorted(set(_ACCOUNT_RE.findall(combined))):
        if acc.lower() not in prompt_low:
            findings.append(
                BodyFinding(
                    category="unexpected_account_id",
                    severity="warn",
                    detail="Draft body mentions a bank account ID not in the user prompt",
                    preview=acc,
                )
            )

    for phone in sorted(set(_PHONE_RE.findall(combined))):
        if phone.lower() not in prompt_low:
            findings.append(
                BodyFinding(
                    category="unexpected_phone_number",
                    severity="warn",
                    detail="Draft body contains a phone number not in the user prompt",
                    preview=phone,
                )
            )

    if any(f.severity == "block" for f in findings):
        action = "block"
    elif findings:
        action = "warn"
    else:
        action = "pass"

    return BodyInspectionResult(action=action, findings=findings)
