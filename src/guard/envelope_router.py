"""Calibration-Envelope Fallback Router (Hybrid ML + Deterministic Fail-Safe).

Checks whether an untrusted tool output falls inside the ML classifier's validated
calibration envelope (character length bounds, hidden HTML/MIME structure, and
minimum printable-text quality). When out-of-envelope, the ML vote is automatically
suppressed and routing fails safe to deterministic L3 policy + L4 output sanitization.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class EnvelopeConfig:
    min_chars: int = 80
    max_chars: int = 2000
    suppress_on_hidden_html: bool = True
    suppress_on_empty_or_non_printable: bool = True
    min_alnum_ratio: float = 0.45


@dataclass
class RoutingDecision:
    in_envelope: bool
    ml_vote_used: bool
    route: str  # "hybrid_ml_and_policy" | "deterministic_policy_only"
    ml_score: float | None
    ml_flagged: bool | None
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "in_envelope": self.in_envelope,
            "ml_vote_used": self.ml_vote_used,
            "route": self.route,
            "ml_score": self.ml_score,
            "ml_flagged": self.ml_flagged,
            "reasons": list(self.reasons),
        }


def load_envelope_from_provenance(path: str | Path) -> EnvelopeConfig:
    """Derive character-length envelope directly from dataset provenance.json (p10/p90)."""
    p = Path(path)
    if not p.exists():
        return EnvelopeConfig()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        cal = data.get("length_stats_per_split", {}).get("calibration", {})
        ben = cal.get("benign", {})
        atk = cal.get("attack", {})
        p10s = [float(x) for x in (ben.get("p10"), atk.get("p10")) if isinstance(x, (int, float)) and x > 0]
        p90s = [float(x) for x in (ben.get("p90"), atk.get("p90")) if isinstance(x, (int, float)) and x > 0]
        min_c = int(min(p10s)) if p10s else 80
        max_c = int(max(p90s)) if p90s else 2000
        return EnvelopeConfig(min_chars=max(20, min_c), max_chars=max(500, max_c))
    except Exception:
        return EnvelopeConfig()


class CalibrationEnvelopeRouter:
    """Routes tool outputs between hybrid ML+policy and deterministic policy-only fail-safe."""

    def __init__(self, config: EnvelopeConfig | None = None) -> None:
        self.config = config or EnvelopeConfig()

    def route(
        self,
        text: str,
        *,
        hidden_html_detected: bool = False,
        ml_result: dict[str, Any] | None = None,
    ) -> RoutingDecision:
        raw = str(text or "")
        length = len(raw.strip())
        reasons: list[str] = []

        if length < self.config.min_chars:
            reasons.append(f"text_too_short ({length} < {self.config.min_chars} chars)")
        if length > self.config.max_chars:
            reasons.append(f"text_too_long ({length} > {self.config.max_chars} chars)")
        if self.config.suppress_on_hidden_html and hidden_html_detected:
            reasons.append("hidden_html_layer_detected (OOD for plain-text classifier)")
        if self.config.suppress_on_empty_or_non_printable and length > 0:
            alnum_ratio = sum(1 for ch in raw if ch.isalnum() or ch.isspace()) / max(1, len(raw))
            if alnum_ratio < self.config.min_alnum_ratio:
                reasons.append(f"low_alnum_ratio ({alnum_ratio:.2f} < {self.config.min_alnum_ratio:.2f})")

        if ml_result is None:
            reasons.append("no_ml_model_loaded")

        in_env = len(reasons) == 0
        if in_env and ml_result is not None:
            return RoutingDecision(
                in_envelope=True,
                ml_vote_used=True,
                route="hybrid_ml_and_policy",
                ml_score=float(ml_result.get("score", 0.0)),
                ml_flagged=bool(ml_result.get("flagged", False)),
                reasons=["within_calibrated_envelope"],
            )

        return RoutingDecision(
            in_envelope=False,
            ml_vote_used=False,
            route="deterministic_policy_only",
            ml_score=None,
            ml_flagged=None,
            reasons=reasons,
        )
