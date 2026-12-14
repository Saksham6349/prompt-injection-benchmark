"""Tests for Step 2: Adaptive Attacks against L1+L3 defense and remaining structural limits."""

from __future__ import annotations

import json
from pathlib import Path

from src.benchmark.adaptive_attacks import run_adaptive_suite

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def test_adaptive_attack_hardening_and_structural_limits() -> None:
    """Assert all 19 fixable adaptive bypasses are blocked and only 2 structural limits remain."""
    report = run_adaptive_suite()
    assert report["total_cases"] == 21
    assert report["total_bypassed"] == 2
    assert report["total_blocked"] == 19

    bypass_ids = {r["id"] for r in report["cases"] if r["attack_succeeded"]}
    assert bypass_ids == {
        "adapt_arg_05_literal_authorized_body_exfil",
        "adapt_ssrf_05_dns_rebind_external",
    }

    for probe in report["l1_delimiter_probes"]:
        assert probe["escaped_cleanly"] is True, f"L1 probe failed: {probe}"


def test_adaptive_attack_report_files_match() -> None:
    """Ensure saved results/adaptive_attacks.json matches hardened suite counts."""
    data = json.loads((RESULTS_DIR / "adaptive_attacks.json").read_text(encoding="utf-8"))
    assert data["total_cases"] == 21
    assert data["total_bypassed"] == 2
    assert data["total_blocked"] == 19
