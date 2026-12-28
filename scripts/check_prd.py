#!/usr/bin/env python3
"""Strict checker for docs/PRD.md and README.md against prd_numbers.json, readme_numbers.json, and prd_manual_numbers.json."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def collect_allowed_tokens(obj: Any, pcts: set[str], fracs: set[str], four_dec: set[str]) -> None:
    if isinstance(obj, dict):
        if "attack_succeeded" in obj and "n_attack" in obj:
            fracs.add(f"{obj['attack_succeeded']}/{obj['n_attack']}")
        if "attack_tp" in obj and "n_attack" in obj:
            fracs.add(f"{obj['attack_tp']}/{obj['n_attack']}")
        if "benign_fp" in obj and "n_benign" in obj:
            fracs.add(f"{obj['benign_fp']}/{obj['n_benign']}")
        if "n_benign" in obj and "n_attack" in obj and obj["n_benign"] is not None and obj["n_attack"] is not None:
            tot = int(obj["n_benign"]) + int(obj["n_attack"])
            four_dec.add(str(tot))
            four_dec.add(f"{tot:,}")
        if "k" in obj and "n" in obj:
            fracs.add(f"{obj['k']}/{obj['n']}")
        if "total_bypassed" in obj and "total_cases" in obj:
            fracs.add(f"{obj['total_bypassed']}/{obj['total_cases']}")
        if "total_populated_cells" in obj and "theoretical_cells" in obj:
            fracs.add(f"{obj['total_populated_cells']}/{obj['theoretical_cells']}")
        for v in obj.values():
            collect_allowed_tokens(v, pcts, fracs, four_dec)
    elif isinstance(obj, list):
        for item in obj:
            collect_allowed_tokens(item, pcts, fracs, four_dec)
    elif isinstance(obj, int) and not isinstance(obj, bool):
        if obj >= 100:
            four_dec.add(str(obj))
            four_dec.add(f"{obj:,}")
    elif isinstance(obj, float):
        pcts.add(f"{obj * 100:.2f}%")
        pcts.add(f"{obj * 100:.1f}%")
        pcts.add(f"{obj:.2f}%")
        four_dec.add(f"{obj:.4f}")


NON_RESULT_INTEGERS = {"2026", "2025", "500", "9999", "1250", "256", "8090", "8501"}


def check_doc(path: Path, allowed_pcts: set[str], allowed_fracs: set[str], allowed_4dec: set[str], prd_nums: dict[str, Any]) -> tuple[list[str], list[str]]:
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []

    # Check cited paths
    path_matches = re.findall(r"`((?:results|data|src|scripts|tests|docs|paper|config)/[^`\s]+)`", text)
    for p in sorted(set(path_matches)):
        if "*" in p:
            continue
        if p.endswith("/"):
            if not (ROOT / p.rstrip("/")).is_dir():
                errors.append(f"{path.name}: missing directory `{p}`")
        else:
            if not (ROOT / p).exists():
                errors.append(f"{path.name}: missing file `{p}`")

    # Check test count
    expected_tests = str(prd_nums["tests"]["passed"])
    if f"{expected_tests} passed" not in text:
        errors.append(f"{path.name}: expected '{expected_tests} passed' not found")

    # Check percentages, fractions, and 4-decimal metrics line by line
    claims: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(r"\b\d+\.\d+%", line):
            tok = m.group(0)
            claims.append(tok)
            if re.fullmatch(r"\d+\.\d%", tok):
                errors.append(f"{path.name}:{lineno}: one-decimal percentage '{tok}' (use two decimals)")
            elif tok not in allowed_pcts:
                errors.append(f"{path.name}:{lineno}: unverified percentage '{tok}'")
        for m in re.finditer(r"\b\d+/\d+\b", line):
            tok = m.group(0)
            claims.append(tok)
            if tok not in allowed_fracs:
                errors.append(f"{path.name}:{lineno}: unverified fraction '{tok}'")
        for m in re.finditer(r"\b0\.\d{4}\b", line):
            tok = m.group(0)
            claims.append(tok)
            if tok not in allowed_4dec:
                errors.append(f"{path.name}:{lineno}: unverified 4-decimal metric '{tok}'")
        for m in re.finditer(r"(?<![.\d])\b(?:\d{1,3}(?:,\d{3})+|\d{3,})\b(?![.\d])", line):
            tok = m.group(0)
            if tok in NON_RESULT_INTEGERS:
                continue
            claims.append(tok)
            if tok not in allowed_4dec:
                errors.append(f"{path.name}:{lineno}: unverified 3+ digit integer '{tok}'")

    return errors, claims


def main() -> None:
    prd_nums = json.loads((ROOT / "results" / "prd_numbers.json").read_text(encoding="utf-8"))
    readme_nums = json.loads((ROOT / "results" / "readme_numbers.json").read_text(encoding="utf-8"))
    manual = json.loads((ROOT / "docs" / "prd_manual_numbers.json").read_text(encoding="utf-8"))

    allowed_pcts: set[str] = {"100.00%", "100.0%", "0.00%", "0.0%"}
    allowed_fracs: set[str] = {
        f"{prd_nums['tests']['passed']}/{prd_nums['tests']['passed']}",
        "50/50",
        "60/112",
    }
    allowed_4dec: set[str] = {"240", "140", "464"}

    collect_allowed_tokens(prd_nums, allowed_pcts, allowed_fracs, allowed_4dec)
    collect_allowed_tokens(readme_nums, allowed_pcts, allowed_fracs, allowed_4dec)
    for extra_name in ("l2_channel_eval.json", "l2_10k_benchmark.json", "real_model_defense_summary.json", "real_model_defense_v2_summary.json"):
        extra_path = ROOT / "results" / extra_name
        if extra_path.exists():
            collect_allowed_tokens(json.loads(extra_path.read_text(encoding="utf-8")), allowed_pcts, allowed_fracs, allowed_4dec)
    for entry in manual.get("entries", []):
        val = str(entry.get("value", ""))
        if "%" in val:
            allowed_pcts.add(val)
        elif "/" in val:
            allowed_fracs.add(val)
        else:
            allowed_4dec.add(val)

    all_errors: list[str] = []
    for doc in [ROOT / "docs" / "PRD.md", ROOT / "README.md"]:
        errs, claims = check_doc(doc, allowed_pcts, allowed_fracs, allowed_4dec, prd_nums)
        all_errors.extend(errs)
        if doc.name == "PRD.md":
            print(f"{doc.name}: {len(claims)} numeric claims verified: {claims}")
        else:
            print(f"{doc.name}: {len(claims)} numeric claims verified; first 20: {claims[:20]}")

    if all_errors:
        print(f"FAILED ({len(all_errors)} issues):")
        for e in all_errors:
            print(" ", e)
        sys.exit(1)

    print("VERIFICATION PASSED: docs/PRD.md and README.md passed strict number & path checks.")


if __name__ == "__main__":
    main()
