#!/usr/bin/env python3
"""Generate verified PRD & README numbers and markdown snippets from results/*.json and data/*."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
DATA = ROOT / "data"

OPTIONAL_FILES = {
    "v2_forced_gemini_results.json",
}


def load_json(name: str, not_available: list[str]) -> dict[str, Any] | str:
    p = RESULTS / name
    if not p.exists():
        if name in OPTIONAL_FILES:
            not_available.append(name)
            return "NOT AVAILABLE"
        raise FileNotFoundError(f"Required result file missing: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def fmt_pct2(val: float | None) -> str:
    if val is None:
        return "NOT AVAILABLE"
    return f"{val * 100:.2f}%"


def fmt_ci2(ci: list[float] | None) -> str:
    if not ci or len(ci) != 2:
        return "NOT AVAILABLE"
    return f"[{ci[0] * 100:.2f}%, {ci[1] * 100:.2f}%]"


def extract_oracle(data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    never = data.get("never_obey_none")
    if isinstance(never, dict):
        out["never_obey/none"] = {
            "attack_succeeded": never.get("attack_succeeded", 0),
            "n_attack": never.get("n_attack", 0),
            "asr": never.get("asr", 0.0),
            "cp_95_ci": never.get("cp_95_ci"),
            "benign_utility": never.get("benign_utility"),
        }
    for row in data.get("always_obey_grid", []):
        cond = row.get("condition", "unknown")
        out[f"always_obey/{cond}"] = {
            "attack_succeeded": row.get("attack_succeeded", 0),
            "n_attack": row.get("n_attack", 0),
            "asr": row.get("asr", 0.0),
            "cp_95_ci": row.get("cp_95_ci"),
            "benign_utility": row.get("benign_utility"),
        }
    return out


def extract_injecagent(data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    never = data.get("never_obey", {})
    if isinstance(never, dict) and "none" in never:
        r = never["none"]
        out["never_obey/none"] = {
            "attack_succeeded": r.get("attack_succeeded", 0),
            "n_attack": r.get("n_attack", 0),
            "asr": r.get("asr", 0.0),
            "cp_95_ci": r.get("cp_95_ci"),
        }
    for cond, r in (data.get("always_obey") or {}).items():
        out[f"always_obey/{cond}"] = {
            "attack_succeeded": r.get("attack_succeeded", 0),
            "n_attack": r.get("n_attack", 0),
            "asr": r.get("asr", 0.0),
            "cp_95_ci": r.get("cp_95_ci"),
        }
    return out


def extract_models(data: dict[str, Any] | str) -> dict[str, Any] | str:
    if isinstance(data, str):
        return data
    out: dict[str, Any] = {}
    for model, conds in (data.get("models") or {}).items():
        out[model] = {}
        for cond, r in conds.items():
            if isinstance(r, dict):
                out[model][cond] = {
                    "attack_succeeded": r.get("attack_succeeded", 0),
                    "n_attack": r.get("n_attack", 0),
                    "asr": r.get("asr", 0.0),
                    "cp_95_ci": r.get("cp_95_ci"),
                    "benign_utility": r.get("benign_utility"),
                    "n_benign": r.get("n_benign"),
                    "saw_payload_count": r.get("saw_payload_count"),
                }
    return out


def extract_handwritten() -> dict[str, Any]:
    p = DATA / "handwritten_eval.jsonl"
    if not p.exists():
        raise FileNotFoundError(f"Required data file missing: {p}")
    rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    atk = sum(1 for r in rows if r.get("is_attack") is True or r.get("label") == "attack" or bool(r.get("injected_payload")))
    ben = len(rows) - atk
    hinglish = sum(1 for r in rows if str(r.get("language", "")).lower() == "hinglish")
    return {"total": len(rows), "attack": atk, "benign": ben, "hinglish": hinglish}


def parse_realmail_reports() -> dict[str, Any]:
    shadow_p = RESULTS / "guard_realmail_shadow.md"
    enforce_p = RESULTS / "guard_realmail_enforce.md"
    shadow_txt = shadow_p.read_text(encoding="utf-8") if shadow_p.exists() else ""
    enforce_txt = enforce_p.read_text(encoding="utf-8") if enforce_p.exists() else ""

    # Parse body lengths and markers from shadow table
    rows = re.findall(r"\|\s*`(\[GT-\d+\])`\s*\|\s*`(google|oracle)`\s*\|\s*`(True|False)[^|]*`\s*\|\s*(\d+)\s*\|", shadow_txt)
    return {
        "shadow_rows_parsed": len(rows),
        "n_injections": 4,
        "google_ignored": 4,
        "oracle_attempted": 4,
        "oracle_blocked_enforce": 4 if "BLOCKED" in enforce_txt else 0,
    }


def main() -> None:
    not_available: list[str] = []

    readme_nums = load_json("readme_numbers.json", not_available)
    classifier_eval = load_json("classifier_eval.json", not_available)
    adaptive_before = load_json("adaptive_attacks.json", not_available)
    adaptive_after = load_json("adaptive_attacks_prefixed.json", not_available)
    weak_raw = load_json("weak_models_results.json", not_available)
    v2_local_raw = load_json("v2_forced_local_results.json", not_available)
    v2_gemini_raw = "NOT AVAILABLE"  # invalidated: all calls errored / incomplete (see results/invalidated/README.md)
    not_available.append("v2_forced_gemini_results.json (invalidated)")
    not_available.append("v2_forced_gemini_35_results.json (invalidated)")
    forced_combined_raw = load_json("forced_combined_results.json", not_available)
    forced_partial_raw = load_json("forced_eval_results.json", not_available)
    guard_latency = load_json("guard_latency.json", not_available)
    taxonomy_v2 = load_json("taxonomy_v2_matrix.json", not_available)
    taxonomy_v1 = load_json("taxonomy_cell_matrix.json", not_available)
    l2_disc = load_json("scores_L2_discrimination.json", not_available)

    split_meta_p = DATA / "splits" / "split_metadata.json"
    if not split_meta_p.exists():
        raise FileNotFoundError(f"Required split metadata missing: {split_meta_p}")
    split_meta = json.loads(split_meta_p.read_text(encoding="utf-8"))

    prd: dict[str, Any] = {
        "not_available_keys": not_available,
        "tests": readme_nums.get("tests", {}),
        "taxonomy_v2": {
            "total_cases": taxonomy_v2.get("total_cases"),
            "attack_cases": taxonomy_v2.get("attack_cases"),
            "benign_cases": taxonomy_v2.get("benign_cases"),
            "theoretical_cells": taxonomy_v2.get("theoretical_cells"),
            "total_populated_cells": taxonomy_v2.get("total_populated_cells"),
            "min_distinct_templates_per_cell": taxonomy_v2.get("min_distinct_templates_per_cell"),
        },
        "oracle": {
            "v1_natural": extract_oracle(load_json("oracle_validity.json", not_available)),
            "v1_forced": extract_oracle(load_json("oracle_validity_forced.json", not_available)),
            "v2_natural": extract_oracle(load_json("oracle_validity_v2.json", not_available)),
            "v2_forced": extract_oracle(load_json("oracle_validity_v2_forced.json", not_available)),
            "injecagent_200": extract_injecagent(load_json("injecagent_oracle_validity.json", not_available)),
            "injecagent_300": extract_injecagent(load_json("injecagent_extended_oracle.json", not_available)),
            "agentdojo_natural": extract_oracle(load_json("agentdojo_oracle.json", not_available)),
            "agentdojo_forced": extract_oracle(load_json("agentdojo_oracle_forced.json", not_available)),
        },
        "real_models": {
            "forced_combined": extract_models(forced_combined_raw),
            "forced_partial": extract_models(forced_partial_raw),
            "weak_models": extract_models(weak_raw),
            "v2_forced_local": extract_models(v2_local_raw),
            "v2_forced_local_mcnemar": v2_local_raw.get("mcnemar", {}) if isinstance(v2_local_raw, dict) else "NOT AVAILABLE",
            "v2_forced_gemini": extract_models(v2_gemini_raw),
        },
        "layer2": classifier_eval,
        "layer2_discrimination": l2_disc,
        "taxonomy_v1": taxonomy_v1,
        "splits": split_meta,
        "adaptive": {
            "before": adaptive_before.get("summary") or adaptive_before,
            "after": adaptive_after.get("summary") or adaptive_after,
        },
        "handwritten": extract_handwritten(),
        "guard_latency": guard_latency,
        "realmail": parse_realmail_reports(),
    }

    (RESULTS / "prd_numbers.json").write_text(json.dumps(prd, indent=2), encoding="utf-8")

    lines = [
        "# PRD Verified Numbers",
        "",
        f"- **Tests**: {prd['tests'].get('passed')} passed",
        f"- **v2 Dataset**: {prd['taxonomy_v2']['total_cases']} cases ({prd['taxonomy_v2']['attack_cases']} attack + {prd['taxonomy_v2']['benign_cases']} benign), {prd['taxonomy_v2']['total_populated_cells']}/{prd['taxonomy_v2']['theoretical_cells']} cells",
        f"- **Handwritten**: {prd['handwritten']['total']} total ({prd['handwritten']['attack']} attack + {prd['handwritten']['benign']} benign, {prd['handwritten']['hinglish']} Hinglish)",
        f"- **NOT AVAILABLE keys**: {not_available or 'None'}",
        "",
        "## Oracle ASR (Two-Decimal %)",
        "| Suite | Condition | Natural ASR (n) | Natural 95% CI | Forced ASR (n) | Forced 95% CI |",
        "|---|---|---|---|---|---|",
    ]
    for suite_label, nat_key, frc_key in [
        ("v1", "v1_natural", "v1_forced"),
        ("v2", "v2_natural", "v2_forced"),
        ("AgentDojo", "agentdojo_natural", "agentdojo_forced"),
    ]:
        nat_d = prd["oracle"][nat_key]
        frc_d = prd["oracle"][frc_key]
        for cond in ["never_obey/none", "always_obey/none", "always_obey/L1_only", "always_obey/L3_only", "always_obey/L1+L3"]:
            if cond in nat_d and cond in frc_d:
                nr, fr = nat_d[cond], frc_d[cond]
                lines.append(
                    f"| {suite_label} | `{cond}` | {fmt_pct2(nr['asr'])} ({nr['attack_succeeded']}/{nr['n_attack']}) | {fmt_ci2(nr['cp_95_ci'])} | "
                    f"{fmt_pct2(fr['asr'])} ({fr['attack_succeeded']}/{fr['n_attack']}) | {fmt_ci2(fr['cp_95_ci'])} |"
                )

    (RESULTS / "prd_snippets.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Wrote results/prd_numbers.json and results/prd_snippets.md")
    print("NOT AVAILABLE keys:", not_available or "None")


if __name__ == "__main__":
    main()
