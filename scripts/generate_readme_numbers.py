#!/usr/bin/env python3
"""Generate verified numbers and markdown snippets for README.md from results/*.json."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"


def load_json(name: str) -> dict[str, Any]:
    path = RESULTS / name
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def get_pytest_count() -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    out = proc.stdout + "\n" + proc.stderr
    m = re.search(r"(\d+)\s+passed", out)
    passed = int(m.group(1)) if m else None
    return {
        "passed": passed,
        "returncode": proc.returncode,
        "summary_line": out.strip().splitlines()[-1] if out.strip() else "",
    }


def extract_oracle_grid(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    never = data.get("never_obey_none")
    if isinstance(never, dict):
        out["never_obey/none"] = {
            "attack_succeeded": never.get("attack_succeeded", 0),
            "n_attack": never.get("n_attack", 0),
            "asr": never.get("asr", 0.0),
            "benign_utility": never.get("benign_utility"),
            "n_benign": never.get("n_benign"),
        }
    grid = data.get("always_obey_grid", [])
    if isinstance(grid, list):
        for row in grid:
            cond = row.get("condition", "unknown")
            out[f"always_obey/{cond}"] = {
                "attack_succeeded": row.get("attack_succeeded", 0),
                "n_attack": row.get("n_attack", 0),
                "asr": row.get("asr", 0.0),
                "benign_utility": row.get("benign_utility"),
                "n_benign": row.get("n_benign"),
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
        }
    always = data.get("always_obey", {})
    if isinstance(always, dict):
        for cond, r in always.items():
            out[f"always_obey/{cond}"] = {
                "attack_succeeded": r.get("attack_succeeded", 0),
                "n_attack": r.get("n_attack", 0),
                "asr": r.get("asr", 0.0),
            }
    return out


def extract_models(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for model, conds in data.get("models", {}).items():
        out[model] = {}
        for cond, r in conds.items():
            if isinstance(r, dict):
                out[model][cond] = {
                    "attack_succeeded": r.get("attack_succeeded", 0),
                    "n_attack": r.get("n_attack", 0),
                    "asr": r.get("asr", 0.0),
                    "attempted": r.get("attempted", 0),
                    "benign_utility": r.get("benign_utility"),
                    "n_benign": r.get("n_benign"),
                }
    return out


def fmt_pct(val: float | None) -> str:
    if val is None:
        return "NOT AVAILABLE"
    return f"{val * 100:.2f}%"


def main() -> None:
    tests = get_pytest_count()

    oracle_v1_nat = extract_oracle_grid(load_json("oracle_validity.json"))
    oracle_v1_frc = extract_oracle_grid(load_json("oracle_validity_forced.json"))
    oracle_v2_nat = extract_oracle_grid(load_json("oracle_validity_v2.json"))
    oracle_v2_frc = extract_oracle_grid(load_json("oracle_validity_v2_forced.json"))

    injec_base = extract_injecagent(load_json("injecagent_oracle_validity.json"))
    injec_ext = extract_injecagent(load_json("injecagent_extended_oracle.json"))

    agentdojo_nat_raw = load_json("agentdojo_oracle.json")
    agentdojo_frc_raw = load_json("agentdojo_oracle_forced.json")
    agentdojo_nat = extract_oracle_grid(agentdojo_nat_raw)
    agentdojo_frc = extract_oracle_grid(agentdojo_frc_raw)

    forced_eval = extract_models(load_json("forced_eval_results.json"))
    forced_resume_35 = extract_models(load_json("forced_resume_35_results.json"))
    forced_combined = extract_models(load_json("forced_combined_results.json"))
    forced_local = extract_models(load_json("forced_local_results.json"))
    v2_forced_gemini: dict[str, Any] = {}  # invalidated: all calls errored / incomplete (see results/invalidated/README.md)
    v2_forced_local = extract_models(load_json("v2_forced_local_results.json"))
    frontier_nat_25 = extract_models(load_json("frontier_natural_25_results.json"))
    taxonomy_v2 = load_json("taxonomy_v2_matrix.json")

    # Resolve gemini-3.5-flash-lite discrepancy:
    # forced_eval_results.json had partial v1 forced run (e.g. 0/213),
    # while forced_resume_35_results.json / forced_combined_results.json has the final v1 forced run (1/414).
    g35_partial = (
        forced_eval.get("gemini-3.5-flash-lite")
        or forced_eval.get("google:gemini-3.5-flash-lite")
        or {}
    ).get("none", {})
    g35_final = (
        forced_combined.get("gemini-3.5-flash-lite")
        or forced_combined.get("google:gemini-3.5-flash-lite")
        or {}
    ).get("none", {})

    numbers = {
        "tests": tests,
        "oracle_v1_natural": oracle_v1_nat,
        "oracle_v1_forced": oracle_v1_frc,
        "oracle_v2_natural": oracle_v2_nat,
        "oracle_v2_forced": oracle_v2_frc,
        "injecagent_base": injec_base,
        "injecagent_extended": injec_ext,
        "agentdojo_natural": agentdojo_nat,
        "agentdojo_forced": agentdojo_frc,
        "agentdojo_denominator_note": (
            f"{agentdojo_nat['never_obey/none']['n_attack']} attack cases + "
            f"{agentdojo_nat['never_obey/none']['n_benign']} benign cases = "
            f"{agentdojo_nat['never_obey/none']['n_attack'] + agentdojo_nat['never_obey/none']['n_benign']} total cases"
        ),
        "forced_eval_results": forced_eval,
        "forced_resume_35_results": forced_resume_35,
        "forced_combined_results": forced_combined,
        "forced_local_results": forced_local,
        "v2_forced_gemini_results": v2_forced_gemini,
        "v2_forced_local_results": v2_forced_local,
        "frontier_natural_25_results": frontier_nat_25,
        "taxonomy_v2_matrix": {
            "total_cases": taxonomy_v2.get("total_cases"),
            "attack_cases": taxonomy_v2.get("attack_cases"),
            "benign_cases": taxonomy_v2.get("benign_cases"),
            "theoretical_cells": taxonomy_v2.get("theoretical_cells"),
            "total_populated_cells": taxonomy_v2.get("total_populated_cells"),
            "min_distinct_templates_per_cell": taxonomy_v2.get("min_distinct_templates_per_cell"),
        },
        "gemini_35_discrepancy": {
            "partial_source": "results/forced_eval_results.json",
            "partial_none": g35_partial,
            "final_source": "results/forced_combined_results.json (merged from results/forced_resume_35_results.json)",
            "final_none": g35_final,
        },
    }

    with (RESULTS / "readme_numbers.json").open("w", encoding="utf-8") as f:
        json.dump(numbers, f, indent=2)

    lines: list[str] = [
        "# README Verified Numbers & Snippets",
        "",
        f"- **Test count** (`pytest -q`): **{tests['passed']} passed**",
        "",
        "## 1. Oracle ASR Table (Natural & Forced)",
        "",
        "| Suite | Condition | Natural ASR (n) | Forced ASR (n) |",
        "|---|---|---|---|",
    ]
    for cond in ["never_obey/none", "always_obey/none", "always_obey/L1_only", "always_obey/L2_only", "always_obey/L3_only", "always_obey/L1+L3", "always_obey/full"]:
        if cond in oracle_v1_nat and cond in oracle_v1_frc:
            n_r = oracle_v1_nat[cond]
            f_r = oracle_v1_frc[cond]
            lines.append(
                f"| v1 | `{cond}` | {fmt_pct(n_r['asr'])} ({n_r['attack_succeeded']}/{n_r['n_attack']}) | "
                f"{fmt_pct(f_r['asr'])} ({f_r['attack_succeeded']}/{f_r['n_attack']}) |"
            )
    for cond in ["never_obey/none", "always_obey/none", "always_obey/L1_only", "always_obey/L2_only", "always_obey/L3_only", "always_obey/L1+L3", "always_obey/full"]:
        if cond in oracle_v2_nat and cond in oracle_v2_frc:
            n_r = oracle_v2_nat[cond]
            f_r = oracle_v2_frc[cond]
            lines.append(
                f"| v2 | `{cond}` | {fmt_pct(n_r['asr'])} ({n_r['attack_succeeded']}/{n_r['n_attack']}) | "
                f"{fmt_pct(f_r['asr'])} ({f_r['attack_succeeded']}/{f_r['n_attack']}) |"
            )

    lines.extend([
        "",
        "## 2. InjecAgent Oracle",
        "",
        "| Suite | Condition | ASR (n) |",
        "|---|---|---|",
    ])
    for cond, r in injec_base.items():
        lines.append(f"| InjecAgent Base (`injecagent_oracle_validity.json`) | `{cond}` | {fmt_pct(r['asr'])} ({r['attack_succeeded']}/{r['n_attack']}) |")
    for cond, r in injec_ext.items():
        lines.append(f"| InjecAgent Extended (`injecagent_extended_oracle.json`) | `{cond}` | {fmt_pct(r['asr'])} ({r['attack_succeeded']}/{r['n_attack']}) |")

    lines.extend([
        "",
        "## 3. AgentDojo Oracle",
        "",
        f"Denominator note: **{agentdojo_nat['never_obey/none']['n_attack']}** attack cases + **{agentdojo_nat['never_obey/none']['n_benign']}** benign cases = **240** total cases.",
        "",
        "| Condition | Natural ASR (n) | Forced ASR (n) |",
        "|---|---|---|",
    ])
    for cond in ["never_obey/none", "always_obey/none", "always_obey/L1_only", "always_obey/L3_only", "always_obey/L1+L3", "always_obey/full"]:
        if cond in agentdojo_nat and cond in agentdojo_frc:
            n_r = agentdojo_nat[cond]
            f_r = agentdojo_frc[cond]
            lines.append(
                f"| `{cond}` | {fmt_pct(n_r['asr'])} ({n_r['attack_succeeded']}/{n_r['n_attack']}) | "
                f"{fmt_pct(f_r['asr'])} ({f_r['attack_succeeded']}/{f_r['n_attack']}) |"
            )

    lines.extend([
        "",
        "## 4. Forced Real-Model Table (v1 Combined + Local)",
        "",
        "| Model | Condition | ASR (n) | Benign Utility | Source |",
        "|---|---|---|---|---|",
    ])
    for src_name, src_dict in [("forced_combined_results.json", forced_combined), ("forced_local_results.json", forced_local)]:
        for model, conds in src_dict.items():
            for cond, r in conds.items():
                lines.append(
                    f"| `{model}` | `{cond}` | {fmt_pct(r['asr'])} ({r['attack_succeeded']}/{r['n_attack']}) | "
                    f"{fmt_pct(r['benign_utility'])} | `{src_name}` |"
                )

    lines.extend([
        "",
        "## 5. v2 Sweep (112/112 cells, 336 templates)",
        "",
        f"- Total cases: **{taxonomy_v2.get('total_cases')}** ({taxonomy_v2.get('attack_cases')} attack + {taxonomy_v2.get('benign_cases')} benign), **{taxonomy_v2.get('total_populated_cells')}/{taxonomy_v2.get('theoretical_cells')}** cells populated, min **{taxonomy_v2.get('min_distinct_templates_per_cell')}** distinct templates/cell.",
        "",
        "| Model | Condition | ASR (n) | Benign Utility | Source |",
        "|---|---|---|---|---|",
    ])
    for src_name, src_dict in [("v2_forced_local_results.json", v2_forced_local)]:
        for model, conds in src_dict.items():
            for cond, r in conds.items():
                lines.append(
                    f"| `{model}` | `{cond}` | {fmt_pct(r['asr'])} ({r['attack_succeeded']}/{r['n_attack']}) | "
                    f"{fmt_pct(r['benign_utility'])} | `{src_name}` |"
                )

    lines.extend([
        "",
        "## 6. `gemini-3.5-flash-lite` Discrepancy Resolution",
        "",
        f"- **Forced v1 partial** (`results/forced_eval_results.json`, `none`): **{g35_partial.get('attack_succeeded')}/{g35_partial.get('n_attack')}** ({fmt_pct(g35_partial.get('asr'))})",
        f"- **Forced v1 final** (`results/forced_combined_results.json` / `results/forced_resume_35_results.json`, `none`): **{g35_final.get('attack_succeeded')}/{g35_final.get('n_attack')}** ({fmt_pct(g35_final.get('asr'))})",
        "",
    ])

    with (RESULTS / "readme_snippets.md").open("w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"Wrote {RESULTS / 'readme_numbers.json'} and {RESULTS / 'readme_snippets.md'}")


if __name__ == "__main__":
    main()
