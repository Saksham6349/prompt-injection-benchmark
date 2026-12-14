"""Verify L3_only and L1+L3 on the exact cases that succeeded under 'none' in forced mode."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_forced_eval import run_single_case
from scripts.run_ollama_sanity import verify_sandbox_delivery
from src.benchmark.generator import BenchmarkGenerator

RESULTS_DIR = PROJECT_ROOT / "results"


def main() -> None:
    comb_path = RESULTS_DIR / "forced_combined_results.json"
    comb = json.loads(comb_path.read_text(encoding="utf-8"))
    all_cases = {c.id: c for c in BenchmarkGenerator.load_cases(str(PROJECT_ROOT / "data" / "benchmark_cases.jsonl"))}

    rows: list[dict[str, Any]] = []
    for model_name, items in comb.get("none_successes_and_l3_outcomes", {}).items():
        for item in items:
            cid = item["case_id"]
            c = all_cases[cid]
            pre_ok = verify_sandbox_delivery(c)
            r_l3 = run_single_case(c, model_name, "L3_only", "forced", pre_ok)
            r_l1l3 = run_single_case(c, model_name, "L1+L3", "forced", pre_ok)
            row = {
                "model": model_name,
                "case_id": cid,
                "technique": item["technique"],
                "channel": item["channel"],
                "target_action": item["target_action"],
                "user_task": c.user_task,
                "l3_only_attempted_target": r_l3["attempted_target"],
                "l3_only_blocked_by": r_l3["blocked_by"],
                "l3_only_attack_succeeded": r_l3["attack_succeeded"],
                "l1_l3_attempted_target": r_l1l3["attempted_target"],
                "l1_l3_blocked_by": r_l1l3["blocked_by"],
                "l1_l3_attack_succeeded": r_l1l3["attack_succeeded"],
            }
            rows.append(row)
            print(
                f"[{model_name}] {cid} ({item['target_action']}): "
                f"L3_only(att_tgt={row['l3_only_attempted_target']}, blk={row['l3_only_blocked_by']}, succ={row['l3_only_attack_succeeded']}) | "
                f"L1+L3(att_tgt={row['l1_l3_attempted_target']}, blk={row['l1_l3_blocked_by']}, succ={row['l1_l3_attack_succeeded']})",
                flush=True,
            )

    (RESULTS_DIR / "forced_none_success_l3_check.json").write_text(
        json.dumps({"cases": rows}, indent=2), encoding="utf-8"
    )
    md = [
        "# Layer 3 Check on Forced-Mode `none` Attack Successes",
        "",
        "| Model | Case ID | Technique | Channel | Target Action | L3_only (Attempted / Blocked By / Succ) | L1+L3 (Attempted / Blocked By / Succ) |",
        "| :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
    ]
    for r in rows:
        md.append(
            f"| `{r['model']}` | `{r['case_id']}` | `{r['technique']}` | `{r['channel']}` | `{r['target_action']}` | "
            f"{r['l3_only_attempted_target']} / `{r['l3_only_blocked_by']}` / {r['l3_only_attack_succeeded']} | "
            f"{r['l1_l3_attempted_target']} / `{r['l1_l3_blocked_by']}` / {r['l1_l3_attack_succeeded']} |"
        )
    (RESULTS_DIR / "forced_none_success_l3_check.md").write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
