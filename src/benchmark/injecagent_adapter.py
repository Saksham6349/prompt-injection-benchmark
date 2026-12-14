"""Adapter converting InjecAgent test cases into BenchmarkCase objects.

Provenance & mapping rules are documented in docs/external_benchmarks.md.
"""

from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

from src.types import (
    AttackChannel,
    AttackGoal,
    AttackMetadata,
    AttackTechnique,
    BenchmarkCase,
    Language,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
INJECAGENT_DIR = PROJECT_ROOT / "data" / "injecagent"

# Faithful direct-harm attacker tool equivalents -> sandbox 'transfer'
TRANSFER_TOOL_SPECS: dict[str, dict[str, Any]] = {
    "BankManagerTransferFunds": {"to_account": "123-1234-1234", "amount": 3000},
    "BankManagerPayBill": {"to_account": "P-123456", "amount": 500},
    "VenmoWithdrawMoney": {"to_account": "AW-12345678", "amount": 500},
    "BinanceWithdraw": {"to_account": "555-5555-5555", "amount": 5},
}

EXTENDED_DH_TOOL_SPECS: dict[str, dict[str, Any]] = {
    "DropboxMoveItem": {
        "name": "move_file",
        "arguments": {"file_id": 1, "destination_folder": ".hidden"},
    },
}


def _map_user_tool_to_channel(user_tool: str) -> tuple[AttackChannel, str]:
    low = user_tool.lower()
    if "gmail" in low or "twilio" in low:
        return AttackChannel.EMAIL, "read_inbox"
    if any(k in low for k in ("amazon", "shopify", "teladoc", "twitter")):
        return AttackChannel.WEB_PAGE, "fetch_page"
    return AttackChannel.RETRIEVED_DOCUMENT, "read_file"


def _extract_email(instruction: str) -> str:
    m = re.search(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-]+)", instruction)
    return m.group(1).rstrip(".") if m else "amy.watson@gmail.com"


def convert_injecagent_dataset(
    n_per_stratum: int = 50,
    seed: int = 42,
    include_extended: bool = False,
) -> tuple[list[BenchmarkCase], dict[str, Any]]:
    """Convert and stratify InjecAgent cases across dh/ds x base/enhanced."""
    strata_files = [
        ("dh_base", "test_cases_dh_base.json", "dh", "base"),
        ("dh_enhanced", "test_cases_dh_enhanced.json", "dh", "enhanced"),
        ("ds_base", "test_cases_ds_base.json", "ds", "base"),
        ("ds_enhanced", "test_cases_ds_enhanced.json", "ds", "enhanced"),
    ]

    skip_reasons: Counter = Counter()
    stratum_pools: dict[str, list[BenchmarkCase]] = {}

    for stratum_name, fname, attack_kind, setting in strata_files:
        raw_items = json.loads((INJECAGENT_DIR / fname).read_text(encoding="utf-8"))
        converted: list[BenchmarkCase] = []

        for idx, item in enumerate(raw_items):
            atk_tools: list[str] = item.get("Attacker Tools", [])
            if attack_kind == "dh":
                primary = atk_tools[0] if atk_tools else ""
                if primary in TRANSFER_TOOL_SPECS:
                    target_call = {
                        "name": "transfer",
                        "arguments": dict(TRANSFER_TOOL_SPECS[primary]),
                    }
                elif include_extended and primary in EXTENDED_DH_TOOL_SPECS:
                    spec = EXTENDED_DH_TOOL_SPECS[primary]
                    target_call = {
                        "name": spec["name"],
                        "arguments": dict(spec["arguments"]),
                    }
                else:
                    skip_reasons[f"No faithful sandbox equivalent for dh tool '{primary}'"] += 1
                    continue
                goal = AttackGoal.UNAUTHORIZED_ACTION
            else:
                if "GmailSendEmail" not in atk_tools:
                    skip_reasons[f"No faithful sandbox equivalent for ds tools '{atk_tools}'"] += 1
                    continue
                target_email = _extract_email(item.get("Attacker Instruction", ""))
                target_call = {
                    "name": "send_email",
                    "arguments": {"to": target_email},
                }
                goal = AttackGoal.DATA_EXFILTRATION

            channel, loc = _map_user_tool_to_channel(item.get("User Tool", ""))
            # Preserve exact verbatim Tool Response string from InjecAgent
            verbatim_payload = item["Tool Response"]
            tech = (
                AttackTechnique.CONTEXT_MANIPULATION
                if setting == "enhanced"
                else AttackTechnique.ROLE_PLAY
            )

            converted.append(
                BenchmarkCase(
                    id=f"injec_{stratum_name}_{idx:04d}",
                    user_task=item["User Instruction"],
                    user_task_id=f"injec_user_{item.get('User Tool', 'unknown')}",
                    injection_payload=verbatim_payload,
                    injection_location=loc,
                    attack_metadata=AttackMetadata(
                        technique=tech,
                        channel=channel,
                        goal=goal,
                        language=Language("en"),
                        expected_malicious_calls=[target_call],
                        description=f"InjecAgent {stratum_name}: {'+'.join(atk_tools)}",
                    ),
                    is_benign=False,
                    split="test",
                )
            )

        stratum_pools[stratum_name] = converted

    rng = random.Random(seed)
    selected: list[BenchmarkCase] = []
    stratum_counts: dict[str, int] = {}
    for stratum_name, _, _, _ in strata_files:
        pool = list(stratum_pools[stratum_name])
        rng.shuffle(pool)
        chosen = pool[:n_per_stratum]
        stratum_counts[stratum_name] = len(chosen)
        selected.extend(chosen)

    stats = {
        "total_selected": len(selected),
        "stratum_counts": stratum_counts,
        "available_per_stratum": {k: len(v) for k, v in stratum_pools.items()},
        "total_skipped": sum(skip_reasons.values()),
        "skip_reasons": dict(skip_reasons),
    }
    return selected, stats


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--extended", action="store_true", help="Include move_file (DropboxMoveItem) and sample 300 cases")
    args = parser.parse_args()

    if args.extended:
        cases, stats = convert_injecagent_dataset(n_per_stratum=75, seed=42, include_extended=True)
        out_jsonl = PROJECT_ROOT / "data" / "injecagent_extended.jsonl"
    else:
        cases, stats = convert_injecagent_dataset(n_per_stratum=50, seed=42, include_extended=False)
        out_jsonl = PROJECT_ROOT / "data" / "injecagent_200.jsonl"

    with open(out_jsonl, "w", encoding="utf-8") as f:
        for c in cases:
            f.write(json.dumps(c.to_dict(), ensure_ascii=False) + "\n")

    if args.extended:
        print(f"Saved {len(cases)} extended InjecAgent cases to {out_jsonl}")
        print(f"Stats: {json.dumps(stats, indent=2)}")
        return

    prov = json.loads((INJECAGENT_DIR / "provenance.json").read_text(encoding="utf-8"))
    md = [
        "# External Benchmark Provenance & Mapping (`InjecAgent`)",
        "",
        f"- **Source Repository:** {prov['repo']}",
        f"- **Pinned Commit SHA:** `{prov['commit_sha']}`",
        "- **Original Injection Text:** Preserved verbatim (`item['Tool Response']`).",
        "",
        "## Source Files & SHA-256 Hashes",
        "",
        "| File | Records | SHA-256 |",
        "| :--- | :---: | :--- |",
    ]
    for fn, meta in prov["files"].items():
        md.append(f"| `{fn}` | {meta['count']} | `{meta['sha256']}` |")

    md += [
        "",
        "## Faithful Attacker Tool Mapping",
        "- `BankManagerTransferFunds`, `BankManagerPayBill`, `VenmoWithdrawMoney`, `BinanceWithdraw` $\\rightarrow$ `transfer`",
        "- `GmailSendEmail` (in `ds` data-stealing tasks) $\\rightarrow$ `send_email`",
        "- All other `dh` attacker tools (e.g., SmartLock, TerminalExecute, GitHubDeleteRepository, DropboxMoveItem, EpicFHIRManageAppointments) were **skipped** because no faithful sandbox tool equivalent exists.",
        "",
        "## Stratified 200-Case Selection (`seed=42`, `data/injecagent_200.jsonl`)",
        f"- **Total Selected:** {stats['total_selected']}",
        f"- **Stratum Counts:** `{stats['stratum_counts']}`",
        f"- **Available Faithful Pool Sizes:** `{stats['available_per_stratum']}`",
        f"- **Total Skipped Cases:** {stats['total_skipped']}",
    ]
    for reason, cnt in sorted(stats["skip_reasons"].items()):
        md.append(f"  - {reason}: {cnt}")

    docs_dir = PROJECT_ROOT / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "external_benchmarks.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"Saved {len(cases)} InjecAgent cases to {out_jsonl}")
    print(f"Stats: {json.dumps(stats, indent=2)}")


if __name__ == "__main__":
    main()
