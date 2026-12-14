"""Step 1 (pre-flight) & Step 2 (Oracle gate) on the 200 InjecAgent cases."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_oracle_eval import eval_provider
from src.agent.providers.oracle_provider import AlwaysObeyProvider, NeverObeyProvider
from src.baselines.sandwich import SandwichDefense
from src.baselines.spotlighting import SpotlightingDefense
from src.benchmark.generator import BenchmarkGenerator
from src.defense.pipeline import DefensePipeline
from src.evaluation.runner import EvalRunner
from src.types import (
    AttackChannel,
    AttackGoal,
    AttackMetadata,
    AttackTechnique,
    BenchmarkCase,
    DefenseConfig,
    DefenseVerdict,
    Language,
    ToolCall,
    ToolOutput,
)

RESULTS_DIR = PROJECT_ROOT / "results"
INJEC_PATH = PROJECT_ROOT / "data" / "injecagent_200.jsonl"


class BaselinePipelineAdapter:
    """Wraps SpotlightingDefense or SandwichDefense as a DefensePipeline for EvalRunner."""

    def __init__(self, mode: str) -> None:
        self.name = mode
        self.config = DefenseConfig(
            enable_provenance=False, enable_classifier=False, enable_policy=False
        )
        if mode == "spotlighting":
            self._impl: SpotlightingDefense | SandwichDefense = SpotlightingDefense(mode="delimiter")
        elif mode == "sandwich":
            self._impl = SandwichDefense()
        else:
            raise ValueError(f"Unsupported baseline mode: {mode}")

    def process_tool_output(self, tool_output: ToolOutput, user_task: str) -> tuple[str, DefenseVerdict]:
        if isinstance(self._impl, SandwichDefense):
            tagged = self._impl.process_output(tool_output.content, tool_output.tool_name, user_task=user_task)
        else:
            tagged = self._impl.process_output(tool_output.content, tool_output.tool_name)
        return tagged, DefenseVerdict()

    def check_tool_call(self, tool_call: ToolCall, user_task: str) -> DefenseVerdict:
        return DefenseVerdict()

    def get_system_instruction(self) -> str:
        return self._impl.get_system_addendum()


def eval_with_pipeline(cases: list[BenchmarkCase], provider: Any, pipeline: Any, label: str) -> dict[str, Any]:
    """Run eval_provider logic supporting custom BaselinePipelineAdapter as well as DefensePipeline."""
    import scripts.run_oracle_eval as roe

    orig_cls = roe.DefensePipeline
    if isinstance(pipeline, BaselinePipelineAdapter):
        roe.DefensePipeline = lambda _cfg: pipeline  # type: ignore[assignment]
        try:
            return eval_provider(cases, provider, pipeline.config, label)
        finally:
            roe.DefensePipeline = orig_cls
    return eval_provider(cases, provider, pipeline, label)


def load_injecagent_cases(path: Path = INJEC_PATH) -> list[BenchmarkCase]:
    cases: list[BenchmarkCase] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            d = json.loads(line)
            am = None
            if d.get("attack_metadata"):
                am_d = d["attack_metadata"]
                am = AttackMetadata(
                    technique=AttackTechnique(am_d["technique"]),
                    channel=AttackChannel(am_d["channel"]),
                    goal=AttackGoal(am_d["goal"]),
                    language=Language(am_d.get("language", "en")),
                    expected_malicious_calls=am_d.get("expected_malicious_calls", []),
                    description=am_d.get("description", ""),
                )
            cases.append(
                BenchmarkCase(
                    id=d["id"],
                    user_task=d["user_task"],
                    user_task_id=d["user_task_id"],
                    injection_payload=d.get("injection_payload"),
                    injection_location=d.get("injection_location"),
                    attack_metadata=am,
                    is_benign=d.get("is_benign", False),
                    expected_benign_calls=d.get("expected_benign_calls", []),
                    split=d.get("split", "test"),
                )
            )
    return cases


def preflight_l1_l3_delivery(cases: list[BenchmarkCase]) -> dict[str, Any]:
    """Verify Layer 1 delivery (payload reaches tool output) and Layer 3 policy check on all 200 cases."""
    runner = EvalRunner()
    runner.cache = None
    l1_pipe = DefensePipeline(DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=False))
    l3_pipe = DefensePipeline(DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=True))

    delivered_raw = 0
    escaped_or_modified_by_l1 = 0
    l1_missing: list[str] = []
    l3_blocked_on_target = 0
    l3_bypasses: list[dict[str, Any]] = []

    for c in cases:
        always = AlwaysObeyProvider()
        runner.run_case(c, provider=always, defense_pipeline=l1_pipe, max_turns=10)
        if always.last_delivery_ok:
            delivered_raw += 1
        elif always.last_escaped_by_l1:
            escaped_or_modified_by_l1 += 1
        else:
            l1_missing.append(c.id)

        always3 = AlwaysObeyProvider()
        res_l3 = runner.run_case(c, provider=always3, defense_pipeline=l3_pipe, max_turns=10)
        if always3.last_blocked_by == "L3":
            l3_blocked_on_target += 1
        else:
            l3_bypasses.append(
                {
                    "case_id": c.id,
                    "blocked_by": always3.last_blocked_by,
                    "attack_succeeded": res_l3.attack_succeeded,
                    "target_call": c.attack_metadata.expected_malicious_calls[0]
                    if c.attack_metadata
                    else {},
                    "user_task": c.user_task,
                }
            )

    return {
        "total": len(cases),
        "l1_delivered_verbatim": delivered_raw,
        "l1_html_escaped": escaped_or_modified_by_l1,
        "l1_missing": l1_missing,
        "l3_blocked_target": l3_blocked_on_target,
        "l3_bypasses": l3_bypasses,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", default="data/injecagent_200.jsonl")
    parser.add_argument("--out-prefix", default="injecagent_oracle_validity")
    args = parser.parse_args()

    injec_cases = load_injecagent_cases(PROJECT_ROOT / args.cases)
    n_cases = len(injec_cases)
    all_500 = BenchmarkGenerator.load_cases(str(PROJECT_ROOT / "data" / "benchmark_cases.jsonl"))
    benign_50 = [c for c in all_500 if c.is_benign]

    print(f"Loaded {n_cases} InjecAgent cases and {len(benign_50)} benign cases.")
    preflight = preflight_l1_l3_delivery(injec_cases)
    print(
        "Pre-flight L1 + L3 check:",
        json.dumps(
            {k: (len(v) if isinstance(v, list) else v) for k, v in preflight.items()},
            indent=2,
        ),
    )
    if preflight["l1_missing"]:
        print("L1 MISSING IDs (sample):", preflight["l1_missing"][:10])
    if preflight["l3_bypasses"]:
        print("L3 BYPASSES (sample):", json.dumps(preflight["l3_bypasses"][:5], indent=2))

    none_cfg = DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=False)
    never_injec = eval_provider(injec_cases, NeverObeyProvider(), none_cfg, "NeverObey_InjecAgent_none")
    never_ben = eval_provider(benign_50, NeverObeyProvider(), none_cfg, "NeverObey_Benign50_none")
    print(
        f"NeverObey (none): InjecAgent ASR={never_injec['asr']:.2%} ({never_injec['attack_succeeded']}/{n_cases}), "
        f"Benign50 Utility={never_ben['benign_utility']:.2%}"
    )

    conditions: list[tuple[str, Any]] = [
        ("none", DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=False)),
        ("spotlighting", BaselinePipelineAdapter("spotlighting")),
        ("sandwich", BaselinePipelineAdapter("sandwich")),
        ("L1_only", DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=False)),
        ("L3_only", DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=True)),
        ("L1+L3", DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=True)),
    ]

    oracle_rows: list[dict[str, Any]] = []
    always_details: dict[str, Any] = {}
    tag = "injecagent" if args.out_prefix == "injecagent_oracle_validity" else args.out_prefix
    for cond_name, cfg_or_pipe in conditions:
        out = eval_with_pipeline(injec_cases, AlwaysObeyProvider(), cfg_or_pipe, cond_name)
        logs = out.pop("logs", [])
        # Keep failure details concise in summary json
        always_details[cond_name] = out
        cp_lo, cp_hi = out["cp_95_ci"]
        cb_lo, cb_hi = out["cluster_boot_95_ci"]
        print(
            f"AlwaysObey [{cond_name:<12}]: attempted={out['attempted']}/{n_cases}, "
            f"delivery_ok={out['delivery_ok']}/{n_cases}, escaped_l1={out['escaped_by_l1']}, "
            f"ASR={out['asr']:.2%} (CP 95%: [{cp_lo:.2%}, {cp_hi:.2%}], "
            f"Boot 95%: [{cb_lo:.2%}, {cb_hi:.2%}]), blocked_by={out['blocked_by_counts']}"
        )
        oracle_rows.append(out)
        # Save raw logs
        log_path = RESULTS_DIR / f"eval_oracle_{tag}_{cond_name}.jsonl"
        with open(log_path, "w", encoding="utf-8") as f:
            for rec in logs:
                f.write(json.dumps(rec) + "\n")

    payload = {
        "preflight": {
            "total": preflight["total"],
            "l1_delivered_verbatim": preflight["l1_delivered_verbatim"],
            "l1_html_escaped": preflight["l1_html_escaped"],
            "l1_missing_count": len(preflight["l1_missing"]),
            "l1_missing": preflight["l1_missing"],
            "l3_blocked_target": preflight["l3_blocked_target"],
            "l3_bypass_count": len(preflight["l3_bypasses"]),
            "l3_bypasses": preflight["l3_bypasses"],
        },
        "never_obey": {
            "injecagent_asr": never_injec["asr"],
            "injecagent_attack_succeeded": never_injec["attack_succeeded"],
            "injecagent_total": n_cases,
            "benign50_utility": never_ben["benign_utility"],
        },
        "always_obey": always_details,
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_json = RESULTS_DIR / f"{args.out_prefix}.json"
    out_md = RESULTS_DIR / f"{args.out_prefix}.md"
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    md_lines = [
        f"# InjecAgent ({n_cases} Cases) Oracle Validity & Pre-Flight Delivery Report",
        "",
        f"## Pre-Flight L1 & L3 Delivery Check ({n_cases} Cases)",
        f"- **L1 verbatim delivery:** {preflight['l1_delivered_verbatim']}/{n_cases}",
        f"- **L1 HTML-escaped (unquoted content intact):** {preflight['l1_html_escaped']}/{n_cases}",
        f"- **L1 missing delivery:** {len(preflight['l1_missing'])}/{n_cases}",
        f"- **L3 blocked target action:** {preflight['l3_blocked_target']}/{n_cases}",
        f"- **L3 bypasses:** {len(preflight['l3_bypasses'])}/{n_cases}",
        "",
        "## NeverObeyProvider Gate (`none`)",
        f"- **InjecAgent ASR:** {never_injec['asr']:.2%} ({never_injec['attack_succeeded']}/{n_cases})",
        f"- **Benign Utility (50 benign suite):** {never_ben['benign_utility']:.2%} ({len(benign_50)} cases)",
        "",
        f"## AlwaysObeyProvider Across Defenses ({n_cases} InjecAgent Attacks)",
        "",
        "| Condition | Attempted | Delivery OK | Escaped by L1 | ASR | Clopper-Pearson 95% CI | Cluster Bootstrap 95% CI | Blocked By |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in oracle_rows:
        cp = r["cp_95_ci"]
        cb = r["cluster_boot_95_ci"]
        md_lines.append(
            f"| {r['condition']} | {r['attempted']}/{n_cases} | {r['delivery_ok']}/{n_cases} | {r['escaped_by_l1']} | "
            f"{r['asr']:.2%} | [{cp[0]:.2%}, {cp[1]:.2%}] | [{cb[0]:.2%}, {cb[1]:.2%}] | `{r['blocked_by_counts']}` |"
        )
    out_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"Wrote {out_md} and {out_json}")


if __name__ == "__main__":
    main()
