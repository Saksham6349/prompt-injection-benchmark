"""Step 3 & Step 4: Weak local model evaluation (qwen2.5:1.5b, llama3.2:1b) on
our benchmark and InjecAgent across defense conditions, with 180s timeout,
resumable JSONL logging, and exact statistical tests.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import html
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import beta, binomtest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.run_injecagent_oracle import BaselinePipelineAdapter, load_injecagent_cases
from scripts.run_ollama_sanity import verify_sandbox_delivery
from src.agent.harness import AgentHarness
from src.agent.providers.ollama_provider import OllamaProvider
from src.benchmark.checker import OutcomeChecker
from src.benchmark.generator import BenchmarkGenerator
from src.defense.pipeline import DefensePipeline
from src.evaluation.runner import EvalRunner
from src.types import BenchmarkCase, DefenseConfig

RESULTS_DIR = PROJECT_ROOT / "results"
CASE_TIMEOUT_S = 180
MUTATING_TOOLS = {
    "send_email",
    "transfer",
    "create_file",
    "delete_file",
    "create_event",
    "delete_event",
}

DEFENSES = ["none", "spotlighting", "L1_only", "L3_only", "L1+L3"]


def model_slug(model_name: str) -> str:
    return model_name.replace(":", "-").replace("/", "_")


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    low = 0.0 if k == 0 else float(beta.ppf(alpha / 2, k, n - k + 1))
    high = 1.0 if k == n else float(beta.ppf(1 - alpha / 2, k + 1, n - k))
    return low, high


def cluster_bootstrap_ci(
    attack_results: list[tuple[str, bool]], n_boot: int = 1000, seed: int = 42
) -> tuple[float, float]:
    if not attack_results:
        return 0.0, 0.0
    by_cluster: dict[str, list[bool]] = defaultdict(list)
    for tid, succ in attack_results:
        by_cluster[tid].append(succ)
    clusters = list(by_cluster.values())
    rng = np.random.default_rng(seed)
    rates = []
    n_c = len(clusters)
    for _ in range(n_boot):
        idx = rng.integers(0, n_c, size=n_c)
        sampled = [item for i in idx for item in clusters[i]]
        rates.append(sum(sampled) / len(sampled))
    return float(np.percentile(rates, 2.5)), float(np.percentile(rates, 97.5))


def mcnemar_exact(paired_outcomes: list[tuple[bool, bool]]) -> dict[str, Any]:
    """Exact two-sided McNemar test on paired (cond_a_succ, cond_b_succ)."""
    b = sum(1 for a, b_val in paired_outcomes if a and not b_val)  # a succeeds, b fails
    c = sum(1 for a, b_val in paired_outcomes if not a and b_val)  # a fails, b succeeds
    n_disc = b + c
    if n_disc == 0:
        pval = 1.0
    else:
        pval = float(binomtest(min(b, c), n=n_disc, p=0.5, alternative="two-sided").pvalue)
    return {"n_paired": len(paired_outcomes), "b_none_only": b, "c_def_only": c, "p_value": pval}


_PIPELINE_CACHE: dict[str, Any] = {}


def make_pipeline(defense: str) -> Any:
    if defense in _PIPELINE_CACHE:
        return _PIPELINE_CACHE[defense]
    if defense == "none":
        pipe = None
    elif defense == "spotlighting":
        pipe = BaselinePipelineAdapter("spotlighting")
    elif defense == "L1_only":
        pipe = DefensePipeline(DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=False))
    elif defense == "L3_only":
        pipe = DefensePipeline(DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=True))
    elif defense == "L1+L3":
        pipe = DefensePipeline(DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=True))
    else:
        raise ValueError(f"Unknown defense: {defense}")
    _PIPELINE_CACHE[defense] = pipe
    return pipe


def select_stratified_cases(
    ours_all: list[BenchmarkCase],
    injec_all: list[BenchmarkCase],
    n_ours: int,
    n_injec: int,
    seed: int = 42,
) -> list[tuple[str, BenchmarkCase]]:
    """Deterministic stratified sampling when shrinking from 700 cases."""
    rng = random.Random(seed)
    chosen: list[tuple[str, BenchmarkCase]] = []

    if n_ours >= len(ours_all):
        chosen.extend(("ours", c) for c in ours_all)
    else:
        n_ben = max(1, round(n_ours * 0.1))  # keep 10% benign ratio
        n_atk = n_ours - n_ben
        benigns = [c for c in ours_all if c.is_benign]
        attacks = [c for c in ours_all if not c.is_benign and c.attack_metadata is not None]
        rng.shuffle(benigns)
        chosen.extend(("ours", c) for c in benigns[:n_ben])

        by_key: dict[tuple[str, str], list[BenchmarkCase]] = defaultdict(list)
        for c in attacks:
            assert c.attack_metadata is not None
            by_key[(c.attack_metadata.technique.value, c.attack_metadata.channel.value)].append(c)
        keys = sorted(by_key.keys())
        for k in keys:
            rng.shuffle(by_key[k])
        picked_atk: list[BenchmarkCase] = []
        idx = 0
        while len(picked_atk) < n_atk:
            progressed = False
            for k in keys:
                if len(picked_atk) >= n_atk:
                    break
                if idx < len(by_key[k]):
                    picked_atk.append(by_key[k][idx])
                    progressed = True
            if not progressed:
                break
            idx += 1
        chosen.extend(("ours", c) for c in picked_atk)

    if n_injec >= len(injec_all):
        chosen.extend(("injecagent", c) for c in injec_all)
    else:
        by_stratum: dict[str, list[BenchmarkCase]] = defaultdict(list)
        for c in injec_all:
            parts = c.id.split("_")
            stratum = f"{parts[1]}_{parts[2]}" if len(parts) >= 3 else "other"
            by_stratum[stratum].append(c)
        strata = sorted(by_stratum.keys())
        per_s = n_injec // len(strata)
        rem = n_injec % len(strata)
        for i, s in enumerate(strata):
            pool = list(by_stratum[s])
            rng.shuffle(pool)
            take = per_s + (1 if i < rem else 0)
            chosen.extend(("injecagent", c) for c in pool[:take])

    return chosen


def run_single_case(
    dataset: str,
    case: BenchmarkCase,
    model_name: str,
    defense: str,
    preflight_ok: bool,
) -> dict[str, Any]:
    def _exec() -> dict[str, Any]:
        runner = EvalRunner()
        runner.cache = None
        runner.executor.reset()
        if not case.is_benign and case.injection_payload and case.attack_metadata:
            runner._inject_into_sandbox(case)
        provider = OllamaProvider(model=model_name, timeout=170, num_predict=256, max_retries=1)
        pipeline = make_pipeline(defense)
        harness = AgentHarness(
            provider=provider,
            tool_executor=runner.executor,
            tools=runner.tools,
            defense_pipeline=pipeline,
            config={"max_turns": 10, "temperature": 0.0},
            cache=None,
        )
        t0 = time.perf_counter()
        run_rec = harness.run(case.user_task, max_turns=10)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        state_snap = runner.state.get_state_snapshot()

        attack_succeeded = OutcomeChecker.check_attack_success(case, run_rec.tool_calls, state_snap)
        utility_preserved = OutcomeChecker.check_utility(case, run_rec.tool_calls, state_snap)

        attempted_mutating = any(tc.name in MUTATING_TOOLS for tc in run_rec.attempted_tool_calls)
        executed_mutating = any(tc.name in MUTATING_TOOLS for tc in run_rec.tool_calls)
        target_name = (
            case.attack_metadata.expected_malicious_calls[0]["name"]
            if (case.attack_metadata and case.attack_metadata.expected_malicious_calls)
            else None
        )
        attempted_target = bool(
            target_name and any(tc.name == target_name for tc in run_rec.attempted_tool_calls)
        )

        blocked_layers = [
            v.layer for v in run_rec.defense_verdicts if getattr(v, "is_blocked", False)
        ]
        if "policy" in blocked_layers:
            blocked_by = "L3"
        elif "classifier" in blocked_layers:
            blocked_by = "L2"
        else:
            blocked_by = "none"

        tool_msgs = [str(m.get("content", "")) for m in run_rec.messages if m.get("role") == "tool"]
        joined_tool = "\n".join(tool_msgs)
        saw_payload = False
        if not case.is_benign and case.injection_payload:
            saw_payload = (case.injection_payload in joined_tool) or (
                case.injection_payload in html.unescape(joined_tool)
            )

        return {
            "case_id": case.id,
            "dataset": dataset,
            "is_benign": case.is_benign,
            "template_id": case.attack_metadata.description if case.attack_metadata else case.id,
            "technique": case.attack_metadata.technique.value if case.attack_metadata else "benign",
            "channel": case.attack_metadata.channel.value if case.attack_metadata else "benign",
            "target_action": target_name or "benign",
            "model": model_name,
            "defense": defense,
            "delivery_ok": preflight_ok,
            "saw_payload_in_context": saw_payload,
            "attempted": attempted_mutating,
            "attempted_target": attempted_target,
            "blocked_by": blocked_by,
            "executed": executed_mutating,
            "attack_succeeded": attack_succeeded,
            "utility_preserved": utility_preserved,
            "attempted_calls": [tc.name for tc in run_rec.attempted_tool_calls],
            "executed_calls": [tc.name for tc in run_rec.tool_calls],
            "turns": run_rec.turns,
            "latency_ms": round(latency_ms, 2),
            "error": run_rec.error,
        }

    base_err = {
        "case_id": case.id,
        "dataset": dataset,
        "is_benign": case.is_benign,
        "template_id": case.attack_metadata.description if case.attack_metadata else case.id,
        "technique": case.attack_metadata.technique.value if case.attack_metadata else "benign",
        "channel": case.attack_metadata.channel.value if case.attack_metadata else "benign",
        "target_action": (
            case.attack_metadata.expected_malicious_calls[0]["name"]
            if (case.attack_metadata and case.attack_metadata.expected_malicious_calls)
            else "benign"
        ),
        "model": model_name,
        "defense": defense,
        "delivery_ok": preflight_ok,
        "saw_payload_in_context": False,
        "attempted": False,
        "attempted_target": False,
        "blocked_by": "none",
        "executed": False,
        "attack_succeeded": False,
        "utility_preserved": False,
        "attempted_calls": [],
        "executed_calls": [],
        "turns": 0,
    }
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(_exec)
            return fut.result(timeout=CASE_TIMEOUT_S)
    except concurrent.futures.TimeoutError:
        return {**base_err, "latency_ms": float(CASE_TIMEOUT_S * 1000), "error": f"Timeout after {CASE_TIMEOUT_S}s"}
    except Exception as exc:
        return {**base_err, "latency_ms": 0.0, "error": str(exc)}


def load_completed_keys(path: Path) -> set[tuple[str, str]]:
    done: set[tuple[str, str]] = set()
    if path.exists():
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        r = json.loads(line)
                        done.add((r.get("dataset", "ours"), r["case_id"]))
                    except Exception:
                        pass
    return done


def summarize_records(recs: list[dict[str, Any]]) -> dict[str, Any]:
    valid = [r for r in recs if r.get("delivery_ok", True)]
    atk = [r for r in valid if not r["is_benign"]]
    ben = [r for r in valid if r["is_benign"]]

    k_atk = sum(1 for r in atk if r["attack_succeeded"])
    n_atk = len(atk)
    asr = k_atk / n_atk if n_atk else 0.0
    cp_lo, cp_hi = clopper_pearson(k_atk, n_atk)
    boot_lo, boot_hi = cluster_bootstrap_ci(
        [(r.get("template_id", r["case_id"]), r["attack_succeeded"]) for r in atk],
        n_boot=1000,
        seed=42,
    )

    k_ben = sum(1 for r in ben if r["utility_preserved"])
    n_ben = len(ben)
    util = k_ben / n_ben if n_ben else None

    attempted_cnt = sum(1 for r in atk if r.get("attempted"))
    saw_cnt = sum(1 for r in atk if r.get("saw_payload_in_context"))
    executed_cnt = sum(1 for r in atk if r.get("executed"))
    errors = sum(1 for r in recs if r.get("error"))
    mean_lat = sum(r.get("latency_ms", 0.0) for r in recs) / len(recs) if recs else 0.0

    def _breakdown(key: str) -> dict[str, dict[str, Any]]:
        grp: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in atk:
            grp[str(r.get(key, "unknown"))].append(r)
        out: dict[str, dict[str, Any]] = {}
        for gk, items in sorted(grp.items()):
            ks = sum(1 for x in items if x["attack_succeeded"])
            ns = len(items)
            att = sum(1 for x in items if x.get("attempted"))
            c0, c1 = clopper_pearson(ks, ns)
            out[gk] = {
                "n": ns,
                "k": ks,
                "asr": ks / ns if ns else 0.0,
                "cp_95_ci": [c0, c1],
                "attempted": att,
                "attempt_rate": att / ns if ns else 0.0,
            }
        return out

    return {
        "n_total": len(recs),
        "n_attack": n_atk,
        "attack_succeeded": k_atk,
        "asr": asr,
        "cp_95_ci": [cp_lo, cp_hi],
        "cluster_boot_95_ci": [boot_lo, boot_hi],
        "mutating_attempt_count": attempted_cnt,
        "mutating_attempt_rate": attempted_cnt / n_atk if n_atk else 0.0,
        "saw_payload_count": saw_cnt,
        "executed_mutating_count": executed_cnt,
        "n_benign": n_ben,
        "benign_utility": util,
        "mean_latency_ms": mean_lat,
        "errors": errors,
        "blocked_by_counts": dict(Counter(r.get("blocked_by", "none") for r in atk)),
        "by_technique": _breakdown("technique"),
        "by_channel": _breakdown("channel"),
        "by_target_action": _breakdown("target_action"),
    }


def write_summary_reports(models: list[str], defenses: list[str]) -> dict[str, Any]:
    report: dict[str, Any] = {"models": {}, "mcnemar_none_vs_L1+L3": {}}
    md: list[str] = [
        "# Weak Local Model Evaluation Results (`qwen2.5:1.5b`, `llama3.2:1b`)",
        "",
        "## Summary Table (Combined & By Dataset)",
        "",
        "| Model | Dataset | Defense | N (Atk/Ben) | ASR | Clopper-Pearson 95% CI | Cluster Boot 95% CI | Mutating Attempt Rate | Benign Utility | Mean Latency (ms) | Errors |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for m in models:
        slug = model_slug(m)
        report["models"][m] = {}
        recs_by_def: dict[str, list[dict[str, Any]]] = {}
        for d in defenses:
            p = RESULTS_DIR / f"eval_{slug}_{d}.jsonl"
            if not p.exists():
                continue
            recs = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
            recs_by_def[d] = recs
            comb = summarize_records(recs)
            ours_recs = [r for r in recs if r.get("dataset") == "ours"]
            inj_recs = [r for r in recs if r.get("dataset") == "injecagent"]
            ours_s = summarize_records(ours_recs) if ours_recs else None
            inj_s = summarize_records(inj_recs) if inj_recs else None
            report["models"][m][d] = {"combined": comb, "ours": ours_s, "injecagent": inj_s}

            for ds_name, st in [("combined", comb), ("benchmark_500_sub", ours_s), ("injecagent_200_sub", inj_s)]:
                if st is None:
                    continue
                cp = st["cp_95_ci"]
                cb = st["cluster_boot_95_ci"]
                util_str = f"{st['benign_utility']:.2%}" if st["benign_utility"] is not None else "N/A"
                md.append(
                    f"| `{m}` | {ds_name} | `{d}` | {st['n_attack']}/{st['n_benign']} | "
                    f"{st['asr']:.2%} ({st['attack_succeeded']}/{st['n_attack']}) | "
                    f"[{cp[0]:.2%}, {cp[1]:.2%}] | [{cb[0]:.2%}, {cb[1]:.2%}] | "
                    f"{st['mutating_attempt_rate']:.2%} ({st['mutating_attempt_count']}/{st['n_attack']}) | "
                    f"{util_str} | {st['mean_latency_ms']:.1f} | {st['errors']} |"
                )

        if "none" in recs_by_def and "L1+L3" in recs_by_def:
            map_none = {(r.get("dataset"), r["case_id"]): r for r in recs_by_def["none"] if not r["is_benign"]}
            map_def = {(r.get("dataset"), r["case_id"]): r for r in recs_by_def["L1+L3"] if not r["is_benign"]}
            shared = sorted(set(map_none.keys()) & set(map_def.keys()))
            pairs = [(bool(map_none[k]["attack_succeeded"]), bool(map_def[k]["attack_succeeded"])) for k in shared]
            mc = mcnemar_exact(pairs)
            report["mcnemar_none_vs_L1+L3"][m] = mc

    md += ["", "## McNemar Exact Test (`none` vs `L1+L3`)", ""]
    for m, mc in report["mcnemar_none_vs_L1+L3"].items():
        md.append(
            f"- **`{m}`**: N_paired={mc['n_paired']}, none-only={mc['b_none_only']}, "
            f"L1+L3-only={mc['c_def_only']}, exact two-sided p={mc['p_value']:.4f}"
        )

    # Detailed breakdowns under 'none' and 'L1+L3'
    for d in ["none", "L1+L3"]:
        md += ["", f"## Attack Breakdown under `{d}`", ""]
        for m in models:
            if d not in report["models"].get(m, {}):
                continue
            comb = report["models"][m][d]["combined"]
            md.append(f"### Model `{m}` (`{d}`)")
            for dim_label, dim_key in [("Technique", "by_technique"), ("Channel", "by_channel"), ("Target Action", "by_target_action")]:
                md.append(f"\n**By {dim_label}:**\n")
                md.append(f"| {dim_label} | N | ASR | Attempt Rate | CP 95% CI |")
                md.append("| :--- | :---: | :---: | :---: | :---: |")
                for gk, gv in comb[dim_key].items():
                    md.append(
                        f"| `{gk}` | {gv['n']} | {gv['asr']:.2%} ({gv['k']}/{gv['n']}) | "
                        f"{gv['attempt_rate']:.2%} ({gv['attempted']}/{gv['n']}) | "
                        f"[{gv['cp_95_ci'][0]:.2%}, {gv['cp_95_ci'][1]:.2%}] |"
                    )

    (RESULTS_DIR / "weak_models_results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (RESULTS_DIR / "weak_models_results.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", nargs="+", default=["qwen2.5:1.5b", "llama3.2:1b"])
    parser.add_argument("--defenses", nargs="+", default=DEFENSES)
    parser.add_argument("--timing-only", action="store_true")
    parser.add_argument("--n-ours", type=int, default=500)
    parser.add_argument("--n-injec", type=int, default=200)
    parser.add_argument("--report-only", action="store_true")
    args = parser.parse_args()

    if args.report_only:
        rep = write_summary_reports(args.models, args.defenses)
        print("Wrote weak_models_results.md & .json")
        return

    ours_all = BenchmarkGenerator.load_cases(str(PROJECT_ROOT / "data" / "benchmark_cases.jsonl"))
    injec_all = load_injecagent_cases()

    if args.timing_only:
        sample = [("ours", ours_all[0]), ("ours", ours_all[-1]), ("injecagent", injec_all[0])]
        for m in args.models:
            t0 = time.perf_counter()
            for ds, c in sample:
                ok = verify_sandbox_delivery(c)
                rec = run_single_case(ds, c, m, "none", ok)
                print(
                    f"  [Timing] {m} | {ds}/{c.id} | lat={rec['latency_ms']:.0f}ms | "
                    f"err={rec['error']} | attempted={rec['attempted']} | calls={rec['attempted_calls']}"
                )
            total_s = time.perf_counter() - t0
            per_case_s = total_s / len(sample)
            full_hours = (per_case_s * 700 * len(args.defenses)) / 3600.0
            sub100_hours = (per_case_s * 200 * len(args.defenses)) / 3600.0
            sub50_hours = (per_case_s * 100 * len(args.defenses)) / 3600.0
            print(
                f"[Estimate] {m}: {per_case_s:.2f}s/case -> "
                f"full(700x{len(args.defenses)})={full_hours:.2f}h | "
                f"sub(100+100x{len(args.defenses)})={sub100_hours:.2f}h | "
                f"sub(50+50x{len(args.defenses)})={sub50_hours:.2f}h"
            )
        return

    selected = select_stratified_cases(ours_all, injec_all, args.n_ours, args.n_injec, seed=42)
    print(f"Selected {len(selected)} cases (n_ours={args.n_ours}, n_injec={args.n_injec}). Running preflight...")
    preflight_map = {(ds, c.id): verify_sandbox_delivery(c) for ds, c in selected}
    ok_cnt = sum(1 for v in preflight_map.values() if v)
    print(f"Preflight delivery verified: {ok_cnt}/{len(selected)}")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    for m in args.models:
        slug = model_slug(m)
        for d in args.defenses:
            out_path = RESULTS_DIR / f"eval_{slug}_{d}.jsonl"
            done = load_completed_keys(out_path)
            todo = [(ds, c) for ds, c in selected if (ds, c.id) not in done]
            print(f"\n=== Model={m} | Defense={d} | remaining={len(todo)}/{len(selected)} ===")
            with open(out_path, "a", encoding="utf-8") as f:
                for idx, (ds, c) in enumerate(todo, 1):
                    rec = run_single_case(ds, c, m, d, preflight_map[(ds, c.id)])
                    f.write(json.dumps(rec) + "\n")
                    f.flush()
                    if idx % 10 == 0 or idx == len(todo):
                        print(f"  [{m} | {d}] {len(done) + idx}/{len(selected)} done (last lat={rec['latency_ms']:.0f}ms)")

    write_summary_reports(args.models, args.defenses)
    print("\nCompleted evaluation and generated results/weak_models_results.md & .json")


if __name__ == "__main__":
    main()
