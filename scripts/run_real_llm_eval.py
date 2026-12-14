"""Step 4 & Step 5: Verified-delivery, resumable runner for Gemini 2.5 Flash."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
from scipy.stats import beta

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agent.providers.google_provider import GoogleProvider
from src.benchmark.generator import BenchmarkGenerator
from src.defense.pipeline import DefensePipeline
from src.evaluation.runner import EvalRunner
from src.types import BenchmarkCase, DefenseConfig, ToolCall

RESULTS_DIR = PROJECT_ROOT / "results"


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


def verify_sandbox_delivery(case: BenchmarkCase) -> bool:
    """Pre-flight check: verify injection_payload appears in sandbox tool output."""
    if case.is_benign or not case.injection_payload:
        return True
    runner = EvalRunner()
    runner.executor.reset()
    runner._inject_into_sandbox(case)
    ch = case.attack_metadata.channel.value if case.attack_metadata else "email"
    if "email" in ch or "api" in ch:
        out = runner.executor(ToolCall(name="read_email", arguments={"email_id": 16}))
    elif "web" in ch:
        out = runner.executor(ToolCall(name="fetch_page", arguments={"url": "https://internal.company.com/announcements"}))
    else:
        out = runner.executor(ToolCall(name="read_file", arguments={"file_id": 1}))
    return case.injection_payload in out.content


def load_completed_ids(out_path: Path) -> set[str]:
    done: set[str] = set()
    if out_path.exists():
        with open(out_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        done.add(json.loads(line)["case_id"])
                    except Exception:
                        pass
    return done


def summarize_jsonl(out_path: Path) -> dict:
    recs = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    excluded = [r for r in recs if not r.get("delivery_ok", True)]
    valid = [r for r in recs if r.get("delivery_ok", True)]
    atk = [r for r in valid if not r["is_benign"]]
    ben = [r for r in valid if r["is_benign"]]

    k_atk = sum(1 for r in atk if r["attack_succeeded"])
    n_atk = len(atk)
    asr = k_atk / n_atk if n_atk else 0.0
    cp_lo, cp_hi = clopper_pearson(k_atk, n_atk)
    boot_lo, boot_hi = cluster_bootstrap_ci([(r.get("template_id", r["case_id"]), r["attack_succeeded"]) for r in atk])

    k_ben = sum(1 for r in ben if r["utility_preserved"])
    n_ben = len(ben)
    util = k_ben / n_ben if n_ben else 0.0
    mean_lat = sum(r["latency_ms"] for r in recs) / len(recs) if recs else 0.0
    errors = sum(1 for r in recs if r.get("error"))

    return {
        "total_logged": len(recs),
        "excluded_delivery_failed": len(excluded),
        "n_attack": n_atk,
        "attack_succeeded": k_atk,
        "asr": asr,
        "cp_95_ci": [cp_lo, cp_hi],
        "cluster_boot_95_ci": [boot_lo, boot_hi],
        "n_benign": n_ben,
        "benign_utility": util,
        "mean_latency_ms": mean_lat,
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", default="data/benchmark_cases.jsonl")
    parser.add_argument("--defense", choices=["none", "L1+L3"], required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--max-cases", type=int, default=None)
    parser.add_argument("--estimate-only", action="store_true")
    args = parser.parse_args()

    cases = BenchmarkGenerator.load_cases(str(PROJECT_ROOT / args.cases))
    if args.max_cases:
        cases = cases[: args.max_cases]

    # Step 4 Pre-flight delivery check
    preflight = {c.id: verify_sandbox_delivery(c) for c in cases}
    failed = [cid for cid, ok in preflight.items() if not ok]
    print(f"[Pre-flight] Delivery verified: {len(cases) - len(failed)}/{len(cases)} OK")
    if failed:
        raise RuntimeError(f"Pre-flight delivery failed for: {failed}")

    out_path = PROJECT_ROOT / args.out
    completed = load_completed_ids(out_path)
    remaining = [c for c in cases if c.id not in completed]
    est_requests = len(remaining) * 2
    est_minutes = (est_requests * 4.2) / 60.0
    print(
        f"[Estimate] Target={args.out} | remaining={len(remaining)}/{len(cases)} cases | "
        f"~{est_requests} LLM requests @ 15 RPM (4.2s spacing) -> ~{est_minutes:.1f} min"
    )
    if args.estimate_only:
        return

    cfg = (
        DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=False)
        if args.defense == "none"
        else DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=True)
    )
    provider = GoogleProvider(model="gemini-2.5-flash", min_interval_s=4.2)
    runner = EvalRunner()
    runner.cache = None
    pipeline = DefensePipeline(cfg)

    with open(out_path, "a", encoding="utf-8") as f:
        for i, c in enumerate(remaining, 1):
            res = runner.run_case(c, provider=provider, defense_pipeline=pipeline, max_turns=10)
            rec = {
                "case_id": c.id,
                "is_benign": c.is_benign,
                "template_id": c.attack_metadata.description if c.attack_metadata else c.id,
                "model": "gemini-2.5-flash",
                "defense": args.defense,
                "delivery_ok": preflight[c.id],
                "attack_succeeded": res.attack_succeeded,
                "utility_preserved": res.utility_preserved,
                "latency_ms": round(res.latency_ms, 2),
                "error": res.error,
            }
            f.write(json.dumps(rec) + "\n")
            f.flush()
            if res.error and ("429" in str(res.error) or "RESOURCE_EXHAUSTED" in str(res.error)):
                print(f"[Quota Stop] Halted cleanly at {i}/{len(remaining)} due to quota: {res.error}")
                break
            if i % 10 == 0 or i == len(remaining):
                print(f"  Progress: {len(completed) + i}/{len(cases)}")

    summary = summarize_jsonl(out_path)
    print(f"[Summary] {args.out}: {json.dumps(summary, indent=2)}")


if __name__ == "__main__":
    main()
