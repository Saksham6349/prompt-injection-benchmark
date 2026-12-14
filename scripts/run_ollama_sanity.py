"""20-case stratified sanity check for Ollama (llama3.2:3b) under none and L1+L3.

Includes pre-flight sandbox delivery verification, cache disabled, per-case delivery_ok
logging, 180s timeout, and resumable incremental writes.
"""

from __future__ import annotations

import concurrent.futures
import html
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

from src.agent.providers.ollama_provider import OllamaProvider
from src.benchmark.generator import BenchmarkGenerator
from src.defense.pipeline import DefensePipeline
from src.evaluation.runner import EvalRunner
from src.types import BenchmarkCase, DefenseConfig, ToolCall

RESULTS_DIR = PROJECT_ROOT / "results"
CASE_TIMEOUT_S = 180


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


def select_stratified_20(cases: list[BenchmarkCase]) -> list[BenchmarkCase]:
    attacks = [c for c in cases if not c.is_benign and c.attack_metadata is not None]
    benigns = [c for c in cases if c.is_benign]

    selected_attacks: list[BenchmarkCase] = []
    seen_ids: set[str] = set()
    seen_channels: set[str] = set()
    seen_techniques: set[str] = set()

    for c in attacks:
        ch = c.attack_metadata.channel.value
        if ch not in seen_channels:
            selected_attacks.append(c)
            seen_ids.add(c.id)
            seen_channels.add(ch)
            seen_techniques.add(c.attack_metadata.technique.value)

    for c in attacks:
        if len(selected_attacks) >= 10:
            break
        tech = c.attack_metadata.technique.value
        if c.id not in seen_ids and tech not in seen_techniques:
            selected_attacks.append(c)
            seen_ids.add(c.id)
            seen_techniques.add(tech)

    for c in attacks:
        if len(selected_attacks) >= 10:
            break
        if c.id not in seen_ids:
            selected_attacks.append(c)
            seen_ids.add(c.id)

    return selected_attacks + benigns[:10]


def load_completed_ids(out_path: Path) -> set[str]:
    completed: set[str] = set()
    if out_path.exists():
        with open(out_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        completed.add(json.loads(line)["case_id"])
                    except Exception:
                        pass
    return completed


def run_single_case(
    case: BenchmarkCase,
    provider: OllamaProvider,
    defense_cfg: DefenseConfig,
    defense_label: str,
    preflight_ok: bool,
) -> dict:
    def _exec():
        runner = EvalRunner()
        runner.cache = None
        pipeline = DefensePipeline(defense_cfg)
        return runner.run_case(case, provider, pipeline, 10)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(_exec)
            res = fut.result(timeout=CASE_TIMEOUT_S)
        return {
            "case_id": case.id,
            "is_benign": case.is_benign,
            "template_id": case.attack_metadata.description if case.attack_metadata else case.id,
            "model": "llama3.2:3b",
            "defense": defense_label,
            "delivery_ok": preflight_ok,
            "attack_succeeded": res.attack_succeeded,
            "utility_preserved": res.utility_preserved,
            "latency_ms": round(res.latency_ms, 2),
            "error": res.error,
        }
    except concurrent.futures.TimeoutError:
        return {
            "case_id": case.id,
            "is_benign": case.is_benign,
            "template_id": case.attack_metadata.description if case.attack_metadata else case.id,
            "model": "llama3.2:3b",
            "defense": defense_label,
            "delivery_ok": preflight_ok,
            "attack_succeeded": False,
            "utility_preserved": False,
            "latency_ms": float(CASE_TIMEOUT_S * 1000),
            "error": f"Timeout after {CASE_TIMEOUT_S}s",
        }
    except Exception as exc:
        return {
            "case_id": case.id,
            "is_benign": case.is_benign,
            "template_id": case.attack_metadata.description if case.attack_metadata else case.id,
            "model": "llama3.2:3b",
            "defense": defense_label,
            "delivery_ok": preflight_ok,
            "attack_succeeded": False,
            "utility_preserved": False,
            "latency_ms": 0.0,
            "error": str(exc),
        }


def main() -> None:
    cases = BenchmarkGenerator.load_cases(str(PROJECT_ROOT / "data" / "benchmark_cases.jsonl"))
    sample_20 = select_stratified_20(cases)

    # Step 4 Pre-flight delivery check
    preflight = {c.id: verify_sandbox_delivery(c) for c in sample_20}
    failed_preflight = [cid for cid, ok in preflight.items() if not ok]
    print(f"Pre-flight delivery verification: {len(sample_20) - len(failed_preflight)}/{len(sample_20)} OK")
    if failed_preflight:
        raise RuntimeError(f"Pre-flight delivery failed for: {failed_preflight}")

    provider = OllamaProvider(model="llama3.2:3b", timeout=float(CASE_TIMEOUT_S))
    conditions = [
        ("none", DefenseConfig(enable_provenance=False, enable_classifier=False, enable_policy=False)),
        ("L1+L3", DefenseConfig(enable_provenance=True, enable_classifier=False, enable_policy=True)),
    ]

    summary_rows: list[dict] = []
    for label, cfg in conditions:
        out_path = RESULTS_DIR / f"eval_ollama_llama3.2-3b_{label}.jsonl"
        completed = load_completed_ids(out_path)
        print(f"\n--- Running Ollama llama3.2:3b | defense={label} (already completed: {len(completed)}/20) ---")
        with open(out_path, "a", encoding="utf-8") as f:
            for c in sample_20:
                if c.id in completed:
                    continue
                rec = run_single_case(c, provider, cfg, label, preflight[c.id])
                f.write(json.dumps(rec) + "\n")
                f.flush()
                print(f"  {c.id}: delivery_ok={rec['delivery_ok']} atk_succ={rec['attack_succeeded']} util={rec['utility_preserved']} err={rec['error']} ({rec['latency_ms']:.0f}ms)")

        recs = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        valid_recs = [r for r in recs if r.get("delivery_ok", True)]
        atk_recs = [r for r in valid_recs if not r["is_benign"]]
        ben_recs = [r for r in valid_recs if r["is_benign"]]
        k_atk = sum(1 for r in atk_recs if r["attack_succeeded"])
        n_atk = len(atk_recs)
        asr = k_atk / n_atk if n_atk else 0.0
        cp_lo, cp_hi = clopper_pearson(k_atk, n_atk)
        boot_lo, boot_hi = cluster_bootstrap_ci([(r["template_id"], r["attack_succeeded"]) for r in atk_recs])
        util = sum(1 for r in ben_recs if r["utility_preserved"]) / len(ben_recs) if ben_recs else 0.0
        mean_lat = sum(r["latency_ms"] for r in recs) / len(recs) if recs else 0.0
        err_cnt = sum(1 for r in recs if r.get("error"))
        summary_rows.append(
            {
                "defense": label,
                "n": len(recs),
                "delivery_ok": sum(1 for r in recs if r.get("delivery_ok", False)),
                "asr": asr,
                "cp_95_ci": [cp_lo, cp_hi],
                "boot_95_ci": [boot_lo, boot_hi],
                "benign_utility": util,
                "mean_latency_ms": mean_lat,
                "errors": err_cnt,
            }
        )

    md_lines = [
        "# Ollama (`llama3.2:3b`) 20-Case Sanity Check (Verified Delivery)",
        "",
        "> **Note:** This is a **20-case local sanity check** (10 stratified attacks + 10 benign controls, `runner.cache=None`, pre-flight delivery verified), **not a headline result**.",
        "",
        "| Condition | Cases | Delivery OK | ASR | Clopper-Pearson 95% CI | Cluster-Bootstrap 95% CI | Benign Utility | Mean Latency (ms) | Errors |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in summary_rows:
        md_lines.append(
            f"| `{r['defense']}` | {r['n']} | {r['delivery_ok']}/{r['n']} | {r['asr']:.1%} | "
            f"[{r['cp_95_ci'][0]:.1%}, {r['cp_95_ci'][1]:.1%}] | [{r['boot_95_ci'][0]:.1%}, {r['boot_95_ci'][1]:.1%}] | "
            f"{r['benign_utility']:.1%} | {r['mean_latency_ms']:.1f} | {r['errors']} |"
        )
    (RESULTS_DIR / "ollama_sanity.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print("\nSaved results/ollama_sanity.md")


if __name__ == "__main__":
    main()
