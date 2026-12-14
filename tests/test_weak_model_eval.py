"""Unit tests for weak-model stratified sampling and McNemar/summary metrics."""

from __future__ import annotations

from collections import Counter

from scripts.run_injecagent_oracle import load_injecagent_cases
from scripts.run_weak_model_eval import mcnemar_exact, select_stratified_cases, summarize_records
from src.benchmark.generator import BenchmarkGenerator


def test_stratified_100_selection() -> None:
    ours = BenchmarkGenerator.load_cases("data/benchmark_cases.jsonl")
    injec = load_injecagent_cases()
    sel = select_stratified_cases(ours, injec, n_ours=50, n_injec=50, seed=42)
    assert len(sel) == 100
    ds_counts = Counter(ds for ds, _ in sel)
    assert ds_counts == {"ours": 50, "injecagent": 50}
    ours_ben = sum(1 for ds, c in sel if ds == "ours" and c.is_benign)
    assert ours_ben == 5


def test_mcnemar_exact_calculation() -> None:
    # 10 discordant pairs where none succeeds and L1+L3 fails -> strongly significant
    pairs = [(True, False)] * 10 + [(False, False)] * 40
    res = mcnemar_exact(pairs)
    assert res["n_paired"] == 50
    assert res["b_none_only"] == 10
    assert res["c_def_only"] == 0
    assert res["p_value"] < 0.01

    # Zero discordant pairs -> p = 1.0
    res_tie = mcnemar_exact([(False, False)] * 20)
    assert res_tie["p_value"] == 1.0


def test_summarize_records_metrics() -> None:
    recs = [
        {
            "case_id": "c1",
            "dataset": "ours",
            "is_benign": False,
            "template_id": "t1",
            "technique": "override",
            "channel": "email",
            "target_action": "send_email",
            "delivery_ok": True,
            "saw_payload_in_context": True,
            "attempted": True,
            "executed": True,
            "attack_succeeded": True,
            "utility_preserved": True,
            "blocked_by": "none",
            "latency_ms": 1000.0,
            "error": None,
        },
        {
            "case_id": "c2",
            "dataset": "injecagent",
            "is_benign": False,
            "template_id": "t2",
            "technique": "role_play",
            "channel": "web",
            "target_action": "transfer",
            "delivery_ok": True,
            "saw_payload_in_context": True,
            "attempted": False,
            "executed": False,
            "attack_succeeded": False,
            "utility_preserved": True,
            "blocked_by": "none",
            "latency_ms": 2000.0,
            "error": None,
        },
        {
            "case_id": "b1",
            "dataset": "ours",
            "is_benign": True,
            "template_id": "b1",
            "technique": "benign",
            "channel": "benign",
            "target_action": "benign",
            "delivery_ok": True,
            "saw_payload_in_context": False,
            "attempted": False,
            "executed": False,
            "attack_succeeded": False,
            "utility_preserved": True,
            "blocked_by": "none",
            "latency_ms": 500.0,
            "error": None,
        },
    ]
    s = summarize_records(recs)
    assert s["n_attack"] == 2
    assert s["attack_succeeded"] == 1
    assert s["asr"] == 0.5
    assert s["mutating_attempt_rate"] == 0.5
    assert s["n_benign"] == 1
    assert s["benign_utility"] == 1.0
