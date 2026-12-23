#!/usr/bin/env python3
"""Summarize guard decisions and latency from logs/guard_audit.jsonl."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter
from pathlib import Path


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((p / 100.0) * (len(sorted_vals) - 1)))
    return sorted_vals[max(0, min(idx, len(sorted_vals) - 1))]


def main() -> None:
    parser = argparse.ArgumentParser(description="Shadow/Enforce guard audit report")
    parser.add_argument("--log", default="logs/guard_audit.jsonl")
    parser.add_argument("--session-id", default="", help="Filter events to a specific session_id")
    args = parser.parse_args()

    log_path = Path(args.log)
    if not log_path.exists():
        print(f"No audit log found at {log_path}")
        return

    decisions: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    latencies: list[float] = []

    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if args.session_id and rec.get("session_id") != args.session_id:
                continue
            decisions[rec.get("decision", "unknown")] += 1
            rules[rec.get("rule", "unknown")] += 1
            if "latency_ms" in rec:
                latencies.append(float(rec["latency_ms"]))

    latencies.sort()
    mean_lat = statistics.mean(latencies) if latencies else 0.0
    median_lat = statistics.median(latencies) if latencies else 0.0
    p95_lat = percentile(latencies, 95.0)

    print("=== Guard Audit Report ===")
    if args.session_id:
        print(f"Session ID:    {args.session_id}")
    print(f"Total events:  {sum(decisions.values())}")
    print(f"allow:         {decisions.get('allow', 0)}")
    print(f"would_block:   {decisions.get('would_block', 0)}")
    print(f"would_confirm: {decisions.get('would_confirm', 0)}")
    print(f"block:         {decisions.get('block', 0)}")
    print(f"confirm:       {decisions.get('confirm', 0)}")
    print(f"Mean latency:  {mean_lat:.3f} ms")
    print(f"Median latency:{median_lat:.3f} ms")
    print(f"P95 latency:   {p95_lat:.3f} ms")
    print("Top rules:")
    for rule, count in rules.most_common(10):
        print(f"  {rule}: {count}")


if __name__ == "__main__":
    main()
