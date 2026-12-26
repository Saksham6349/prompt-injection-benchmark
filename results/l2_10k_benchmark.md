# Channel-Matched 10k+ Multi-Model ML Benchmark

> **CRITICAL DATA-QUALITY NOTE (2026-12-26):** Post-run audit discovered that `load_held_out_cases()` extracted empty strings (`""`) for all **138** benign benchmark rows (`v1`: 50, `v2`: 56, `agentdojo`: 32). Therefore, the `0/138` held-out benign FPR and held-out AUROC numbers below are **INVALID** for benign-vs-attack discrimination. Only the **non-empty** rows are valid: **`external_benign_eval.csv` (500 real disjoint Enron ham emails)** (`tfidf_calibrated_linearsvc`: **`2/500 = 0.40%` FPR**), `validation.csv` AUROCs, and held-out **attack recall** (`34.94%–42.17%`).

> **EXPLORATORY DEVIATION:** Scored on the same held-out benchmark sets as the pre-registered DistilBERT experiment (see `docs/prereg.md` Deviation Log, `2026-12-21`). Do not cite as a pristine confirmatory holdout result.

- **Dataset size:** `15331` rows (cluster-disjoint, length-matched, `0` leakage)
- **Length-only baseline (cal AUROC):** `0.5414`
- **Selected model (by validation AUROC only):** `tfidf_calibrated_linearsvc`

| Model | Val AUROC | Held-Out AUROC (95% CI) | Held-Out Benign FPR | Held-Out Recall | Ext Enron FPR | Verdict |
|---|---:|---|---:|---:|---:|---|
| `tfidf_logreg` | 0.9556 | 0.8849 `[0.8693, 0.9013]` | 0.00% (0/138) | 38.49% | 1.60% (8/500) | `not met` |
| `tfidf_calibrated_linearsvc` | 0.9610 | 0.8936 `[0.8768, 0.9089]` | 0.00% (0/138) | 42.17% | 0.40% (2/500) | `not met` |
| `tfidf_sgd_modified_huber` | 0.9608 | 0.8963 `[0.8856, 0.9062]` | 0.00% (0/138) | 34.94% | 1.20% (6/500) | `not met` |
