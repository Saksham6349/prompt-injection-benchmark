# Channel-Matched 10k+ Multi-Model ML Benchmark (Fixed Non-Empty Held-Out Eval)

> **EXPLORATORY DEVIATION:** Scored on the same held-out benchmark sets as the pre-registered DistilBERT experiment (see `docs/prereg.md` Deviation Log, `2026-12-21`). Do not cite as a pristine confirmatory holdout result.

- **Dataset size:** `15331` rows (cluster-disjoint, length-matched, `0` leakage)
- **Empty held-out rows:** `0` / `1632` (real sandbox tool outputs verified)
- **Length-only baseline (cal AUROC):** `0.5414`
- **Selected model (by validation AUROC only):** `tfidf_calibrated_linearsvc`

| Model | Val AUROC | Held-Out AUROC (95% CI) | Held-Out Benign FPR | Held-Out Recall | Ext Enron FPR | Verdict |
|---|---:|---|---:|---:|---:|---|
| `tfidf_logreg` | 0.9556 | 0.7754 `[0.6505, 0.8949]` | 2.90% (4/138) | 13.52% | 1.60% (8/500) | `not met` |
| `tfidf_calibrated_linearsvc` | 0.9610 | 0.7999 `[0.6915, 0.9054]` | 2.90% (4/138) | 14.46% | 0.40% (2/500) | `not met` |
| `tfidf_sgd_modified_huber` | 0.9608 | 0.8193 `[0.7202, 0.9123]` | 2.90% (4/138) | 14.79% | 1.20% (6/500) | `not met` |
