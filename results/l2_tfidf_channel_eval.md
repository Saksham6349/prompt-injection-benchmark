# Channel-Matched TF-IDF + LogisticRegression Layer 2 Evaluation

> **EXPLORATORY DEVIATION:** Scored on the same held-out benchmark sets as the pre-registered DistilBERT experiment (see `docs/prereg.md` Deviation Log, `2026-12-21`). Do not cite as a pristine confirmatory holdout result.

- **Model:** `tfidf_word_char_logreg_channel` (trained on `data/l2_channel/train.csv`, `n=5299`)
- **Calibration threshold (frozen, max TPR at FPR <= 2%):** `0.6546` (cal AUROC `0.9442`)
- **Pre-registered verdict:** **`not met`**

## Validation Split (`data/l2_channel/validation.csv`)
- AUROC: `0.9370` (95% cluster-boot CI: `[0.9208, 0.9513]`)
- Benign FPR: `0.0274` (21/767)
- Attack Recall: `0.6400` (240/375)

## Pooled Held-Out Tool Outputs (v1, v2, InjecAgent 200/300, AgentDojo)
- AUROC: `0.8340` (95% cluster-boot CI: `[0.8156, 0.8535]`)
- Benign FPR: `0.0000` (0/138, 95% CP CI: `[0.0000, 0.0264]`)
- Attack Recall: `0.2945` (440/1494)

## External Disjoint Benign Set (`external_benign_eval.csv`)
- Benign FPR: `0.0150` (3/200, 95% CP CI: `[0.0031, 0.0432]`)
