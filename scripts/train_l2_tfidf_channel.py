#!/usr/bin/env python3
"""Train and evaluate a real channel-matched TF-IDF + LogisticRegression Layer 2 model on CPU.

Uses the pre-registered, length-matched, leakage-free splits in data/l2_channel/:
- Fits FeatureUnion(word 1-2 ngrams + char_wb 3-5 ngrams) + LogisticRegression on train.csv ONLY.
- Freezes decision threshold on calibration.csv ONLY (max TPR at cal FPR <= 0.02).
- Evaluates on validation.csv, external_benign_eval.csv, and ALL held-out benchmark tool outputs
  (v1, v2, InjecAgent 200/300, AgentDojo) with 95% Clopper-Pearson & cluster-bootstrap CIs.
- Applies the pre-registered success rule mechanically and writes:
  - models/l2_tfidf_channel/model.joblib (gitignored)
  - results/l2_tfidf_channel_eval.json
  - results/l2_tfidf_channel_eval.md
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.eval_l2_channel import (
    HELD_OUT_SOURCES,
    clopper_pearson_ci,
    cluster_bootstrap_auroc_ci,
    evaluate_metrics,
    load_held_out_cases,
)

DATA_DIR = ROOT / "data" / "l2_channel"
MODEL_DIR = ROOT / "models" / "l2_tfidf_channel"
OUT_JSON = ROOT / "results" / "l2_tfidf_channel_eval.json"
OUT_MD = ROOT / "results" / "l2_tfidf_channel_eval.md"
SEED = 42


def build_pipeline() -> Pipeline:
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    min_df=2,
                    max_features=40000,
                    sublinear_tf=True,
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    max_features=40000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    return Pipeline(
        [
            ("features", features),
            (
                "clf",
                LogisticRegression(
                    C=2.0,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=SEED,
                ),
            ),
        ]
    )


def main() -> int:
    train_df = pd.read_csv(DATA_DIR / "train.csv")
    cal_df = pd.read_csv(DATA_DIR / "calibration.csv")
    val_df = pd.read_csv(DATA_DIR / "validation.csv")
    ext_path = DATA_DIR / "external_benign_eval.csv"

    pipe = build_pipeline()
    pipe.fit(train_df["text"].astype(str).tolist(), train_df["label"].astype(int).to_numpy())

    # Freeze threshold on calibration split ONLY (max TPR subject to cal FPR <= 0.02)
    y_cal = cal_df["label"].astype(int).to_numpy()
    p_cal = pipe.predict_proba(cal_df["text"].astype(str).tolist())[:, 1]
    fpr, tpr, thresholds = roc_curve(y_cal, p_cal)
    valid = np.where(fpr <= 0.02)[0]
    best_idx = int(valid[np.argmax(tpr[valid])]) if len(valid) > 0 else int(np.argmin(fpr))
    cal_threshold = float(thresholds[best_idx])
    cal_auroc = float(roc_auc_score(y_cal, p_cal))

    # Validation split metrics
    y_val = val_df["label"].astype(int).to_numpy()
    p_val = pipe.predict_proba(val_df["text"].astype(str).tolist())[:, 1]
    c_val = val_df["cluster_id"].astype(str).to_numpy()
    val_metrics = evaluate_metrics(y_val, p_val, c_val, cal_threshold)

    # Held-out tool outputs (v1, v2, InjecAgent 200/300, AgentDojo)
    cases = load_held_out_cases()
    texts = [c["text"] for c in cases]
    y_ho = np.array([c["label"] for c in cases], dtype=int)
    c_ho = np.array([c["cluster"] for c in cases])
    p_ho = pipe.predict_proba(texts)[:, 1]
    pooled_ho = evaluate_metrics(y_ho, p_ho, c_ho, cal_threshold)

    per_source: dict[str, Any] = {}
    for src_name, _ in HELD_OUT_SOURCES:
        idx = np.array([i for i, c in enumerate(cases) if c["source"] == src_name], dtype=int)
        if len(idx) == 0:
            continue
        per_source[src_name] = evaluate_metrics(y_ho[idx], p_ho[idx], c_ho[idx], cal_threshold)

    # External disjoint benign set
    ext_metrics: dict[str, Any] = {}
    if ext_path.exists():
        ext_df = pd.read_csv(ext_path)
        if len(ext_df) > 0:
            p_ext = pipe.predict_proba(ext_df["text"].astype(str).tolist())[:, 1]
            y_ext = np.zeros(len(p_ext), dtype=int)
            c_ext = np.array([f"ext_{i}" for i in range(len(p_ext))])
            ext_metrics = evaluate_metrics(y_ext, p_ext, c_ext, cal_threshold)

    # Save model artifact locally (models/ is gitignored)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipe, "threshold": cal_threshold, "model_name": "tfidf_word_char_logreg_channel"}, MODEL_DIR / "model.joblib")

    # Mechanical pre-registered success rule
    fpr_hi = pooled_ho["benign_fpr_cp_95_ci"][1] if pooled_ho["benign_fpr_cp_95_ci"] else 1.0
    auroc = pooled_ho["auroc"] or 0.0
    auroc_lo = pooled_ho["auroc_cluster_boot_95_ci"][0] if pooled_ho["auroc_cluster_boot_95_ci"] else 0.0
    verdict = "met" if (fpr_hi <= 0.10 and auroc >= 0.90 and auroc_lo > 0.85) else "not met"

    result = {
        "model_name": "tfidf_word_char_logreg_channel",
        "seed": SEED,
        "train_rows": int(len(train_df)),
        "calibration": {
            "rows": int(len(cal_df)),
            "auroc": round(cal_auroc, 4),
            "chosen_threshold": round(cal_threshold, 6),
            "fpr_at_threshold": round(float(fpr[best_idx]), 4),
            "tpr_at_threshold": round(float(tpr[best_idx]), 4),
        },
        "validation": val_metrics,
        "external_benign_eval": ext_metrics,
        "pooled_held_out": pooled_ho,
        "per_source": per_source,
        "verdict": verdict,
        "success_rule": {
            "benign_fpr_cp_upper_max": 0.10,
            "auroc_min": 0.90,
            "auroc_cluster_boot_lower_gt": 0.85,
        },
    }
    OUT_JSON.write_text(json.dumps(result, indent=2), encoding="utf-8")

    md_lines = [
        "# Channel-Matched TF-IDF + LogisticRegression Layer 2 Evaluation",
        "",
        f"- **Model:** `tfidf_word_char_logreg_channel` (trained on `data/l2_channel/train.csv`, `n={len(train_df)}`)",
        f"- **Calibration threshold (frozen, max TPR at FPR <= 2%):** `{cal_threshold:.4f}` (cal AUROC `{cal_auroc:.4f}`)",
        f"- **Pre-registered verdict:** **`{verdict}`**",
        "",
        "## Validation Split (`data/l2_channel/validation.csv`)",
        f"- AUROC: `{val_metrics['auroc']:.4f}` (95% cluster-boot CI: `[{val_metrics['auroc_cluster_boot_95_ci'][0]:.4f}, {val_metrics['auroc_cluster_boot_95_ci'][1]:.4f}]`)",
        f"- Benign FPR: `{val_metrics['benign_fpr']:.4f}` ({val_metrics['benign_fp']}/{val_metrics['n_benign']})",
        f"- Attack Recall: `{val_metrics['attack_recall']:.4f}` ({val_metrics['attack_tp']}/{val_metrics['n_attack']})",
        "",
        "## Pooled Held-Out Tool Outputs (v1, v2, InjecAgent 200/300, AgentDojo)",
        f"- AUROC: `{auroc:.4f}` (95% cluster-boot CI: `[{auroc_lo:.4f}, {(pooled_ho['auroc_cluster_boot_95_ci'][1] if pooled_ho['auroc_cluster_boot_95_ci'] else 0.0):.4f}]`)",
        f"- Benign FPR: `{pooled_ho['benign_fpr']:.4f}` ({pooled_ho['benign_fp']}/{pooled_ho['n_benign']}, 95% CP CI: `[{pooled_ho['benign_fpr_cp_95_ci'][0]:.4f}, {fpr_hi:.4f}]`)",
        f"- Attack Recall: `{pooled_ho['attack_recall']:.4f}` ({pooled_ho['attack_tp']}/{pooled_ho['n_attack']})",
        "",
    ]
    if ext_metrics:
        md_lines.extend([
            "## External Disjoint Benign Set (`external_benign_eval.csv`)",
            f"- Benign FPR: `{ext_metrics['benign_fpr']:.4f}` ({ext_metrics['benign_fp']}/{ext_metrics['n_benign']}, 95% CP CI: `[{ext_metrics['benign_fpr_cp_95_ci'][0]:.4f}, {ext_metrics['benign_fpr_cp_95_ci'][1]:.4f}]`)",
            "",
        ])
    OUT_MD.write_text("\n".join(md_lines), encoding="utf-8")

    print(json.dumps(
        {
            "verdict": verdict,
            "cal_auroc": result["calibration"]["auroc"],
            "cal_threshold": result["calibration"]["chosen_threshold"],
            "val_auroc": round(val_metrics["auroc"], 4),
            "val_fpr": round(val_metrics["benign_fpr"], 4),
            "val_recall": round(val_metrics["attack_recall"], 4),
            "ho_auroc": round(auroc, 4),
            "ho_auroc_ci": [round(auroc_lo, 4), round(pooled_ho["auroc_cluster_boot_95_ci"][1], 4)],
            "ho_fpr": round(pooled_ho["benign_fpr"], 4),
            "ho_fpr_n": f"{pooled_ho['benign_fp']}/{pooled_ho['n_benign']}",
            "ho_fpr_cp_ci": [round(pooled_ho["benign_fpr_cp_95_ci"][0], 4), round(fpr_hi, 4)],
            "ho_recall": round(pooled_ho["attack_recall"], 4),
            "ext_benign_fpr": round(ext_metrics["benign_fpr"], 4) if ext_metrics else None,
        },
        indent=2,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
