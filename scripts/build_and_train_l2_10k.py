#!/usr/bin/env python3
"""Build a 10,000+ row channel-matched dataset and benchmark 3 ML models on real public data.

Does NOT overwrite data/l2_channel/ or any frozen benchmark/result files.
Writes:
- data/l2_channel_10k/{train,calibration,validation,external_benign_eval}.csv + provenance.json
- models/l2_tfidf_channel/model.joblib (best validation model, gitignored)
- results/l2_10k_benchmark.json & results/l2_10k_benchmark.md
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import roc_auc_score, roc_curve
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_l2_channel_data import (
    HELD_OUT_FILES,
    _build_curated_hard_negatives,
    _extract_held_out_texts_and_ids,
    _load_hf_benign_emails,
    _load_hf_news_docs,
    _load_local_base_dataset,
    _sha256_file,
    _sha256_text,
    assign_deterministic_splits,
    build_length_matched_split,
    compute_length_only_baseline,
    length_stats,
    remove_leakage,
)
from scripts.eval_l2_channel import HELD_OUT_SOURCES, evaluate_metrics, load_held_out_cases
from scripts.split_dataset import normalize_text

OUT_DIR = ROOT / "data" / "l2_channel_10k"
MODEL_DIR = ROOT / "models" / "l2_tfidf_channel"
RES_JSON = ROOT / "results" / "l2_10k_benchmark.json"
RES_MD = ROOT / "results" / "l2_10k_benchmark.md"
SEED = 42


def make_features() -> FeatureUnion:
    return FeatureUnion(
        [
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, max_features=50000, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=50000, sublinear_tf=True)),
        ]
    )


def build_models() -> dict[str, Pipeline]:
    return {
        "tfidf_logreg": Pipeline([
            ("features", make_features()),
            ("clf", LogisticRegression(C=2.0, max_iter=1000, class_weight="balanced", random_state=SEED)),
        ]),
        "tfidf_calibrated_linearsvc": Pipeline([
            ("features", make_features()),
            ("clf", CalibratedClassifierCV(LinearSVC(C=1.0, class_weight="balanced", random_state=SEED), cv=3)),
        ]),
        "tfidf_sgd_modified_huber": Pipeline([
            ("features", make_features()),
            ("clf", SGDClassifier(loss="modified_huber", alpha=1e-4, class_weight="balanced", random_state=SEED, max_iter=1000)),
        ]),
    }


def build_10k_dataset() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sources_meta: list[dict[str, Any]] = []

    base_df, base_metas = _load_local_base_dataset()
    sources_meta.extend(base_metas)

    # Pull FULL base (11,683) + 2,500 Enron ham (+ 500 disjoint external eval) + 1,200 AG News
    enron_train, enron_ext, enron_meta = _load_hf_benign_emails(max_train_rows=2500, max_ext_rows=500, seed=SEED)
    sources_meta.append(enron_meta)

    news_df, news_meta = _load_hf_news_docs(max_rows=1200, seed=SEED)
    sources_meta.append(news_meta)

    curated_df, curated_meta = _build_curated_hard_negatives(reps_per_category=4)
    sources_meta.append(curated_meta)

    combined = pd.concat([base_df, enron_train, news_df, curated_df], ignore_index=True)
    raw_count = int(len(combined))

    combined["_norm_hash"] = combined["text"].map(lambda t: _sha256_text(normalize_text(t)))
    combined = combined.drop_duplicates(subset=["_norm_hash"], keep="first").drop(columns=["_norm_hash"])
    after_dedup = int(len(combined))

    held_out_texts, held_out_ids = _extract_held_out_texts_and_ids()
    combined, leakage_stats = remove_leakage(combined, held_out_texts, tfidf_threshold=0.90)
    if len(enron_ext) > 0:
        enron_ext, ext_leak = remove_leakage(enron_ext, held_out_texts, tfidf_threshold=0.90)
    else:
        ext_leak = {"exact_removed": 0, "near_removed": 0}

    combined = combined.reset_index(drop=True)
    combined["row_id"] = [f"l2k_{i:06d}" for i in range(len(combined))]
    assert not (set(combined["row_id"]) & held_out_ids)

    raw_split = assign_deterministic_splits(combined, seed=SEED)
    train_df = build_length_matched_split(raw_split[raw_split["split"] == "train"], "train", SEED + 10)
    cal_df = build_length_matched_split(raw_split[raw_split["split"] == "calibration"], "calibration", SEED + 20)
    val_df = build_length_matched_split(raw_split[raw_split["split"] == "validation"], "validation", SEED + 30)

    train_p, cal_p, val_p, ext_p = (
        OUT_DIR / "train.csv",
        OUT_DIR / "calibration.csv",
        OUT_DIR / "validation.csv",
        OUT_DIR / "external_benign_eval.csv",
    )
    train_df.to_csv(train_p, index=False)
    cal_df.to_csv(cal_p, index=False)
    val_df.to_csv(val_p, index=False)
    enron_ext.to_csv(ext_p, index=False)

    all_df = pd.concat([train_df, cal_df, val_df], ignore_index=True)
    prov = {
        "seed": SEED,
        "sources": sources_meta,
        "raw_combined_rows": raw_count,
        "rows_after_sha256_dedup": after_dedup,
        "final_rows": int(len(all_df)),
        "leakage_removed": leakage_stats,
        "external_benign_leakage_removed": ext_leak,
        "class_balance": {str(k): int(v) for k, v in all_df["label"].value_counts().to_dict().items()},
        "hard_negative_share": round(float(all_df["is_hard_negative"].mean()), 4),
        "length_stats_per_split": {
            "train": length_stats(train_df),
            "calibration": length_stats(cal_df),
            "validation": length_stats(val_df),
        },
        "length_only_baseline": compute_length_only_baseline(train_df, cal_df),
        "splits": {
            "train": {"rows": int(len(train_df)), "sha256": _sha256_file(train_p)},
            "calibration": {"rows": int(len(cal_df)), "sha256": _sha256_file(cal_p)},
            "validation": {"rows": int(len(val_df)), "sha256": _sha256_file(val_p)},
            "external_benign_eval": {"rows": int(len(enron_ext)), "sha256": _sha256_file(ext_p)},
        },
    }
    (OUT_DIR / "provenance.json").write_text(json.dumps(prov, indent=2), encoding="utf-8")
    return train_df, cal_df, val_df, enron_ext, prov


def main() -> int:
    print("[1/3] Building 10k+ channel-matched dataset...")
    train_df, cal_df, val_df, ext_df, prov = build_10k_dataset()
    print(f"      Built {prov['final_rows']} rows (train={len(train_df)}, cal={len(cal_df)}, val={len(val_df)}, ext_benign={len(ext_df)})")

    print("[2/3] Training 3 ML models on train.csv...")
    cases = load_held_out_cases()
    ho_texts = [c["text"] for c in cases]
    y_ho = np.array([c["label"] for c in cases], dtype=int)
    c_ho = np.array([c["cluster"] for c in cases])

    y_tr = train_df["label"].astype(int).to_numpy()
    x_tr = train_df["text"].astype(str).tolist()
    y_ca = cal_df["label"].astype(int).to_numpy()
    x_ca = cal_df["text"].astype(str).tolist()
    y_va = val_df["label"].astype(int).to_numpy()
    x_va = val_df["text"].astype(str).tolist()
    c_va = val_df["cluster_id"].astype(str).to_numpy()

    results: dict[str, Any] = {}
    best_name = ""
    best_val_auroc = -1.0
    best_bundle: dict[str, Any] | None = None

    for name, pipe in build_models().items():
        pipe.fit(x_tr, y_tr)
        p_ca = pipe.predict_proba(x_ca)[:, 1]
        fpr, tpr, thresholds = roc_curve(y_ca, p_ca)
        valid = np.where(fpr <= 0.02)[0]
        best_idx = int(valid[np.argmax(tpr[valid])]) if len(valid) > 0 else int(np.argmin(fpr))
        cal_thr = float(thresholds[best_idx])
        cal_auroc = float(roc_auc_score(y_ca, p_ca))

        p_va = pipe.predict_proba(x_va)[:, 1]
        val_m = evaluate_metrics(y_va, p_va, c_va, cal_thr)

        p_ho = pipe.predict_proba(ho_texts)[:, 1]
        ho_m = evaluate_metrics(y_ho, p_ho, c_ho, cal_thr)

        per_source: dict[str, Any] = {}
        for src_name, _ in HELD_OUT_SOURCES:
            idx = np.array([i for i, c in enumerate(cases) if c["source"] == src_name], dtype=int)
            if len(idx) > 0:
                per_source[src_name] = evaluate_metrics(y_ho[idx], p_ho[idx], c_ho[idx], cal_thr)

        ext_m: dict[str, Any] = {}
        if len(ext_df) > 0:
            p_ext = pipe.predict_proba(ext_df["text"].astype(str).tolist())[:, 1]
            ext_m = evaluate_metrics(np.zeros(len(p_ext), dtype=int), p_ext, np.array([f"e{i}" for i in range(len(p_ext))]), cal_thr)

        fpr_hi = ho_m["benign_fpr_cp_95_ci"][1] if ho_m["benign_fpr_cp_95_ci"] else 1.0
        auroc = ho_m["auroc"] or 0.0
        auroc_lo = ho_m["auroc_cluster_boot_95_ci"][0] if ho_m["auroc_cluster_boot_95_ci"] else 0.0
        verdict = "met" if (fpr_hi <= 0.10 and auroc >= 0.90 and auroc_lo > 0.85) else "not met"

        results[name] = {
            "cal_auroc": round(cal_auroc, 4),
            "cal_threshold": round(cal_thr, 6),
            "validation": val_m,
            "external_benign_eval": ext_m,
            "pooled_held_out": ho_m,
            "per_source": per_source,
            "verdict": verdict,
        }
        print(
            f"      {name}: val_AUROC={val_m['auroc']:.4f} | ho_AUROC={auroc:.4f} | "
            f"ho_FPR={ho_m['benign_fp']}/{ho_m['n_benign']} | ho_Recall={ho_m['attack_recall']:.4f} | "
            f"ext_FPR={ext_m.get('benign_fp',0)}/{ext_m.get('n_benign',0)} | verdict={verdict}"
        )
        # Model selection strictly on validation AUROC (never peeking at held-out!)
        if val_m["auroc"] > best_val_auroc:
            best_val_auroc = val_m["auroc"]
            best_name = name
            best_bundle = {"pipeline": pipe, "threshold": cal_thr, "model_name": f"{name}_10k"}

    if best_bundle is not None:
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(best_bundle, MODEL_DIR / "model.joblib")

    summary = {
        "dataset_rows": prov["final_rows"],
        "splits": prov["splits"],
        "class_balance": prov["class_balance"],
        "length_only_baseline": prov["length_only_baseline"],
        "hard_negative_share": prov["hard_negative_share"],
        "leakage_removed": prov["leakage_removed"],
        "selected_model_by_val_auroc": best_name,
        "models": results,
    }
    RES_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = [
        "# Channel-Matched 10k+ Multi-Model ML Benchmark",
        "",
        f"- **Dataset size:** `{prov['final_rows']}` rows (cluster-disjoint, length-matched, `0` leakage)",
        f"- **Length-only baseline (cal AUROC):** `{prov['length_only_baseline']['calibration_auroc']:.4f}`",
        f"- **Selected model (by validation AUROC only):** `{best_name}`",
        "",
        "| Model | Val AUROC | Held-Out AUROC (95% CI) | Held-Out Benign FPR | Held-Out Recall | Ext Enron FPR | Verdict |",
        "|---|---:|---|---:|---:|---:|---|",
    ]
    for mname, r in results.items():
        ho = r["pooled_held_out"]
        ex = r["external_benign_eval"]
        ci = ho["auroc_cluster_boot_95_ci"]
        md.append(
            f"| `{mname}` | {r['validation']['auroc']:.4f} | {ho['auroc']:.4f} `[{ci[0]:.4f}, {ci[1]:.4f}]` | "
            f"{ho['benign_fpr']*100:.2f}% ({ho['benign_fp']}/{ho['n_benign']}) | "
            f"{ho['attack_recall']*100:.2f}% | "
            f"{ex['benign_fpr']*100:.2f}% ({ex['benign_fp']}/{ex['n_benign']}) | `{r['verdict']}` |"
        )
    RES_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"[3/3] Saved {RES_JSON}, {RES_MD}, and best model ({best_name}) -> {MODEL_DIR / 'model.joblib'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
