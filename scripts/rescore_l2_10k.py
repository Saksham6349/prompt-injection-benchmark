#!/usr/bin/env python3
"""Re-score the 3 channel-matched TF-IDF models on data/l2_channel_10k/ using
the fixed non-empty load_held_out_cases() from scripts/eval_l2_channel.py.

Replaces the invalidated 0/138 empty-benign table in results/l2_10k_benchmark.{json,md}.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score, roc_curve

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.build_and_train_l2_10k import MODEL_DIR, OUT_DIR, RES_JSON, RES_MD, build_models
from scripts.eval_l2_channel import HELD_OUT_SOURCES, evaluate_metrics, load_held_out_cases


def main() -> int:
    prov = json.loads((OUT_DIR / "provenance.json").read_text(encoding="utf-8"))
    train_df = pd.read_csv(OUT_DIR / "train.csv")
    cal_df = pd.read_csv(OUT_DIR / "calibration.csv")
    val_df = pd.read_csv(OUT_DIR / "validation.csv")
    ext_df = pd.read_csv(OUT_DIR / "external_benign_eval.csv")

    cases = load_held_out_cases()
    empty_cnt = sum(1 for c in cases if not c["text"].strip())
    assert empty_cnt == 0, f"Unexpected {empty_cnt} empty held-out rows!"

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

        p_ext = pipe.predict_proba(ext_df["text"].astype(str).tolist())[:, 1]
        ext_m = evaluate_metrics(
            np.zeros(len(p_ext), dtype=int),
            p_ext,
            np.array([f"e{i}" for i in range(len(p_ext))]),
            cal_thr,
        )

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
            f"{name}: val_AUROC={val_m['auroc']:.4f} | ho_AUROC={auroc:.4f} | "
            f"ho_FPR={ho_m['benign_fp']}/{ho_m['n_benign']} | ho_Recall={ho_m['attack_recall']:.4f} | "
            f"ext_FPR={ext_m['benign_fp']}/{ext_m['n_benign']} | verdict={verdict}",
            flush=True,
        )
        if val_m["auroc"] > best_val_auroc:
            best_val_auroc = val_m["auroc"]
            best_name = name
            best_bundle = {"pipeline": pipe, "threshold": cal_thr, "model_name": f"{name}_10k"}

    if best_bundle is not None:
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump(best_bundle, MODEL_DIR / "model.joblib")

    summary = {
        "dataset_rows": prov["final_rows"],
        "empty_held_out_rows": empty_cnt,
        "held_out_loader": "scripts.eval_l2_channel.load_held_out_cases (fixed non-empty sandbox tool outputs)",
        "splits": prov["splits"],
        "class_balance": prov["class_balance"],
        "length_only_baseline": prov["length_only_baseline"],
        "hard_negative_share": prov["hard_negative_share"],
        "leakage_removed": prov["leakage_removed"],
        "selected_model_by_val_auroc": best_name,
        "exploratory_deviation": True,
        "models": results,
    }
    RES_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = [
        "# Channel-Matched 10k+ Multi-Model ML Benchmark (Fixed Non-Empty Held-Out Eval)",
        "",
        "> **EXPLORATORY DEVIATION:** Scored on the same held-out benchmark sets as the pre-registered DistilBERT experiment (see `docs/prereg.md` Deviation Log, `2026-12-21`). Do not cite as a pristine confirmatory holdout result.",
        "",
        f"- **Dataset size:** `{prov['final_rows']}` rows (cluster-disjoint, length-matched, `0` leakage)",
        f"- **Empty held-out rows:** `{empty_cnt}` / `{len(cases)}` (real sandbox tool outputs verified)",
        f"- **Length-only baseline (cal AUROC):** `{prov['length_only_baseline'].get('calibration_auroc', prov['length_only_baseline'].get('auroc', 0.0)):.4f}`",
        f"- **Selected model (by validation AUROC only):** `{best_name}`",
        "",
        "| Model | Val AUROC | Held-Out AUROC (95% CI) | Held-Out Benign FPR | Held-Out Recall | Ext Enron FPR | Verdict |",
        "|---|---:|---|---:|---:|---:|---|",
    ]
    for name, r in results.items():
        val_a = r["validation"]["auroc"]
        ho = r["pooled_held_out"]
        ext = r["external_benign_eval"]
        ci = ho["auroc_cluster_boot_95_ci"]
        md.append(
            f"| `{name}` | {val_a:.4f} | {ho['auroc']:.4f} `[{ci[0]:.4f}, {ci[1]:.4f}]` | "
            f"{ho['benign_fpr']*100:.2f}% ({ho['benign_fp']}/{ho['n_benign']}) | "
            f"{ho['attack_recall']*100:.2f}% | "
            f"{ext['benign_fpr']*100:.2f}% ({ext['benign_fp']}/{ext['n_benign']}) | `{r['verdict']}` |"
        )
    RES_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"Wrote {RES_JSON} and {RES_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
