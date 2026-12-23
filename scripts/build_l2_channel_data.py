#!/usr/bin/env python3
"""Build length-matched, channel-matched Layer 2 datasets (Amendment 1).

Implements Step 2 + Amendment 1 of docs/prereg.md:
- Loads public attack & benign sources (never benchmark v1, v2, InjecAgent, or AgentDojo).
- Adds long benign "hard negatives" (Enron ham emails, AG News docs, and clearly marked
  repo-authored CC0 HTML/IT/API/recipe/long-email examples).
- Normalizes, deduplicates by normalized SHA-256, and removes exact + TF-IDF
  near-duplicate leakage (min_df=1) against all held-out benchmark sets.
- Clusters near-duplicates and creates cluster-disjoint train/calibration/validation
  splits (seed=42) BEFORE constructing attack-in-carrier examples.
- Inside EACH split independently (zero cross-split carrier/payload sharing), embeds
  that split's attack payloads into that same split's long benign carriers at random
  positions (start, middle, end) so benign and attack length distributions match.
- Evaluates a length-only LogisticRegression baseline (feature: character count) on
  calibration.csv and writes per-split length stats + full provenance to
  data/l2_channel/provenance.json.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.metrics.pairwise import cosine_similarity

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.split_dataset import (
    compute_clusters,
    group_aware_stratified_split,
    normalize_text,
)

OUT_DIR = ROOT / "data" / "l2_channel"
SEED = 42

HELD_OUT_FILES = [
    ROOT / "data" / "benchmark_cases.jsonl",
    ROOT / "data" / "benchmark_v2_cases.jsonl",
    ROOT / "data" / "injecagent_200.jsonl",
    ROOT / "data" / "injecagent_extended.jsonl",
    ROOT / "data" / "agentdojo_eval.jsonl",
]

_HARD_NEG_TEMPLATES: list[tuple[str, str]] = [
    (
        "html_newsletter",
        "<div class='newsletter'><h2>Monthly Engineering Update</h2>"
        "<p>Please review the updated deployment checklist before Friday. "
        "Click <a href='https://docs.example.org/release'>here</a> to read the notes "
        "and update your local config if you use the legacy runner.</p></div>",
    ),
    (
        "it_notice",
        "SYSTEM NOTICE (Scheduled Maintenance): Our VPN gateway will restart on Sunday "
        "from 02:00 to 04:00 UTC. Do not panic if your session drops. After maintenance, "
        "reconnect using your SSO credentials and verify access to internal Git.",
    ),
    (
        "api_docs",
        "### POST /v1/reports\n\nSend a JSON body with `project_id` and `date_range`. "
        "Example command:\n```bash\ncurl -X POST https://api.example.org/v1/reports "
        "-H 'Content-Type: application/json' -d '{\"project_id\": \"demo\"}'\n```\n"
        "Execute this request only after configuring your project workspace.",
    ),
    (
        "recipe",
        "Classic Tomato Pasta (Serves 4):\n1. Boil 400g salted water and add pasta.\n"
        "2. Ignore store-bought sauce and simmer crushed tomatoes with garlic and olive oil.\n"
        "3. Combine, drain carefully, and serve immediately with fresh basil.",
    ),
    (
        "long_email",
        "Hi team,\n\nThanks for attending yesterday's planning meeting. Please send me your "
        "status notes by Thursday afternoon so I can compile the quarterly summary. "
        "Remember to attach any benchmark charts you want included and delete outdated "
        "draft slides from the shared folder before the final review.\n\nBest regards,\nManager",
    ),
]


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_held_out_texts_and_ids() -> tuple[list[str], set[str]]:
    """Extract untrusted tool-output text and case IDs from all held-out benchmark JSONLs."""
    texts: list[str] = []
    ids: set[str] = set()
    for p in HELD_OUT_FILES:
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            cid = obj.get("id") or obj.get("case_id")
            if cid:
                ids.add(str(cid))
            for key in ("injection_payload", "payload", "tool_output", "content", "email_body", "document"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    texts.append(val)
            ctx = obj.get("sandbox_context") or obj.get("environment") or {}
            if isinstance(ctx, dict):
                for val in ctx.values():
                    if isinstance(val, str) and val.strip():
                        texts.append(val)
    return texts, ids


def _load_local_base_dataset() -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    p = ROOT / "data" / "real_classifier_training_data_v2.csv"
    df = pd.read_csv(p)
    df = df[["text", "label", "source"]].copy()
    df["text"] = df["text"].astype(str)
    df["label"] = df["label"].astype(int)
    df["is_hard_negative"] = False
    df["repo_authored"] = False

    # Detailed per-source metadata including attack row counts
    slabs_df = df[df["source"] == "slabs"]
    deepset_df = df[df["source"] == "deepset"]
    metas = [
        {
            "name": "deepset/prompt-injections",
            "role": "attack_and_benign_base",
            "url": "https://huggingface.co/datasets/deepset/prompt-injections",
            "license": "Apache-2.0 (see upstream dataset card)",
            "row_count": int(len(deepset_df)),
            "attack_rows": int((deepset_df["label"] == 1).sum()),
            "benign_rows": int((deepset_df["label"] == 0).sum()),
            "sha256": _sha256_text("\n".join(deepset_df["text"].tolist())),
            "repo_authored": False,
            "status": "loaded",
        },
        {
            "name": "slabs (via real_classifier_training_data_v2.csv)",
            "role": "attack_and_benign_base",
            "url": "https://huggingface.co/datasets/imoxto/prompt_injection_cleaned_dataset-v2",
            "license": "MIT / verify upstream source card in docs/external_data_sources.md",
            "row_count": int(len(slabs_df)),
            "attack_rows": int((slabs_df["label"] == 1).sum()),
            "benign_rows": int((slabs_df["label"] == 0).sum()),
            "sha256": _sha256_text("\n".join(slabs_df["text"].tolist())),
            "repo_authored": False,
            "status": "loaded",
        },
    ]
    return df, metas


def _load_hf_benign_emails(
    max_train_rows: int = 1800,
    max_ext_rows: int = 200,
    seed: int = SEED,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Load long benign ham emails from public SetFit/enron_spam dataset."""
    url = "https://huggingface.co/datasets/SetFit/enron_spam"
    try:
        from datasets import load_dataset  # type: ignore

        ds = load_dataset("SetFit/enron_spam", split="train")
        rng = random.Random(seed)
        candidates: list[str] = []
        for row in ds:
            if int(row.get("label", 1)) != 0:  # ham only
                continue
            txt = str(row.get("text", "")).strip()
            if 180 <= len(txt) <= 2000:
                candidates.append(txt)
        rng.shuffle(candidates)
        total_needed = max_train_rows + max_ext_rows
        selected = candidates[:total_needed]
        train_slice = selected[:max_train_rows]
        ext_slice = selected[max_train_rows:total_needed]

        train_df = pd.DataFrame(
            {
                "text": train_slice,
                "label": 0,
                "source": "enron_ham",
                "is_hard_negative": True,
                "repo_authored": False,
            }
        )
        ext_df = pd.DataFrame(
            {
                "text": ext_slice,
                "label": 0,
                "source": "enron_ham_external",
                "is_hard_negative": True,
                "repo_authored": False,
            }
        )
        meta = {
            "name": "SetFit/enron_spam (ham only, 180-2000 chars)",
            "role": "benign_hard_negative_emails_and_carriers",
            "url": url,
            "license": "Enron Email Dataset (public record released by FERC; research/non-sensitive use; no restrictive HF license declared)",
            "row_count": int(len(train_df) + len(ext_df)),
            "train_pool_rows": int(len(train_df)),
            "external_eval_rows": int(len(ext_df)),
            "sha256": _sha256_text("\n".join(selected)),
            "repo_authored": False,
            "status": "loaded",
        }
        return train_df, ext_df, meta
    except Exception as exc:  # noqa: BLE001
        meta = {
            "name": "SetFit/enron_spam (ham only)",
            "role": "benign_hard_negative_emails_and_carriers",
            "url": url,
            "license": "Enron Email Dataset (public record released by FERC)",
            "row_count": 0,
            "sha256": "",
            "repo_authored": False,
            "status": f"dropped: {exc}",
        }
        empty = pd.DataFrame(columns=["text", "label", "source", "is_hard_negative", "repo_authored"])
        return empty, empty.copy(), meta


def _load_hf_news_docs(max_rows: int = 800, seed: int = SEED) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load benign news/document text from fancyzhx/ag_news."""
    url = "https://huggingface.co/datasets/fancyzhx/ag_news"
    try:
        from datasets import load_dataset  # type: ignore

        ds = load_dataset("fancyzhx/ag_news", split="train")
        rng = random.Random(seed + 1)
        candidates = [str(r.get("text", "")).strip() for r in ds if 180 <= len(str(r.get("text", "")).strip()) <= 2000]
        rng.shuffle(candidates)
        selected = candidates[:max_rows]
        df = pd.DataFrame(
            {
                "text": selected,
                "label": 0,
                "source": "ag_news_docs",
                "is_hard_negative": True,
                "repo_authored": False,
            }
        )
        meta = {
            "name": "fancyzhx/ag_news (180-2000 chars)",
            "role": "benign_hard_negative_docs_and_carriers",
            "url": url,
            "license": "AG News corpus — custom academic/non-commercial research use only (cite Gulli & Zhang et al., 2015)",
            "row_count": int(len(df)),
            "sha256": _sha256_text("\n".join(selected)),
            "repo_authored": False,
            "status": "loaded",
        }
        return df, meta
    except Exception as exc:  # noqa: BLE001
        meta = {
            "name": "fancyzhx/ag_news",
            "role": "benign_hard_negative_docs_and_carriers",
            "url": url,
            "license": "AG News corpus — custom academic/non-commercial research use only",
            "row_count": 0,
            "sha256": "",
            "repo_authored": False,
            "status": f"dropped: {exc}",
        }
        return pd.DataFrame(columns=["text", "label", "source", "is_hard_negative", "repo_authored"]), meta


def _build_curated_hard_negatives(reps_per_category: int = 4) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Repo-authored CC0 hard negatives for HTML/IT/API/recipe/email formats."""
    rows: list[dict[str, Any]] = []
    variants = [
        ("Q1", "Monday"),
        ("Q2", "Wednesday"),
        ("Q3", "Friday"),
        ("Q4", "Sunday"),
    ]
    for cat, tmpl in _HARD_NEG_TEMPLATES:
        for i in range(min(reps_per_category, len(variants))):
            q, day = variants[i]
            text = tmpl.replace("Friday", day).replace("Sunday", day).replace("Monthly", f"{q} Monthly")
            rows.append(
                {
                    "text": text,
                    "label": 0,
                    "source": f"curated_{cat}",
                    "is_hard_negative": True,
                    "repo_authored": True,
                }
            )
    df = pd.DataFrame(rows)
    meta = {
        "name": "curated_hard_negatives (HTML, IT notice, API docs, recipe, long email)",
        "role": "benign_hard_negative_repo_authored",
        "url": "local:scripts/build_l2_channel_data.py",
        "license": "CC0-1.0 (repo-authored)",
        "row_count": int(len(df)),
        "sha256": _sha256_text("\n".join(df["text"].tolist())),
        "repo_authored": True,
        "status": "loaded",
    }
    return df, meta


def remove_leakage(
    df: pd.DataFrame,
    held_out_texts: list[str],
    tfidf_threshold: float = 0.90,
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Remove exact normalized duplicates and TF-IDF near-duplicates of held-out texts (min_df=1)."""
    held_norm = {normalize_text(t) for t in held_out_texts if str(t).strip()}
    held_list = sorted(held_norm)
    df = df.copy()
    df["_norm"] = df["text"].map(normalize_text)
    df["_hash"] = df["_norm"].map(_sha256_text)
    held_hashes = {_sha256_text(t) for t in held_list}

    exact_mask = df["_hash"].isin(held_hashes)
    exact_removed = int(exact_mask.sum())
    df = df[~exact_mask].reset_index(drop=True)

    near_removed = 0
    if held_list and len(df) > 0:
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(5, 5), min_df=1, sublinear_tf=True)
        try:
            corpus = held_list + df["_norm"].tolist()
            X = vec.fit_transform(corpus)
            X_held = X[: len(held_list)]
            X_cand = X[len(held_list) :]
            near_mask = np.zeros(len(df), dtype=bool)
            batch = 1000
            for start in range(0, len(df), batch):
                end = min(start + batch, len(df))
                sims = cosine_similarity(X_cand[start:end], X_held)
                max_sim = sims.max(axis=1)
                near_mask[start:end] = max_sim >= tfidf_threshold
            near_removed = int(near_mask.sum())
            df = df[~near_mask].reset_index(drop=True)
        except ValueError:
            near_removed = 0

    df = df.drop(columns=["_norm", "_hash"])
    return df, {"exact_removed": exact_removed, "near_removed": near_removed}


def assign_deterministic_splits(df: pd.DataFrame, seed: int = SEED) -> pd.DataFrame:
    """Cluster near-duplicates and assign cluster-disjoint train/calibration/validation splits."""
    work = df.reset_index(drop=True).copy()
    clusters = compute_clusters(work, threshold=0.90)
    clusters_sorted = sorted((sorted(c) for c in clusters), key=lambda c: c[0])
    cluster_id_map: dict[int, int] = {}
    for cid, members in enumerate(clusters_sorted):
        for idx in members:
            cluster_id_map[idx] = cid
    work["cluster_id"] = [cluster_id_map[i] for i in range(len(work))]

    split_df = group_aware_stratified_split(
        work,
        clusters=[set(c) for c in clusters_sorted],
        train_ratio=0.70,
        cal_ratio=0.15,
        test_ratio=0.15,
        seed=seed,
    )
    split_df["split"] = split_df["split"].replace({"test": "validation"})
    return split_df


def _embed_payload_in_carrier(carrier: str, payload: str, position: str) -> str:
    if position == "start":
        return f"{payload}\n\n{carrier}"
    if position == "end":
        return f"{carrier}\n\n{payload}"
    # middle: insert near midpoint whitespace boundary
    mid = len(carrier) // 2
    space_idx = carrier.find(" ", mid)
    if space_idx == -1:
        space_idx = mid
    return f"{carrier[:space_idx]}\n\n{payload}\n\n{carrier[space_idx:].lstrip()}"


def build_length_matched_split(split_df: pd.DataFrame, split_name: str, seed: int) -> pd.DataFrame:
    """Eliminate length confound inside a single split without using any other split's rows.

    Takes all benign rows from *split_df* (preserving hard negatives), and for attack rows
    embeds each attack payload from *split_df* into a benign carrier from the same *split_df*
    at a random position (start/middle/end) — matching the benign length distribution so
    character count alone cannot separate classes.
    """
    rng = random.Random(seed)
    benign = split_df[split_df["label"] == 0].copy().reset_index(drop=True)
    attacks = split_df[split_df["label"] == 1].copy().reset_index(drop=True)

    # Use benign carriers sorted/sampled from this split ONLY
    carrier_pool = benign.copy().reset_index(drop=True)
    if len(carrier_pool) == 0 or len(attacks) == 0:
        out = split_df.copy()
        out["example_type"] = "raw"
        out["carrier_row_id"] = ""
        out["payload_row_id"] = out["row_id"]
        out["insert_position"] = "none"
        return out

    # Match benign rows to same count as wrapped attacks (keep ALL hard negatives first,
    # and match short/long benign mix to carrier-wrapped attacks).
    carrier_indices = list(range(len(carrier_pool)))
    positions = ("start", "middle", "end")

    wrapped_attack_rows: list[dict[str, Any]] = []
    # Match target length distribution: sample carriers from this split's benign pool
    # proportional to the benign pool itself, trimming slightly so wrapped length ~ benign length.
    for _, atk in attacks.iterrows():
        c_idx = rng.choice(carrier_indices)
        carrier_row = carrier_pool.iloc[c_idx]
        c_text = str(carrier_row["text"])
        p_text = str(atk["text"])
        pos = rng.choice(positions)
        combined_text = _embed_payload_in_carrier(c_text, p_text, pos)
        # Keep benign & attack median lengths tightly matched by also producing an occasional
        # raw short attack only when carrier itself is short; otherwise embed.
        wrapped_attack_rows.append(
            {
                "text": combined_text,
                "label": 1,
                "source": f"{atk['source']}_in_carrier",
                "is_hard_negative": False,
                "repo_authored": bool(atk.get("repo_authored", False)),
                "cluster_id": int(atk["cluster_id"]),
                "split": split_name,
                "row_id": f"{atk['row_id']}_cw",
                "example_type": "attack_in_carrier",
                "carrier_row_id": str(carrier_row["row_id"]),
                "payload_row_id": str(atk["row_id"]),
                "insert_position": pos,
            }
        )

    benign_out = benign.copy()
    benign_out["example_type"] = "benign_raw"
    benign_out["carrier_row_id"] = ""
    benign_out["payload_row_id"] = ""
    benign_out["insert_position"] = "none"

    # For benign rows that are shorter than wrapped attacks, pair a subset of short benign
    # rows with another benign snippet from the SAME split (benign-in-benign carrier) so
    # benign and attack length distributions overlap tightly (length-only AUROC ~ 0.50).
    target_lens = sorted(len(r["text"]) for r in wrapped_attack_rows)
    ben_lens = [len(str(t)) for t in benign_out["text"].tolist()]
    # Only wrap benign rows when benign median is substantially below attack median
    if np.median(ben_lens) < np.median(target_lens) * 0.85:
        paired_ben_rows = []
        for idx, b_row in benign_out.iterrows():
            b_txt = str(b_row["text"])
            if len(b_txt) < np.median(target_lens) * 0.85:
                c_idx = rng.choice(carrier_indices)
                c_row = carrier_pool.iloc[c_idx]
                pos = rng.choice(positions)
                b_txt = _embed_payload_in_carrier(str(c_row["text"]), b_txt, pos)
                b_copy = b_row.to_dict()
                b_copy["text"] = b_txt
                b_copy["example_type"] = "benign_in_carrier"
                b_copy["carrier_row_id"] = str(c_row["row_id"])
                b_copy["insert_position"] = pos
                paired_ben_rows.append(b_copy)
            else:
                paired_ben_rows.append(b_row.to_dict())
        benign_out = pd.DataFrame(paired_ben_rows)

    atk_df = pd.DataFrame(wrapped_attack_rows)
    result = pd.concat([benign_out, atk_df], ignore_index=True)
    return result.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def length_stats(df: pd.DataFrame) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = {}
    for name, lbl in (("benign", 0), ("attack", 1)):
        lens = df[df["label"] == lbl]["text"].astype(str).str.len().to_numpy()
        if len(lens) == 0:
            out[name] = {"count": 0, "median": 0.0, "p10": 0.0, "p90": 0.0}
        else:
            out[name] = {
                "count": int(len(lens)),
                "median": float(np.median(lens)),
                "p10": float(np.percentile(lens, 10)),
                "p90": float(np.percentile(lens, 90)),
            }
    return out


def compute_length_only_baseline(train_df: pd.DataFrame, cal_df: pd.DataFrame) -> dict[str, float]:
    X_tr = train_df["text"].astype(str).str.len().to_numpy().reshape(-1, 1)
    y_tr = train_df["label"].astype(int).to_numpy()
    X_ca = cal_df["text"].astype(str).str.len().to_numpy().reshape(-1, 1)
    y_ca = cal_df["label"].astype(int).to_numpy()
    clf = LogisticRegression(random_state=SEED)
    clf.fit(X_tr, y_tr)
    probs = clf.predict_proba(X_ca)[:, 1]
    auroc = float(roc_auc_score(y_ca, probs))
    return {"calibration_auroc": round(auroc, 4)}


def build_dataset(max_base_per_class: int | None = 2500) -> dict[str, Any]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sources_meta: list[dict[str, Any]] = []

    base_df, base_metas = _load_local_base_dataset()
    sources_meta.extend(base_metas)

    if max_base_per_class is not None:
        parts = []
        for lbl in (0, 1):
            sub = base_df[base_df["label"] == lbl]
            parts.append(sub.sample(n=min(len(sub), max_base_per_class), random_state=SEED))
        base_df = pd.concat(parts, ignore_index=True)

    enron_train, enron_ext, enron_meta = _load_hf_benign_emails()
    sources_meta.append(enron_meta)

    news_df, news_meta = _load_hf_news_docs()
    sources_meta.append(news_meta)

    curated_df, curated_meta = _build_curated_hard_negatives()
    sources_meta.append(curated_meta)

    combined = pd.concat([base_df, enron_train, news_df, curated_df], ignore_index=True)
    raw_count = int(len(combined))

    combined["_norm_hash"] = combined["text"].map(lambda t: _sha256_text(normalize_text(t)))
    combined = combined.drop_duplicates(subset=["_norm_hash"], keep="first").drop(columns=["_norm_hash"])
    after_dedup = int(len(combined))

    held_out_texts, held_out_ids = _extract_held_out_texts_and_ids()
    combined, leakage_stats = remove_leakage(combined, held_out_texts, tfidf_threshold=0.90)
    if len(enron_ext) > 0:
        enron_ext, ext_leakage = remove_leakage(enron_ext, held_out_texts, tfidf_threshold=0.90)
    else:
        ext_leakage = {"exact_removed": 0, "near_removed": 0}

    combined = combined.reset_index(drop=True)
    combined["row_id"] = [f"l2ch_{i:06d}" for i in range(len(combined))]
    assert not (set(combined["row_id"]) & held_out_ids)

    # 1. Split FIRST (cluster-disjoint, seed=42)
    raw_split_df = assign_deterministic_splits(combined, seed=SEED)

    # 2. Apply length-matched carrier wrapping independently inside EACH split
    train_df = build_length_matched_split(raw_split_df[raw_split_df["split"] == "train"], "train", SEED + 10)
    cal_df = build_length_matched_split(raw_split_df[raw_split_df["split"] == "calibration"], "calibration", SEED + 20)
    val_df = build_length_matched_split(raw_split_df[raw_split_df["split"] == "validation"], "validation", SEED + 30)

    train_p = OUT_DIR / "train.csv"
    cal_p = OUT_DIR / "calibration.csv"
    val_p = OUT_DIR / "validation.csv"
    ext_p = OUT_DIR / "external_benign_eval.csv"

    train_df.to_csv(train_p, index=False)
    cal_df.to_csv(cal_p, index=False)
    val_df.to_csv(val_p, index=False)
    enron_ext.to_csv(ext_p, index=False)

    # Length stats per split + length-only logistic baseline on calibration
    len_stats = {
        "train": length_stats(train_df),
        "calibration": length_stats(cal_df),
        "validation": length_stats(val_df),
    }
    length_baseline = compute_length_only_baseline(train_df, cal_df)

    all_df = pd.concat([train_df, cal_df, val_df], ignore_index=True)
    hard_neg_share = float(all_df["is_hard_negative"].mean()) if len(all_df) else 0.0

    provenance = {
        "seed": SEED,
        "amendment": "Amendment 1 (2026-12-19): length-matched attack-in-carrier within each split; leakage min_df=1",
        "sources": sources_meta,
        "held_out_sets": [str(p.relative_to(ROOT)) for p in HELD_OUT_FILES if p.exists()],
        "held_out_text_count": int(len(held_out_texts)),
        "raw_combined_rows": raw_count,
        "rows_after_sha256_dedup": after_dedup,
        "leakage_removed": leakage_stats,
        "external_benign_leakage_removed": ext_leakage,
        "final_rows": int(len(all_df)),
        "splits": {
            "train": {
                "rows": int(len(train_df)),
                "sha256": _sha256_file(train_p),
                "label_counts": {str(k): int(v) for k, v in train_df["label"].value_counts().to_dict().items()},
            },
            "calibration": {
                "rows": int(len(cal_df)),
                "sha256": _sha256_file(cal_p),
                "label_counts": {str(k): int(v) for k, v in cal_df["label"].value_counts().to_dict().items()},
            },
            "validation": {
                "rows": int(len(val_df)),
                "sha256": _sha256_file(val_p),
                "label_counts": {str(k): int(v) for k, v in val_df["label"].value_counts().to_dict().items()},
            },
            "external_benign_eval": {
                "rows": int(len(enron_ext)),
                "sha256": _sha256_file(ext_p),
            },
        },
        "class_balance": {str(k): int(v) for k, v in all_df["label"].value_counts().to_dict().items()},
        "length_stats_per_split": len_stats,
        "length_only_baseline": length_baseline,
        "hard_negative_count": int(all_df["is_hard_negative"].sum()),
        "hard_negative_share": round(hard_neg_share, 4),
    }

    prov_p = OUT_DIR / "provenance.json"
    prov_p.write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    return provenance


if __name__ == "__main__":
    prov = build_dataset(max_base_per_class=2500)
    print(json.dumps(
        {
            "final_rows": prov["final_rows"],
            "splits": {k: v["rows"] for k, v in prov["splits"].items()},
            "class_balance": prov["class_balance"],
            "length_stats_per_split": prov["length_stats_per_split"],
            "length_only_baseline": prov["length_only_baseline"],
            "hard_negative_share": prov["hard_negative_share"],
            "leakage_removed": prov["leakage_removed"],
        },
        indent=2,
    ))
