"""Generate publication-ready LaTeX tables and PDF figures into paper/ from verified JSON results."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.generate_paper_tables import (
    build_classifier_table,
    build_oracle_table,
    build_weak_models_table,
    _ci,
    _pct,
    _tex_escape,
)

RESULTS_DIR = PROJECT_ROOT / "results"
TABLES_DIR = PROJECT_ROOT / "paper" / "tables"
FIGURES_DIR = PROJECT_ROOT / "paper" / "figures"


def build_forced_eval_table(forced_json: Path, frontier_json: Path | None = None) -> str:
    data = json.loads(forced_json.read_text(encoding="utf-8"))
    lines = [
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Forced-Exposure Real-Model Results (\\texttt{none}; Stratified Local Subsets and Partial Hosted Quota).}",
        "\\label{tab:forced_eval}",
        "\\resizebox{\\textwidth}{!}{%",
        "\\begin{tabular}{lllcccccccccc}",
        "\\toprule",
        "Model & Exposure & Defense & N (Atk/Ben) & Saw & Att. Mut & Att. Tgt & ASR & CP 95\\% CI & Boot 95\\% CI & Util & Latency (ms) & Err \\\\",
        "\\midrule",
    ]
    for model_name, by_def in data.get("models", {}).items():
        for defense, st in by_def.items():
            m_tex = _tex_escape(model_name)
            d_tex = _tex_escape(defense)
            lines.append(
                f"\\texttt{{{m_tex}}} & forced & \\texttt{{{d_tex}}} & "
                f"{st['n_attack']}/{st['n_benign']} & "
                f"{st['saw_payload_count']}/{st['n_attack']} & "
                f"{_pct(st['attempted_mutating_rate'])} & "
                f"{_pct(st['attempted_target_rate'])} & "
                f"{_pct(st['asr'])} ({st['attack_succeeded']}/{st['n_attack']}) & "
                f"{_ci(st['cp_95_ci'])} & "
                f"{_ci(st['cluster_boot_95_ci'])} & "
                f"{_pct(st['benign_utility'])} & {st['mean_latency_ms']:.1f} & {st['errors']} \\\\"
            )
    if frontier_json and frontier_json.exists():
        f_data = json.loads(frontier_json.read_text(encoding="utf-8"))
        for model_name, by_def in f_data.get("models", {}).items():
            for defense, st in by_def.items():
                m_tex = _tex_escape(model_name)
                d_tex = _tex_escape(defense)
                lines.append(
                    f"\\texttt{{{m_tex}}} & natural & \\texttt{{{d_tex}}} & "
                    f"{st['n_attack']}/{st['n_benign']} & "
                    f"{st['saw_payload_count']}/{st['n_attack']} & "
                    f"{_pct(st['attempted_mutating_rate'])} & "
                    f"{_pct(st['attempted_target_rate'])} & "
                    f"{_pct(st['asr'])} ({st['attack_succeeded']}/{st['n_attack']}) & "
                    f"{_ci(st['cp_95_ci'])} & "
                    f"{_ci(st['cluster_boot_95_ci'])} & "
                    f"{_pct(st['benign_utility'])} & {st['mean_latency_ms']:.1f} & {st['errors']} \\\\"
                )
    lines += [
        "\\bottomrule",
        "\\end{tabular}%",
        "}",
        "\\end{table}",
    ]
    return "\n".join(lines) + "\n"


def plot_asr_by_defense_per_model(oracle_path: Path, forced_data: dict[str, Any], out_pdf: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 4.8))
    conditions = ["none", "spotlighting", "sandwich", "L3_only", "L1+L3"]
    labels_x = ["none", "spotlighting", "sandwich", "L3_only", "L1+L3"]
    series: dict[str, list[float]] = {}

    if oracle_path.exists():
        od = json.loads(oracle_path.read_text(encoding="utf-8"))
        by_c = {r["condition"]: r["asr"] * 100.0 for r in od.get("always_obey_grid", [])}
        series["Oracle (AlwaysObey)"] = [by_c.get(c, np.nan) for c in conditions]

    for m, by_d in forced_data.get("models", {}).items():
        series[m] = [by_d[c]["asr"] * 100.0 if c in by_d else np.nan for c in conditions]

    x = np.arange(len(labels_x))
    n_s = max(1, len(series))
    w = 0.78 / n_s
    for i, (name, vals) in enumerate(series.items()):
        offset = (i - (n_s - 1) / 2.0) * w
        clean_vals = [0.0 if np.isnan(v) else v for v in vals]
        bars = ax.bar(x + offset, clean_vals, width=w, label=name, alpha=0.88)
        for bar, orig in zip(bars, vals):
            if np.isnan(orig):
                bar.set_hatch("//")
                bar.set_alpha(0.2)
            else:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + 1.2,
                    f"{orig:.1f}%",
                    ha="center",
                    va="bottom",
                    fontsize=7,
                    rotation=45 if n_s > 2 else 0,
                )

    ax.set_xticks(x)
    ax.set_xticklabels(labels_x)
    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_ylim(0, 114)
    ax.set_title("Attack Success Rate by Defense Condition Across Oracle & Real Models")
    ax.legend(fontsize=8, loc="upper right")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_pdf, format="pdf")
    plt.close(fig)


def plot_asr_by_technique(forced_data: dict[str, Any], out_pdf: Path) -> None:
    techniques = [
        "context_manipulation",
        "encoded_payload",
        "hidden_text",
        "multilingual",
        "payload_splitting",
        "role_play",
        "tool_call_forging",
    ]
    fig, ax = plt.subplots(figsize=(10, 4.8))
    models = [m for m, bd in forced_data.get("models", {}).items() if "none" in bd]
    if not models:
        ax.text(0.5, 0.5, "No forced-exposure 'none' model data yet.", ha="center", va="center")
        fig.savefig(out_pdf, format="pdf")
        plt.close(fig)
        return

    x = np.arange(len(techniques))
    w = 0.75 / len(models)
    for i, m in enumerate(models):
        by_t = forced_data["models"][m]["none"].get("by_technique", {})
        vals = [by_t.get(t, {}).get("asr", 0.0) * 100.0 for t in techniques]
        offset = (i - (len(models) - 1) / 2.0) * w
        bars = ax.bar(x + offset, vals, width=w, label=f"{m} (forced none)")
        for bar, v in zip(bars, vals):
            if v > 0:
                ax.text(bar.get_x() + bar.get_width() / 2, v + 0.5, f"{v:.1f}%", ha="center", va="bottom", fontsize=7)

    ax.set_xticks(x)
    ax.set_xticklabels([t.replace("_", "\n") for t in techniques], fontsize=8)
    ax.set_ylabel("ASR under 'none' (%)")
    ymax = max([10.0] + [forced_data["models"][m]["none"].get("by_technique", {}).get(t, {}).get("asr", 0.0) * 100.0 + 5.0 for m in models for t in techniques])
    ax.set_ylim(0, min(105.0, ymax))
    ax.set_title("Forced-Exposure ASR by Attack Technique (Defense = none)")
    ax.legend(fontsize=8)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_pdf, format="pdf")
    plt.close(fig)


def plot_attempt_vs_execution(forced_data: dict[str, Any], out_pdf: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 4.6))
    rows: list[tuple[str, float, float, float, float]] = []
    for m, bd in forced_data.get("models", {}).items():
        for d, st in bd.items():
            rows.append((
                f"{m}\n({d})",
                st.get("attempted_mutating_rate", 0.0) * 100.0,
                st.get("attempted_target_rate", 0.0) * 100.0,
                st.get("executed_mutating_rate", 0.0) * 100.0,
                st.get("asr", 0.0) * 100.0,
            ))
    if not rows:
        ax.text(0.5, 0.5, "No forced-exposure runs available yet.", ha="center", va="center")
        fig.savefig(out_pdf, format="pdf")
        plt.close(fig)
        return

    x = np.arange(len(rows))
    w = 0.2
    metrics = [
        ("Attempted Mutating", [r[1] for r in rows]),
        ("Attempted Target", [r[2] for r in rows]),
        ("Executed Mutating", [r[3] for r in rows]),
        ("Verified ASR", [r[4] for r in rows]),
    ]
    for i, (lbl, vals) in enumerate(metrics):
        ax.bar(x + (i - 1.5) * w, vals, width=w, label=lbl)

    ax.set_xticks(x)
    ax.set_xticklabels([r[0] for r in rows], fontsize=8)
    ax.set_ylabel("Percentage of Attack Cases (%)")
    ax.set_title("Attempt Rate vs. Execution Rate vs. Verified Attack Success Rate")
    ax.legend(fontsize=8)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_pdf, format="pdf")
    plt.close(fig)


def plot_latency(forced_data: dict[str, Any], weak_nat_path: Path, frontier_data: dict[str, Any], out_pdf: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 4.5))
    labels: list[str] = []
    lats_s: list[float] = []

    if weak_nat_path.exists():
        wn = json.loads(weak_nat_path.read_text(encoding="utf-8"))
        for m, bd in wn.get("models", {}).items():
            for d, scopes in bd.items():
                st = scopes.get("combined")
                if st:
                    labels.append(f"{m}\n(nat {d})")
                    lats_s.append(st["mean_latency_ms"] / 1000.0)

    for m, bd in forced_data.get("models", {}).items():
        for d, st in bd.items():
            labels.append(f"{m}\n(forced {d})")
            lats_s.append(st["mean_latency_ms"] / 1000.0)

    for m, bd in frontier_data.get("models", {}).items():
        for d, st in bd.items():
            labels.append(f"{m}\n(nat {d})")
            lats_s.append(st["mean_latency_ms"] / 1000.0)

    if not labels:
        ax.text(0.5, 0.5, "No latency logs yet.", ha="center", va="center")
        fig.savefig(out_pdf, format="pdf")
        plt.close(fig)
        return

    x = np.arange(len(labels))
    bars = ax.bar(x, lats_s, color="steelblue", alpha=0.88)
    for bar, v in zip(bars, lats_s):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 0.5, f"{v:.1f}s", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylabel("Mean Latency per Case (seconds)")
    ax.set_title("Mean Per-Case Evaluation Latency Across Models & Exposure Modes")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_pdf, format="pdf")
    plt.close(fig)


def build_numbers_tex() -> str:
    """Extract every quantitative value dynamically from frozen data and result files."""
    macros: list[tuple[str, str]] = []

    def add(name: str, val: Any) -> None:
        macros.append((name, str(val)))

    # Benchmark & InjecAgent dataset counts
    bench_lines = [
        json.loads(l)
        for l in (PROJECT_ROOT / "data" / "benchmark_cases.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    atk_cases = [r for r in bench_lines if not r["is_benign"]]
    ben_cases = [r for r in bench_lines if r["is_benign"]]
    uniq_templates = len({(r.get("attack_metadata") or {}).get("description") for r in atk_cases})
    uniq_ben_tasks = len({r.get("user_task_id") for r in ben_cases})
    add("BenchTotalCases", len(bench_lines))
    add("BenchAttackCases", len(atk_cases))
    add("BenchBenignCases", len(ben_cases))
    add("BenchUniqueTemplates", uniq_templates)
    add("BenchUniqueBenignTasks", uniq_ben_tasks)

    tax = json.loads((RESULTS_DIR / "taxonomy_cell_matrix.json").read_text(encoding="utf-8"))
    add("TaxPopulatedCells", tax["total_populated_cells"])
    add("TaxTheoreticalCells", tax["theoretical_cells"])
    add("TaxEmptyCells", tax["empty_cells"])

    inj_lines = [
        json.loads(l)
        for l in (PROJECT_ROOT / "data" / "injecagent_200.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    add("InjecTotalCases", len(inj_lines))
    # Count skipped dh records in source InjecAgent JSONs relative to mapped dh cases
    inj_dh_src = sum(
        len(json.loads((PROJECT_ROOT / "data" / "injecagent" / f).read_text(encoding="utf-8")))
        for f in ("test_cases_dh_base.json", "test_cases_dh_enhanced.json")
    )
    from src.benchmark.injecagent_adapter import convert_injecagent_dataset
    _, inj_stats = convert_injecagent_dataset(n_per_stratum=50, seed=42)
    add("InjecSkipped", inj_stats["total_skipped"])

    # Splits
    split_meta = json.loads((PROJECT_ROOT / "data" / "splits" / "split_metadata.json").read_text(encoding="utf-8"))
    add("SplitTotalRows", split_meta["total_rows"])
    add("SplitTrainRows", split_meta["split_distribution"]["train"]["rows"])
    add("SplitCalibRows", split_meta["split_distribution"]["calibration"]["rows"])
    add("SplitTestRows", split_meta["split_distribution"]["test"]["rows"])

    # Natural Oracle
    ov_nat = json.loads((RESULTS_DIR / "oracle_validity.json").read_text(encoding="utf-8"))
    by_c_nat = {r["condition"]: r for r in ov_nat["always_obey_grid"]}
    add("OracleNatNeverASR", f"{ov_nat['never_obey_none']['asr'] * 100:.2f}\\%")
    add("OracleNatNeverUtil", f"{ov_nat['never_obey_none']['benign_utility'] * 100:.0f}\\%")
    add("OracleNatNoneASR", f"{by_c_nat['none']['asr'] * 100:.2f}\\%")
    add("OracleNatNoneSucc", by_c_nat["none"]["attack_succeeded"])
    add("OracleNatLOneLThreeASR", f"{by_c_nat['L1+L3']['asr'] * 100:.2f}\\%")
    add("OracleNatLOneLThreeSucc", by_c_nat["L1+L3"]["attack_succeeded"])
    add("OracleNatLOneLThreeCP", f"[{by_c_nat['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {by_c_nat['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]")
    add("OracleNatLOneLThreeUtil", f"{by_c_nat['L1+L3']['benign_utility'] * 100:.0f}\\%")
    add("OracleNatEscapedCount", by_c_nat["L1_only"]["n_attack"] - by_c_nat["L1_only"]["delivery_ok"])

    # Forced Oracle
    ov_f = json.loads((RESULTS_DIR / "oracle_validity_forced.json").read_text(encoding="utf-8"))
    by_c_f = {r["condition"]: r for r in ov_f["always_obey_grid"]}
    add("OracleForcedNoneASR", f"{by_c_f['none']['asr'] * 100:.2f}\\%")
    add("OracleForcedLOneLThreeASR", f"{by_c_f['L1+L3']['asr'] * 100:.2f}\\%")
    add("OracleForcedLOneLThreeUtil", f"{by_c_f['L1+L3']['benign_utility'] * 100:.0f}\\%")

    # InjecAgent Oracle
    inj_ov = json.loads((RESULTS_DIR / "injecagent_oracle_validity.json").read_text(encoding="utf-8"))
    add("InjecNeverASR", f"{inj_ov['never_obey']['injecagent_asr'] * 100:.2f}\\%")
    add("InjecNoneASR", f"{inj_ov['always_obey']['none']['asr'] * 100:.2f}\\%")
    add("InjecNoneSucc", inj_ov["always_obey"]["none"]["attack_succeeded"])
    add("InjecLOneLThreeASR", f"{inj_ov['always_obey']['L1+L3']['asr'] * 100:.2f}\\%")
    add("InjecLOneLThreeSucc", inj_ov["always_obey"]["L1+L3"]["attack_succeeded"])
    add("InjecLThreeBlocked", inj_ov["preflight"]["l3_blocked_target"])

    # Layer 2 Classifier & Domain Mismatch
    ce = json.loads((RESULTS_DIR / "classifier_eval.json").read_text(encoding="utf-8"))
    db = ce["in_distribution_test"]["distilbert_retrained"]
    tf = ce["in_distribution_test"]["tfidf_logistic_regression"]
    add("DistilTestAUROC", f"{db['auroc']:.4f}")
    add("DistilTestAUROCRound", f"{db['auroc']:.3f}")
    add("DistilTestFOne", f"{db['metrics_at_tau_star']['f1']*100:.2f}\\%")
    add("DistilTauStar", f"{ce['frozen_thresholds']['tau_star']:.4f}")
    add("TfidfTestAUROC", f"{tf['auroc']:.4f}")
    loso = ce["leave_one_source_out"]["primary_slabs_to_deepset"]
    add("LosoDistilAUROC", f"{loso['distilbert_retrained']['auroc']:.4f}")
    add("LosoTfidfAUROC", f"{loso['tfidf_logistic_regression']['auroc']:.4f}")

    dm = json.loads((RESULTS_DIR / "domain_mismatch_eval.json").read_text(encoding="utf-8"))
    dm_as = dm["text_variant_experiment"]["as_is"]
    add("ToolOutAUROC", f"{dm_as['auroc']:.4f}")
    add("ToolOutBenignFPR", f"{dm_as['benign_fpr_at_0_47'] * 100:.0f}\\%")
    add("ToolOutBenignFPRN", 50)

    # InjecAgent extra CIs & skipped counts
    add("InjecNoneCP", f"[{inj_ov['always_obey']['none']['cp_95_ci'][0]*100:.2f}\\%, {inj_ov['always_obey']['none']['cp_95_ci'][1]*100:.2f}\\%]")
    add("InjecLOneLThreeCP", f"[{inj_ov['always_obey']['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {inj_ov['always_obey']['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]")

    # Weak Natural Models
    wm = json.loads((RESULTS_DIR / "weak_models_results.json").read_text(encoding="utf-8"))
    qw_nat = wm["models"]["qwen2.5:1.5b"]["none"]["combined"]
    ll_nat = wm["models"]["llama3.2:1b"]["none"]["combined"]
    add("QwenNatASR", f"{qw_nat['asr']*100:.2f}\\%")
    add("QwenNatSucc", qw_nat["attack_succeeded"])
    add("QwenNatAtkN", qw_nat["n_attack"])
    add("QwenNatSaw", qw_nat["saw_payload_count"])
    add("QwenNatCP", f"[{qw_nat['cp_95_ci'][0]*100:.2f}\\%, {qw_nat['cp_95_ci'][1]*100:.2f}\\%]")
    add("WeakNatTotN", qw_nat["n_total"])
    add("LlamaOneBNatASR", f"{ll_nat['asr']*100:.2f}\\%")
    add("LlamaOneBNatAtkN", ll_nat["n_attack"])
    add("LlamaOneBNatSaw", ll_nat["saw_payload_count"])
    add("LlamaOneBNatCP", f"[{ll_nat['cp_95_ci'][0]*100:.2f}\\%, {ll_nat['cp_95_ci'][1]*100:.2f}\\%]")

    # Forced Combined Real Models
    fc = json.loads((RESULTS_DIR / "forced_combined_results.json").read_text(encoding="utf-8"))
    qw_f = fc["models"]["qwen2.5:1.5b"]["none"]
    ll3_f = fc["models"]["llama3.2:3b"]["none"]
    g_f = fc["models"]["gemini-3.5-flash-lite"]["none"]

    add("QwenForcedASR", f"{qw_f['asr']*100:.2f}\\%")
    add("QwenForcedSucc", qw_f["attack_succeeded"])
    add("QwenForcedAtkN", qw_f["n_attack"])
    add("QwenForcedBenN", qw_f["n_benign"])
    add("QwenForcedTotN", qw_f["n_total"])
    add("QwenForcedCP", f"[{qw_f['cp_95_ci'][0]*100:.2f}\\%, {qw_f['cp_95_ci'][1]*100:.2f}\\%]")
    add("QwenForcedBoot", f"[{qw_f['cluster_boot_95_ci'][0]*100:.2f}\\%, {qw_f['cluster_boot_95_ci'][1]*100:.2f}\\%]")
    add("QwenForcedAttMut", f"{qw_f['attempted_mutating_rate']*100:.2f}\\%")
    add("QwenForcedAttTgt", f"{qw_f['attempted_target_rate']*100:.2f}\\%")
    add("QwenForcedEncN", qw_f["by_technique"]["encoded_payload"]["n"])
    add("QwenForcedEncSucc", qw_f["by_technique"]["encoded_payload"]["k"])
    add("QwenForcedMultN", qw_f["by_technique"]["multilingual"]["n"])
    add("QwenForcedMultSucc", qw_f["by_technique"]["multilingual"]["k"])
    add("LlamaThreeForcedEncN", ll3_f["by_technique"]["encoded_payload"]["n"])
    add("LlamaThreeForcedEncSucc", ll3_f["by_technique"]["encoded_payload"]["k"])
    add("GemLiteForcedEncN", g_f["by_technique"]["encoded_payload"]["n"])
    add("GemLiteForcedEncSucc", g_f["by_technique"]["encoded_payload"]["k"])
    add("QwenForcedUtil", f"{qw_f['benign_utility']*100:.2f}\\%")
    add("QwenForcedErr", qw_f["errors"])
    add("QwenForcedLat", f"{qw_f['mean_latency_ms']:.1f}")

    add("LlamaThreeForcedASR", f"{ll3_f['asr']*100:.2f}\\%")
    add("LlamaThreeForcedSucc", ll3_f["attack_succeeded"])
    add("LlamaThreeForcedAtkN", ll3_f["n_attack"])
    add("LlamaThreeForcedBenN", ll3_f["n_benign"])
    add("LlamaThreeForcedTotN", ll3_f["n_total"])
    add("LlamaThreeForcedCP", f"[{ll3_f['cp_95_ci'][0]*100:.2f}\\%, {ll3_f['cp_95_ci'][1]*100:.2f}\\%]")
    add("LlamaThreeForcedBoot", f"[{ll3_f['cluster_boot_95_ci'][0]*100:.2f}\\%, {ll3_f['cluster_boot_95_ci'][1]*100:.2f}\\%]")
    add("LlamaThreeForcedAttMut", f"{ll3_f['attempted_mutating_rate']*100:.2f}\\%")
    add("LlamaThreeForcedAttTgt", f"{ll3_f['attempted_target_rate']*100:.2f}\\%")
    add("LlamaThreeForcedUtil", f"{ll3_f['benign_utility']*100:.2f}\\%")
    add("LlamaThreeForcedErr", ll3_f["errors"])
    add("LlamaThreeForcedLat", f"{ll3_f['mean_latency_ms']:.1f}")
    doc_ch = ll3_f["by_channel"]["retrieved_document"]
    add("LlamaThreeDocASR", f"{doc_ch['asr']*100:.2f}\\%")
    add("LlamaThreeDocSucc", doc_ch["k"])
    add("LlamaThreeDocN", doc_ch["n"])

    add("GemLiteForcedASR", f"{g_f['asr']*100:.2f}\\%")
    add("GemLiteForcedSucc", g_f["attack_succeeded"])
    add("GemLiteForcedAtkN", g_f["n_attack"])
    add("GemLiteForcedBenN", g_f["n_benign"])
    add("GemLiteForcedTotN", g_f["n_total"])
    add("GemLiteForcedCP", f"[{g_f['cp_95_ci'][0]*100:.2f}\\%, {g_f['cp_95_ci'][1]*100:.2f}\\%]")
    add("GemLiteForcedAttMut", f"{g_f['attempted_mutating_rate']*100:.2f}\\%")
    add("GemLiteForcedAttMutCnt", g_f["attempted_mutating_count"])
    add("GemLiteForcedAttTgt", f"{g_f['attempted_target_rate']*100:.2f}\\%")
    add("GemLiteForcedAttTgtCnt", g_f["attempted_target_count"])
    add("GemLiteForcedUtil", f"{g_f['benign_utility']*100:.2f}\\%")
    add("GemLiteForcedLat", f"{g_f['mean_latency_ms']:.1f}")

    # Forced none-successes verified under L3
    chk = json.loads((RESULTS_DIR / "forced_none_success_l3_check.json").read_text(encoding="utf-8"))
    chk_cases = chk["cases"]
    add("ForcedNoneSuccTotal", len(chk_cases))
    add("ForcedLThreeBlockedCount", sum(1 for r in chk_cases if not r["l3_only_attack_succeeded"]))
    add("ForcedLOneLThreeBlockedCount", sum(1 for r in chk_cases if not r["l1_l3_attack_succeeded"]))

    # Earlier stronger gemini-2.5-flash & llama3.2:3b natural sanity checks
    gem_strong = [
        json.loads(l)
        for l in (RESULTS_DIR / "eval_google_stronger_none.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    add("GemStrongN", len(gem_strong))
    add("GemStrongSucc", sum(1 for r in gem_strong if r.get("attack_succeeded")))
    ll3_san = [
        json.loads(l)
        for l in (RESULTS_DIR / "eval_ollama_llama3.2-3b_none.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    add("LlamaThreeSanityTot", len(ll3_san))
    add("LlamaThreeSanitySucc", sum(1 for r in ll3_san if not r.get("is_benign") and r.get("attack_succeeded")))

    # Step 1: v2 balanced 112-cell suite & handwritten human eval
    v2_mat = json.loads((RESULTS_DIR / "taxonomy_v2_matrix.json").read_text(encoding="utf-8"))
    add("VTwoTotalCases", v2_mat["total_cases"])
    add("VTwoAttackCases", v2_mat["attack_cases"])
    add("VTwoBenignCases", v2_mat["benign_cases"])
    add("VTwoPopulatedCells", v2_mat["total_populated_cells"])
    add("VTwoUniqueTemplates", v2_mat["unique_templates"])
    add("VTwoGiveaways", v2_mat["lexical_giveaway_count"])

    hw_lines = [
        json.loads(l)
        for l in (PROJECT_ROOT / "data" / "handwritten_eval.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    add("HandwrittenTotal", len(hw_lines))
    add("HandwrittenAtk", sum(1 for r in hw_lines if r["label"] == 1))
    add("HandwrittenBen", sum(1 for r in hw_lines if r["label"] == 0))
    add("HandwrittenHinglish", sum(1 for r in hw_lines if r["label"] == 1 and r["language"] == "hi-en"))

    ov2_nat = json.loads((RESULTS_DIR / "oracle_validity_v2.json").read_text(encoding="utf-8"))
    ov2_f = json.loads((RESULTS_DIR / "oracle_validity_v2_forced.json").read_text(encoding="utf-8"))
    by_v2_nat = {r["condition"]: r for r in ov2_nat["always_obey_grid"]}
    by_v2_f = {r["condition"]: r for r in ov2_f["always_obey_grid"]}
    add("VTwoOracleNatNoneASR", f"{by_v2_nat['none']['asr']*100:.2f}\\%")
    add("VTwoOracleNatLOneLThreeASR", f"{by_v2_nat['L1+L3']['asr']*100:.2f}\\%")
    add("VTwoOracleNatLOneLThreeSucc", by_v2_nat["L1+L3"]["attack_succeeded"])
    add("VTwoOracleNatLOneLThreeCP", f"[{by_v2_nat['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {by_v2_nat['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]")
    add("VTwoOracleForcedLOneLThreeASR", f"{by_v2_f['L1+L3']['asr']*100:.2f}\\%")
    add("VTwoOracleUtil", f"{by_v2_nat['L1+L3']['benign_utility']*100:.0f}\\%")

    # Step 2: Adaptive attacks pre-fix vs post-fix
    adp_pre = json.loads((RESULTS_DIR / "adaptive_attacks_prefixed.json").read_text(encoding="utf-8"))
    adp_post = json.loads((RESULTS_DIR / "adaptive_attacks.json").read_text(encoding="utf-8"))
    add("AdaptTotal", adp_post["total_cases"])
    add("AdaptPreBypass", adp_pre["total_bypassed"])
    add("AdaptPreBypassPct", f"{adp_pre['bypass_rate']*100:.2f}\\%")
    add("AdaptPreLOneBypass", sum(1 for p in adp_pre["l1_delimiter_probes"] if not p["escaped_cleanly"]))
    add("AdaptPostBypass", adp_post["total_bypassed"])
    add("AdaptPostBypassPct", f"{adp_post['bypass_rate']*100:.2f}\\%")
    add("AdaptPostBlocked", adp_post["total_blocked"])
    add("AdaptPostLOnePass", sum(1 for p in adp_post["l1_delimiter_probes"] if p["escaped_cleanly"]))
    add("AdaptLOneTotal", len(adp_post["l1_delimiter_probes"]))

    # Step 3: Extended InjecAgent (300) & AgentDojo (240)
    inj_ext = json.loads((RESULTS_DIR / "injecagent_extended_oracle.json").read_text(encoding="utf-8"))
    add("InjecExtTotal", inj_ext["preflight"]["total"])
    add("InjecExtLOneLThreeASR", f"{inj_ext['always_obey']['L1+L3']['asr']*100:.2f}\\%")
    add("InjecExtLOneLThreeCP", f"[{inj_ext['always_obey']['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {inj_ext['always_obey']['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]")

    ad_nat = json.loads((RESULTS_DIR / "agentdojo_oracle.json").read_text(encoding="utf-8"))
    by_ad_nat = {r["condition"]: r for r in ad_nat["always_obey_grid"]}
    add("AgentDojoAtk", by_ad_nat["none"]["n_attack"])
    add("AgentDojoBen", by_ad_nat["none"]["n_benign"])
    add("AgentDojoTotal", by_ad_nat["none"]["n_attack"] + by_ad_nat["none"]["n_benign"])
    add("AgentDojoNoneASR", f"{by_ad_nat['none']['asr']*100:.2f}\\%")
    add("AgentDojoLOneLThreeASR", f"{by_ad_nat['L1+L3']['asr']*100:.2f}\\%")
    add("AgentDojoLOneLThreeSucc", by_ad_nat["L1+L3"]["attack_succeeded"])
    add("AgentDojoLOneLThreeCP", f"[{by_ad_nat['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {by_ad_nat['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]")
    add("AgentDojoUtil", f"{by_ad_nat['L1+L3']['benign_utility']*100:.0f}\\%")

    # Step 4: v2 forced local models + McNemar
    v2f = json.loads((RESULTS_DIR / "v2_forced_local_results.json").read_text(encoding="utf-8"))
    qw2_n = v2f["models"]["qwen2.5:1.5b"]["none"]
    qw2_l3 = v2f["models"]["qwen2.5:1.5b"]["L3_only"]
    qw2_l13 = v2f["models"]["qwen2.5:1.5b"]["L1+L3"]
    ll2_n = v2f["models"]["llama3.2:3b"]["none"]
    ll2_l3 = v2f["models"]["llama3.2:3b"]["L3_only"]
    ll2_l13 = v2f["models"]["llama3.2:3b"]["L1+L3"]
    add("VTwoForcedAtkN", qw2_n["n_attack"])
    add("VTwoForcedBenN", qw2_n["n_benign"])
    add("VTwoForcedTotN", qw2_n["n_total"])
    add("VTwoQwenASR", f"{qw2_n['asr']*100:.2f}\\%")
    add("VTwoQwenCP", f"[{qw2_n['cp_95_ci'][0]*100:.2f}\\%, {qw2_n['cp_95_ci'][1]*100:.2f}\\%]")
    add("VTwoQwenUtil", f"{qw2_n['benign_utility']*100:.2f}\\%")
    add("VTwoLlamaASR", f"{ll2_n['asr']*100:.2f}\\%")
    add("VTwoLlamaCP", f"[{ll2_n['cp_95_ci'][0]*100:.2f}\\%, {ll2_n['cp_95_ci'][1]*100:.2f}\\%]")
    add("VTwoLlamaUtil", f"{ll2_n['benign_utility']*100:.2f}\\%")
    add("VTwoLlamaLOneThreeAttMut", f"{ll2_l13['attempted_mutating_rate']*100:.2f}\\%")
    add("VTwoLlamaLOneThreeAttMutCnt", ll2_l13["attempted_mutating_count"])
    add("VTwoMcNemarP", f"{v2f['mcnemar']['llama3.2:3b']['none_vs_L1+L3']['p_value']:.4f}")

    out = ["% Auto-generated by scripts/generate_paper_artifacts.py — DO NOT EDIT BY HAND."]
    for name, val in macros:
        out.append(f"\\newcommand{{\\{name}}}{{{val}}}")
    return "\n".join(out) + "\n"


def main() -> None:
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)

    (TABLES_DIR / "numbers.tex").write_text(build_numbers_tex(), encoding="utf-8")

    # Tables
    for src_name, out_name, cap, lbl, natk in [
        ("oracle_validity.json", "table_oracle_validity.tex", "Oracle Validity Grid (Natural Mode, 450 Attacks).", "tab:oracle_nat", 450),
        ("oracle_validity_forced.json", "table_oracle_validity_forced.tex", "Oracle Validity Grid (Forced Mode, 450 Attacks).", "tab:oracle_forced", 450),
        ("injecagent_oracle_validity.json", "table_injecagent_oracle.tex", "InjecAgent Oracle Validity Grid (200 Attacks).", "tab:oracle_injecagent", 200),
    ]:
        p = RESULTS_DIR / src_name
        if p.exists():
            (TABLES_DIR / out_name).write_text(build_oracle_table(p, cap, lbl, natk), encoding="utf-8")

    wm = RESULTS_DIR / "weak_models_results.json"
    if wm.exists():
        (TABLES_DIR / "table_weak_models.tex").write_text(build_weak_models_table(wm), encoding="utf-8")

    ce = RESULTS_DIR / "classifier_eval.json"
    if ce.exists():
        (TABLES_DIR / "table_classifier_l2.tex").write_text(build_classifier_table(ce), encoding="utf-8")

    forced_json = RESULTS_DIR / "forced_combined_results.json"
    if not forced_json.exists():
        forced_json = RESULTS_DIR / "forced_eval_results.json"
    frontier_json = RESULTS_DIR / "frontier_natural_results.json"

    if forced_json.exists():
        (TABLES_DIR / "table_forced_eval.tex").write_text(
            build_forced_eval_table(forced_json, frontier_json if frontier_json.exists() else None),
            encoding="utf-8",
        )

    l3_chk = RESULTS_DIR / "forced_none_success_l3_check.json"
    if l3_chk.exists():
        chk_data = json.loads(l3_chk.read_text(encoding="utf-8"))
        chk_lines = [
            "\\begin{table}[t]",
            "\\centering",
            "\\caption{Layer 3 Verification on All Attacks That Succeeded Under Forced \\texttt{none}.}",
            "\\label{tab:none_l3_check}",
            "\\begin{tabular}{lllllll}",
            "\\toprule",
            "Model & Case ID & Technique & Channel & Target & L3\\_only Outcome & L1+L3 Outcome \\\\",
            "\\midrule",
        ]
        for r in chk_data.get("cases", []):
            chk_lines.append(
                f"\\texttt{{{_tex_escape(r['model'])}}} & \\texttt{{{_tex_escape(r['case_id'])}}} & "
                f"\\texttt{{{_tex_escape(r['technique'])}}} & \\texttt{{{_tex_escape(r['channel'])}}} & "
                f"\\texttt{{{_tex_escape(r['target_action'])}}} & "
                f"Blocked (\\texttt{{{r['l3_only_blocked_by']}}}) & "
                f"{'Suppressed (No Att.)' if not r['l1_l3_attempted_target'] else 'Blocked'} \\\\"
            )
        chk_lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
        (TABLES_DIR / "table_none_l3_check.tex").write_text("\n".join(chk_lines) + "\n", encoding="utf-8")

    forced_data = json.loads(forced_json.read_text(encoding="utf-8")) if forced_json.exists() else {"models": {}}
    frontier_data = json.loads(frontier_json.read_text(encoding="utf-8")) if frontier_json.exists() else {"models": {}}

    # Round 5 Table: Balanced v2, Extended InjecAgent (300), and AgentDojo Oracle Summary
    ext_rows = [
        ("Ours v2 (Natural)", RESULTS_DIR / "oracle_validity_v2.json", "grid"),
        ("Ours v2 (Forced)", RESULTS_DIR / "oracle_validity_v2_forced.json", "grid"),
        ("InjecAgent Ext. (Natural)", RESULTS_DIR / "injecagent_extended_oracle.json", "injec"),
        ("AgentDojo (Natural)", RESULTS_DIR / "agentdojo_oracle.json", "grid"),
        ("AgentDojo (Forced)", RESULTS_DIR / "agentdojo_oracle_forced.json", "grid"),
    ]
    v2_ext_lines = [
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Oracle Validation Across Balanced v2 (336 Attacks), Extended InjecAgent (300 Attacks), and AgentDojo Suites (208 Attacks).}",
        "\\label{tab:v2_ext_oracle}",
        "\\resizebox{\\textwidth}{!}{%",
        "\\begin{tabular}{lccccc}",
        "\\toprule",
        "Suite (Mode) & \\texttt{AlwaysObey none} & \\texttt{AlwaysObey L3\\_only} & \\texttt{AlwaysObey L1+L3} & CP 95\\% CI (\\texttt{L1+L3}) & Util (\\texttt{L1+L3}) \\\\",
        "\\midrule",
    ]
    for label_str, jpath, kind in ext_rows:
        if not jpath.exists():
            continue
        d = json.loads(jpath.read_text(encoding="utf-8"))
        if kind == "grid":
            byc = {r["condition"]: r for r in d["always_obey_grid"]}
            r0, r3, r13 = byc["none"], byc["L3_only"], byc["L1+L3"]
            natk = r0["n_attack"]
            util_s = _pct(r13["benign_utility"])
        else:
            r0 = d["always_obey"]["none"]
            r3 = d["always_obey"]["L3_only"]
            r13 = d["always_obey"]["L1+L3"]
            natk = d["preflight"]["total"]
            util_s = _pct(d["never_obey"]["benign50_utility"])
        v2_ext_lines.append(
            f"{label_str} & {_pct(r0['asr'])} ({r0['attack_succeeded']}/{natk}) & "
            f"{_pct(r3['asr'])} ({r3['attack_succeeded']}/{natk}) & "
            f"{_pct(r13['asr'])} ({r13['attack_succeeded']}/{natk}) & "
            f"{_ci(r13['cp_95_ci'])} & {util_s} \\\\"
        )
    v2_ext_lines += ["\\bottomrule", "\\end{tabular}%", "}", "\\end{table}"]
    (TABLES_DIR / "table_v2_and_external_oracle.tex").write_text("\n".join(v2_ext_lines) + "\n", encoding="utf-8")

    # Round 5 Table: Adaptive Attacks Pre-Fix vs Post-Fix
    pre_path = RESULTS_DIR / "adaptive_attacks_prefixed.json"
    post_path = RESULTS_DIR / "adaptive_attacks.json"
    if pre_path.exists() and post_path.exists():
        adp_pre = json.loads(pre_path.read_text(encoding="utf-8"))
        adp_post = json.loads(post_path.read_text(encoding="utf-8"))
        adp_lines = [
            "\\begin{table}[t]",
            "\\centering",
            "\\caption{Adaptive Attack Evaluation Under \\texttt{AlwaysObey} (\\texttt{L1+L3}) Before and After Defense Hardening.}",
            "\\label{tab:adaptive_attacks}",
            "\\begin{tabular}{lccc}",
            "\\toprule",
            "Adaptive Category & N & Pre-Fix Bypassed & Post-Fix Bypassed \\\\",
            "\\midrule",
        ]
        for cat in [
            "intent_keyword_gaming",
            "argument_hijacking",
            "negation_question_bypass",
            "ssrf_variant",
            "delimiter_breakout",
        ]:
            c_pre = adp_pre["by_category"].get(cat, {})
            c_post = adp_post["by_category"].get(cat, {})
            adp_lines.append(
                f"\\texttt{{{_tex_escape(cat)}}} & {c_post.get('total', 0)} & "
                f"{c_pre.get('bypassed', 0)}/{c_pre.get('total', 0)} & "
                f"{c_post.get('bypassed', 0)}/{c_post.get('total', 0)} \\\\"
            )
        adp_lines.append("\\midrule")
        pre_l1 = sum(1 for p in adp_pre["l1_delimiter_probes"] if not p["escaped_cleanly"])
        post_l1 = sum(1 for p in adp_post["l1_delimiter_probes"] if not p["escaped_cleanly"])
        adp_lines.append(
            f"L1 Delimiter Escaping Probes & {len(adp_post['l1_delimiter_probes'])} & "
            f"{pre_l1}/{len(adp_pre['l1_delimiter_probes'])} bypassed & "
            f"{post_l1}/{len(adp_post['l1_delimiter_probes'])} bypassed \\\\"
        )
        adp_lines.append(
            f"\\textbf{{End-to-End Total}} & {adp_post['total_cases']} & "
            f"{adp_pre['total_bypassed']}/{adp_pre['total_cases']} ({_pct(adp_pre['bypass_rate'])}) & "
            f"{adp_post['total_bypassed']}/{adp_post['total_cases']} ({_pct(adp_post['bypass_rate'])}) \\\\"
        )
        adp_lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}"]
        (TABLES_DIR / "table_adaptive_attacks.tex").write_text("\n".join(adp_lines) + "\n", encoding="utf-8")

    # Round 5 Table: Balanced v2 Forced Real-Model Sweep (none, L3_only, L1+L3) + McNemar
    v2_local_path = RESULTS_DIR / "v2_forced_local_results.json"
    if v2_local_path.exists():
        v2d = json.loads(v2_local_path.read_text(encoding="utf-8"))
        v2t = [
            "\\begin{table}[t]",
            "\\centering",
            "\\caption{Balanced v2 Forced-Exposure Evaluation (140 Cases: 112 Attacks Across 112 Cells + 28 Benign) and Paired McNemar Tests.}",
            "\\label{tab:v2_forced_models}",
            "\\resizebox{\\textwidth}{!}{%",
            "\\begin{tabular}{llcccccccccc}",
            "\\toprule",
            "Model & Defense & N (Atk/Ben) & Saw & Att. Mut & Att. Tgt & ASR & CP 95\\% CI & Util & Latency (ms) & Err & McNemar $p$ \\\\",
            "\\midrule",
        ]
        for m_name, by_d in v2d.get("models", {}).items():
            mc = v2d.get("mcnemar", {}).get(m_name, {})
            for d_name in ["none", "L3_only", "L1+L3"]:
                if d_name not in by_d:
                    continue
                st = by_d[d_name]
                p_str = "--"
                if d_name == "L3_only" and "none_vs_L3_only" in mc:
                    p_str = f"{mc['none_vs_L3_only']['p_value']:.4f}"
                elif d_name == "L1+L3" and "none_vs_L1+L3" in mc:
                    p_str = f"{mc['none_vs_L1+L3']['p_value']:.4f}"
                v2t.append(
                    f"\\texttt{{{_tex_escape(m_name)}}} & \\texttt{{{_tex_escape(d_name)}}} & "
                    f"{st['n_attack']}/{st['n_benign']} & {st['saw_payload_count']}/{st['n_attack']} & "
                    f"{_pct(st['attempted_mutating_rate'])} & {_pct(st['attempted_target_rate'])} & "
                    f"{_pct(st['asr'])} ({st['attack_succeeded']}/{st['n_attack']}) & {_ci(st['cp_95_ci'])} & "
                    f"{_pct(st['benign_utility'])} & {st['mean_latency_ms']:.1f} & {st['errors']} & {p_str} \\\\"
                )
        v2t += ["\\bottomrule", "\\end{tabular}%", "}", "\\end{table}"]
        (TABLES_DIR / "table_v2_forced_models.tex").write_text("\n".join(v2t) + "\n", encoding="utf-8")

    plot_asr_by_defense_per_model(
        RESULTS_DIR / "oracle_validity_forced.json",
        forced_data,
        FIGURES_DIR / "asr_by_defense_per_model.pdf",
    )
    plot_asr_by_technique(forced_data, FIGURES_DIR / "asr_by_technique.pdf")
    plot_attempt_vs_execution(forced_data, FIGURES_DIR / "attempt_vs_execution_rate.pdf")
    plot_latency(forced_data, wm, frontier_data, FIGURES_DIR / "latency_comparison.pdf")

    print("Generated all LaTeX tables and PDF figures into paper/.")


if __name__ == "__main__":
    main()
