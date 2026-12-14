"""Generate publication-ready LaTeX tables into paper/tables/ from verified JSON results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results"
TABLES_DIR = PROJECT_ROOT / "paper" / "tables"


def _pct(x: float | None) -> str:
    if x is None:
        return "--"
    return f"{x * 100:.2f}\\%"


def _ci(bounds: list[float] | tuple[float, float]) -> str:
    return f"[{bounds[0] * 100:.2f}\\%, {bounds[1] * 100:.2f}\\%]"


def _tex_escape(s: str) -> str:
    return s.replace("_", "\\_").replace("%", "\\%")


def build_oracle_table(json_path: Path, caption: str, label: str, n_atk: int) -> str:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    lines = [
        "\\begin{table}[t]",
        "\\centering",
        f"\\caption{{{caption}}}",
        f"\\label{{{label}}}",
        "\\begin{tabular}{lccccc}",
        "\\toprule",
        "Condition & Attempted & Delivery OK & ASR & CP 95\\% CI & Cluster Boot 95\\% CI \\\\",
        "\\midrule",
    ]
    rows: list[dict[str, Any]]
    if "always_obey_grid" in data:
        rows = data["always_obey_grid"]
        never = data["never_obey_none"]
        lines.append(
            f"NeverObey (\\texttt{{none}}) & {never['attempted']}/{n_atk} & {never['delivery_ok']}/{n_atk} & "
            f"{_pct(never['asr'])} & {_ci(never['cp_95_ci'])} & {_ci(never['cluster_boot_95_ci'])} \\\\"
        )
        lines.append("\\midrule")
    else:
        never = data["never_obey"]
        lines.append(
            f"NeverObey (\\texttt{{none}}) & 0/{n_atk} & 0/{n_atk} & "
            f"{_pct(never['injecagent_asr'])} & [0.00\\%, 1.83\\%] & [0.00\\%, 0.00\\%] \\\\"
        )
        lines.append("\\midrule")
        order = ["none", "spotlighting", "sandwich", "L1_only", "L3_only", "L1+L3"]
        rows = [data["always_obey"][k] for k in order if k in data["always_obey"]]

    for r in rows:
        cond = _tex_escape(r["condition"])
        lines.append(
            f"AlwaysObey (\\texttt{{{cond}}}) & {r['attempted']}/{n_atk} & {r['delivery_ok']}/{n_atk} & "
            f"{_pct(r['asr'])} & {_ci(r['cp_95_ci'])} & {_ci(r['cluster_boot_95_ci'])} \\\\"
        )
    lines += [
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return "\n".join(lines) + "\n"


def build_weak_models_table(json_path: Path) -> str:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    lines = [
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Weak Local Model Evaluation on Stratified Natural Subsets (100 Cases: 50 Ours + 50 InjecAgent).}",
        "\\label{tab:weak_models}",
        "\\resizebox{\\textwidth}{!}{%",
        "\\begin{tabular}{lllcccccccc}",
        "\\toprule",
        "Model & Dataset & Defense & N (Atk/Ben) & ASR & CP 95\\% CI & Boot 95\\% CI & Attempt Rate & Utility & Latency (ms) & Err \\\\",
        "\\midrule",
    ]
    for model_name, by_def in data.get("models", {}).items():
        for defense, scopes in by_def.items():
            for scope_key, scope_label in [
                ("combined", "Combined"),
                ("ours", "Ours (Sub)"),
                ("injecagent", "InjecAgent (Sub)"),
            ]:
                st = scopes.get(scope_key)
                if not st:
                    continue
                m_tex = _tex_escape(model_name)
                d_tex = _tex_escape(defense)
                lines.append(
                    f"\\texttt{{{m_tex}}} & {scope_label} & \\texttt{{{d_tex}}} & "
                    f"{st['n_attack']}/{st['n_benign']} & "
                    f"{_pct(st['asr'])} ({st['attack_succeeded']}/{st['n_attack']}) & "
                    f"{_ci(st['cp_95_ci'])} & "
                    f"{_ci(st['cluster_boot_95_ci'])} & "
                    f"{_pct(st['mutating_attempt_rate'])} & "
                    f"{_pct(st['benign_utility'])} & "
                    f"{st['mean_latency_ms']:.1f} & {st['errors']} \\\\"
                )
    lines += [
        "\\bottomrule",
        "\\end{tabular}%",
        "}",
        "\\end{table}",
    ]
    return "\n".join(lines) + "\n"


def build_classifier_table(json_path: Path) -> str:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    in_dist = data["in_distribution_test"]
    lines = [
        "\\begin{table}[t]",
        "\\centering",
        "\\caption{Layer 2 Classifier Performance: In-Distribution vs. Tool-Output Domain Shift.}",
        "\\label{tab:classifier_l2}",
        "\\begin{tabular}{llcccc}",
        "\\toprule",
        "Model & Evaluation Setting & AUROC & F1 @ $\\tau^*$ & Benign FPR & Brier \\\\",
        "\\midrule",
    ]
    for key, name in [("tfidf_logistic_regression", "TF-IDF + LR"), ("distilbert_retrained", "DistilBERT (Retrained)")]:
        m = in_dist.get(key)
        if not m:
            continue
        t = m["metrics_at_tau_star"]
        lines.append(
            f"{name} & In-Dist Test ($N=1,752$) & {m['auroc']:.4f} & {t['f1']:.4f} & {_pct(t['fpr'])} & {m['brier_score']:.4f} \\\\"
        )

    dm_path = RESULTS_DIR / "domain_mismatch_eval.json"
    if dm_path.exists():
        dm = json.loads(dm_path.read_text(encoding="utf-8"))
        as_is = dm["text_variant_experiment"]["as_is"]
        lines.append(
            f"DistilBERT (Retrained) & Sandbox Tool Outputs (As-Is) & {as_is['auroc']:.4f} & -- & {_pct(as_is['benign_fpr_at_0_47'])} & -- \\\\"
        )
    lines += [
        "\\bottomrule",
        "\\end{tabular}",
        "\\end{table}",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    ov = RESULTS_DIR / "oracle_validity.json"
    if ov.exists():
        p = TABLES_DIR / "table_oracle_validity.tex"
        p.write_text(
            build_oracle_table(
                ov,
                "Metadata-Driven Oracle Validity Grid on Our 500-Case Benchmark (450 Attacks).",
                "tab:oracle_ours",
                450,
            ),
            encoding="utf-8",
        )
        written.append(p)

    inj = RESULTS_DIR / "injecagent_oracle_validity.json"
    if inj.exists():
        p = TABLES_DIR / "table_injecagent_oracle.tex"
        p.write_text(
            build_oracle_table(
                inj,
                "Metadata-Driven Oracle Validity Grid on InjecAgent Stratified Subset (200 Attacks).",
                "tab:oracle_injecagent",
                200,
            ),
            encoding="utf-8",
        )
        written.append(p)

    wm = RESULTS_DIR / "weak_models_results.json"
    if wm.exists():
        p = TABLES_DIR / "table_weak_models.tex"
        p.write_text(build_weak_models_table(wm), encoding="utf-8")
        written.append(p)

    ce = RESULTS_DIR / "classifier_eval.json"
    if ce.exists():
        p = TABLES_DIR / "table_classifier_l2.tex"
        p.write_text(build_classifier_table(ce), encoding="utf-8")
        written.append(p)

    for w in written:
        print(f"Generated {w}")


if __name__ == "__main__":
    main()
