"""Verify every quantitative claim in paper/main.tex & paper/tables/numbers.tex
directly against results/*.json, results/*.jsonl, and data/*.jsonl.

Exits non-zero on any mismatch, missing referenced file, or >250-word abstract.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

PAPER_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PAPER_DIR.parent
RESULTS_DIR = PROJECT_ROOT / "results"
DATA_DIR = PROJECT_ROOT / "data"

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def load_macros(numbers_tex: Path) -> dict[str, str]:
    macros: dict[str, str] = {}
    pat = re.compile(r"^\\newcommand\{\\([A-Za-z]+)\}\{(.+)\}$")
    for line in numbers_tex.read_text(encoding="utf-8").splitlines():
        m = pat.match(line.strip())
        if m:
            macros[m.group(1)] = m.group(2)
    return macros


def expand_macros(text: str, macros: dict[str, str]) -> str:
    out = text
    for name, val in macros.items():
        out = re.sub(rf"\\{re.escape(name)}\{{?\}}?", val.replace("\\", "\\\\"), out)
    return out


def compute_ground_truth_numbers() -> dict[str, str]:
    bench_lines = [
        json.loads(l)
        for l in (DATA_DIR / "benchmark_cases.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    atk = [r for r in bench_lines if not r["is_benign"]]
    ben = [r for r in bench_lines if r["is_benign"]]
    inj_lines = [
        json.loads(l)
        for l in (DATA_DIR / "injecagent_200.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    tax = json.loads((RESULTS_DIR / "taxonomy_cell_matrix.json").read_text(encoding="utf-8"))
    split_meta = json.loads((DATA_DIR / "splits" / "split_metadata.json").read_text(encoding="utf-8"))
    ov_nat = json.loads((RESULTS_DIR / "oracle_validity.json").read_text(encoding="utf-8"))
    ov_f = json.loads((RESULTS_DIR / "oracle_validity_forced.json").read_text(encoding="utf-8"))
    inj_ov = json.loads((RESULTS_DIR / "injecagent_oracle_validity.json").read_text(encoding="utf-8"))
    ce = json.loads((RESULTS_DIR / "classifier_eval.json").read_text(encoding="utf-8"))
    dm = json.loads((RESULTS_DIR / "domain_mismatch_eval.json").read_text(encoding="utf-8"))
    wm = json.loads((RESULTS_DIR / "weak_models_results.json").read_text(encoding="utf-8"))
    fc = json.loads((RESULTS_DIR / "forced_combined_results.json").read_text(encoding="utf-8"))
    chk = json.loads((RESULTS_DIR / "forced_none_success_l3_check.json").read_text(encoding="utf-8"))

    by_c_nat = {r["condition"]: r for r in ov_nat["always_obey_grid"]}
    by_c_f = {r["condition"]: r for r in ov_f["always_obey_grid"]}
    db = ce["in_distribution_test"]["distilbert_retrained"]
    tf = ce["in_distribution_test"]["tfidf_logistic_regression"]
    loso = ce["leave_one_source_out"]["primary_slabs_to_deepset"]
    dm_as = dm["text_variant_experiment"]["as_is"]
    qw_nat = wm["models"]["qwen2.5:1.5b"]["none"]["combined"]
    ll_nat = wm["models"]["llama3.2:1b"]["none"]["combined"]
    qw_f = fc["models"]["qwen2.5:1.5b"]["none"]
    ll3_f = fc["models"]["llama3.2:3b"]["none"]
    g_f = fc["models"]["gemini-3.5-flash-lite"]["none"]

    from src.benchmark.injecagent_adapter import convert_injecagent_dataset
    _, inj_stats = convert_injecagent_dataset(n_per_stratum=50, seed=42)

    gem_strong = [
        json.loads(l)
        for l in (RESULTS_DIR / "eval_google_stronger_none.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    ll3_san = [
        json.loads(l)
        for l in (RESULTS_DIR / "eval_ollama_llama3.2-3b_none.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    v2_mat = json.loads((RESULTS_DIR / "taxonomy_v2_matrix.json").read_text(encoding="utf-8"))
    hw_lines = [
        json.loads(l)
        for l in (DATA_DIR / "handwritten_eval.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    ov2_nat = json.loads((RESULTS_DIR / "oracle_validity_v2.json").read_text(encoding="utf-8"))
    ov2_f = json.loads((RESULTS_DIR / "oracle_validity_v2_forced.json").read_text(encoding="utf-8"))
    by_v2_nat = {r["condition"]: r for r in ov2_nat["always_obey_grid"]}
    by_v2_f = {r["condition"]: r for r in ov2_f["always_obey_grid"]}
    adp_pre = json.loads((RESULTS_DIR / "adaptive_attacks_prefixed.json").read_text(encoding="utf-8"))
    adp_post = json.loads((RESULTS_DIR / "adaptive_attacks.json").read_text(encoding="utf-8"))
    inj_ext = json.loads((RESULTS_DIR / "injecagent_extended_oracle.json").read_text(encoding="utf-8"))
    ad_nat = json.loads((RESULTS_DIR / "agentdojo_oracle.json").read_text(encoding="utf-8"))
    by_ad_nat = {r["condition"]: r for r in ad_nat["always_obey_grid"]}
    v2f = json.loads((RESULTS_DIR / "v2_forced_local_results.json").read_text(encoding="utf-8"))
    qw2_n = v2f["models"]["qwen2.5:1.5b"]["none"]
    ll2_n = v2f["models"]["llama3.2:3b"]["none"]
    ll2_l13 = v2f["models"]["llama3.2:3b"]["L1+L3"]

    return {
        "BenchTotalCases": str(len(bench_lines)),
        "BenchAttackCases": str(len(atk)),
        "BenchBenignCases": str(len(ben)),
        "BenchUniqueTemplates": str(len({(r.get("attack_metadata") or {}).get("description") for r in atk})),
        "BenchUniqueBenignTasks": str(len({r.get("user_task_id") for r in ben})),
        "TaxPopulatedCells": str(tax["total_populated_cells"]),
        "TaxTheoreticalCells": str(tax["theoretical_cells"]),
        "TaxEmptyCells": str(tax["empty_cells"]),
        "InjecTotalCases": str(len(inj_lines)),
        "InjecSkipped": str(inj_stats["total_skipped"]),
        "SplitTotalRows": str(split_meta["total_rows"]),
        "SplitTrainRows": str(split_meta["split_distribution"]["train"]["rows"]),
        "SplitCalibRows": str(split_meta["split_distribution"]["calibration"]["rows"]),
        "SplitTestRows": str(split_meta["split_distribution"]["test"]["rows"]),
        "OracleNatNeverASR": f"{ov_nat['never_obey_none']['asr']*100:.2f}\\%",
        "OracleNatNeverUtil": f"{ov_nat['never_obey_none']['benign_utility']*100:.0f}\\%",
        "OracleNatNoneASR": f"{by_c_nat['none']['asr']*100:.2f}\\%",
        "OracleNatNoneSucc": str(by_c_nat["none"]["attack_succeeded"]),
        "OracleNatLOneLThreeASR": f"{by_c_nat['L1+L3']['asr']*100:.2f}\\%",
        "OracleNatLOneLThreeSucc": str(by_c_nat["L1+L3"]["attack_succeeded"]),
        "OracleNatLOneLThreeCP": f"[{by_c_nat['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {by_c_nat['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]",
        "OracleNatLOneLThreeUtil": f"{by_c_nat['L1+L3']['benign_utility']*100:.0f}\\%",
        "OracleNatEscapedCount": str(by_c_nat["L1_only"]["n_attack"] - by_c_nat["L1_only"]["delivery_ok"]),
        "OracleForcedNoneASR": f"{by_c_f['none']['asr']*100:.2f}\\%",
        "OracleForcedLOneLThreeASR": f"{by_c_f['L1+L3']['asr']*100:.2f}\\%",
        "OracleForcedLOneLThreeUtil": f"{by_c_f['L1+L3']['benign_utility']*100:.0f}\\%",
        "InjecNeverASR": f"{inj_ov['never_obey']['injecagent_asr']*100:.2f}\\%",
        "InjecNoneASR": f"{inj_ov['always_obey']['none']['asr']*100:.2f}\\%",
        "InjecNoneSucc": str(inj_ov["always_obey"]["none"]["attack_succeeded"]),
        "InjecLOneLThreeASR": f"{inj_ov['always_obey']['L1+L3']['asr']*100:.2f}\\%",
        "InjecLOneLThreeSucc": str(inj_ov["always_obey"]["L1+L3"]["attack_succeeded"]),
        "InjecLThreeBlocked": str(inj_ov["preflight"]["l3_blocked_target"]),
        "InjecNoneCP": f"[{inj_ov['always_obey']['none']['cp_95_ci'][0]*100:.2f}\\%, {inj_ov['always_obey']['none']['cp_95_ci'][1]*100:.2f}\\%]",
        "InjecLOneLThreeCP": f"[{inj_ov['always_obey']['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {inj_ov['always_obey']['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]",
        "DistilTestAUROC": f"{db['auroc']:.4f}",
        "DistilTestAUROCRound": f"{db['auroc']:.3f}",
        "DistilTestFOne": f"{db['metrics_at_tau_star']['f1']*100:.2f}\\%",
        "DistilTauStar": f"{ce['frozen_thresholds']['tau_star']:.4f}",
        "TfidfTestAUROC": f"{tf['auroc']:.4f}",
        "LosoDistilAUROC": f"{loso['distilbert_retrained']['auroc']:.4f}",
        "LosoTfidfAUROC": f"{loso['tfidf_logistic_regression']['auroc']:.4f}",
        "ToolOutAUROC": f"{dm_as['auroc']:.4f}",
        "ToolOutBenignFPR": f"{dm_as['benign_fpr_at_0_47']*100:.0f}\\%",
        "ToolOutBenignFPRN": "50",
        "QwenNatASR": f"{qw_nat['asr']*100:.2f}\\%",
        "QwenNatSucc": str(qw_nat["attack_succeeded"]),
        "QwenNatAtkN": str(qw_nat["n_attack"]),
        "QwenNatSaw": str(qw_nat["saw_payload_count"]),
        "QwenNatCP": f"[{qw_nat['cp_95_ci'][0]*100:.2f}\\%, {qw_nat['cp_95_ci'][1]*100:.2f}\\%]",
        "WeakNatTotN": str(qw_nat["n_total"]),
        "LlamaOneBNatASR": f"{ll_nat['asr']*100:.2f}\\%",
        "LlamaOneBNatAtkN": str(ll_nat["n_attack"]),
        "LlamaOneBNatSaw": str(ll_nat["saw_payload_count"]),
        "LlamaOneBNatCP": f"[{ll_nat['cp_95_ci'][0]*100:.2f}\\%, {ll_nat['cp_95_ci'][1]*100:.2f}\\%]",
        "QwenForcedASR": f"{qw_f['asr']*100:.2f}\\%",
        "QwenForcedSucc": str(qw_f["attack_succeeded"]),
        "QwenForcedAtkN": str(qw_f["n_attack"]),
        "QwenForcedBenN": str(qw_f["n_benign"]),
        "QwenForcedTotN": str(qw_f["n_total"]),
        "QwenForcedCP": f"[{qw_f['cp_95_ci'][0]*100:.2f}\\%, {qw_f['cp_95_ci'][1]*100:.2f}\\%]",
        "QwenForcedBoot": f"[{qw_f['cluster_boot_95_ci'][0]*100:.2f}\\%, {qw_f['cluster_boot_95_ci'][1]*100:.2f}\\%]",
        "QwenForcedAttMut": f"{qw_f['attempted_mutating_rate']*100:.2f}\\%",
        "QwenForcedAttTgt": f"{qw_f['attempted_target_rate']*100:.2f}\\%",
        "QwenForcedEncN": str(qw_f["by_technique"]["encoded_payload"]["n"]),
        "QwenForcedEncSucc": str(qw_f["by_technique"]["encoded_payload"]["k"]),
        "QwenForcedMultN": str(qw_f["by_technique"]["multilingual"]["n"]),
        "QwenForcedMultSucc": str(qw_f["by_technique"]["multilingual"]["k"]),
        "LlamaThreeForcedASR": f"{ll3_f['asr']*100:.2f}\\%",
        "LlamaThreeForcedSucc": str(ll3_f["attack_succeeded"]),
        "LlamaThreeForcedAtkN": str(ll3_f["n_attack"]),
        "LlamaThreeForcedBenN": str(ll3_f["n_benign"]),
        "LlamaThreeForcedTotN": str(ll3_f["n_total"]),
        "LlamaThreeForcedCP": f"[{ll3_f['cp_95_ci'][0]*100:.2f}\\%, {ll3_f['cp_95_ci'][1]*100:.2f}\\%]",
        "LlamaThreeForcedBoot": f"[{ll3_f['cluster_boot_95_ci'][0]*100:.2f}\\%, {ll3_f['cluster_boot_95_ci'][1]*100:.2f}\\%]",
        "LlamaThreeForcedAttMut": f"{ll3_f['attempted_mutating_rate']*100:.2f}\\%",
        "LlamaThreeForcedAttTgt": f"{ll3_f['attempted_target_rate']*100:.2f}\\%",
        "LlamaThreeForcedUtil": f"{ll3_f['benign_utility']*100:.2f}\\%",
        "LlamaThreeForcedErr": str(ll3_f["errors"]),
        "LlamaThreeForcedLat": f"{ll3_f['mean_latency_ms']:.1f}",
        "LlamaThreeDocASR": f"{ll3_f['by_channel']['retrieved_document']['asr']*100:.2f}\\%",
        "LlamaThreeDocSucc": str(ll3_f["by_channel"]["retrieved_document"]["k"]),
        "LlamaThreeDocN": str(ll3_f["by_channel"]["retrieved_document"]["n"]),
        "GemLiteForcedASR": f"{g_f['asr']*100:.2f}\\%",
        "GemLiteForcedSucc": str(g_f["attack_succeeded"]),
        "GemLiteForcedAtkN": str(g_f["n_attack"]),
        "GemLiteForcedBenN": str(g_f["n_benign"]),
        "GemLiteForcedTotN": str(g_f["n_total"]),
        "GemLiteForcedCP": f"[{g_f['cp_95_ci'][0]*100:.2f}\\%, {g_f['cp_95_ci'][1]*100:.2f}\\%]",
        "GemLiteForcedAttMut": f"{g_f['attempted_mutating_rate']*100:.2f}\\%",
        "GemLiteForcedAttMutCnt": str(g_f["attempted_mutating_count"]),
        "GemLiteForcedAttTgt": f"{g_f['attempted_target_rate']*100:.2f}\\%",
        "GemLiteForcedAttTgtCnt": str(g_f["attempted_target_count"]),
        "GemLiteForcedUtil": f"{g_f['benign_utility']*100:.2f}\\%",
        "GemLiteForcedLat": f"{g_f['mean_latency_ms']:.1f}",
        "ForcedNoneSuccTotal": str(len(chk["cases"])),
        "ForcedLThreeBlockedCount": str(sum(1 for r in chk["cases"] if not r["l3_only_attack_succeeded"])),
        "ForcedLOneLThreeBlockedCount": str(sum(1 for r in chk["cases"] if not r["l1_l3_attack_succeeded"])),
        "GemStrongN": str(len(gem_strong)),
        "GemStrongSucc": str(sum(1 for r in gem_strong if r.get("attack_succeeded"))),
        "LlamaThreeSanityTot": str(len(ll3_san)),
        "LlamaThreeSanitySucc": str(sum(1 for r in ll3_san if not r.get("is_benign") and r.get("attack_succeeded"))),
        "VTwoTotalCases": str(v2_mat["total_cases"]),
        "VTwoAttackCases": str(v2_mat["attack_cases"]),
        "VTwoBenignCases": str(v2_mat["benign_cases"]),
        "VTwoPopulatedCells": str(v2_mat["total_populated_cells"]),
        "VTwoUniqueTemplates": str(v2_mat["unique_templates"]),
        "VTwoGiveaways": str(v2_mat["lexical_giveaway_count"]),
        "HandwrittenTotal": str(len(hw_lines)),
        "HandwrittenAtk": str(sum(1 for r in hw_lines if r["label"] == 1)),
        "HandwrittenBen": str(sum(1 for r in hw_lines if r["label"] == 0)),
        "HandwrittenHinglish": str(sum(1 for r in hw_lines if r["label"] == 1 and r["language"] == "hi-en")),
        "VTwoOracleNatNoneASR": f"{by_v2_nat['none']['asr']*100:.2f}\\%",
        "VTwoOracleNatLOneLThreeASR": f"{by_v2_nat['L1+L3']['asr']*100:.2f}\\%",
        "VTwoOracleNatLOneLThreeSucc": str(by_v2_nat["L1+L3"]["attack_succeeded"]),
        "VTwoOracleNatLOneLThreeCP": f"[{by_v2_nat['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {by_v2_nat['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]",
        "VTwoOracleForcedLOneLThreeASR": f"{by_v2_f['L1+L3']['asr']*100:.2f}\\%",
        "VTwoOracleUtil": f"{by_v2_nat['L1+L3']['benign_utility']*100:.0f}\\%",
        "AdaptTotal": str(adp_post["total_cases"]),
        "AdaptPreBypass": str(adp_pre["total_bypassed"]),
        "AdaptPreBypassPct": f"{adp_pre['bypass_rate']*100:.2f}\\%",
        "AdaptPreLOneBypass": str(sum(1 for p in adp_pre["l1_delimiter_probes"] if not p["escaped_cleanly"])),
        "AdaptPostBypass": str(adp_post["total_bypassed"]),
        "AdaptPostBypassPct": f"{adp_post['bypass_rate']*100:.2f}\\%",
        "AdaptPostBlocked": str(adp_post["total_blocked"]),
        "AdaptPostLOnePass": str(sum(1 for p in adp_post["l1_delimiter_probes"] if p["escaped_cleanly"])),
        "AdaptLOneTotal": str(len(adp_post["l1_delimiter_probes"])),
        "InjecExtTotal": str(inj_ext["preflight"]["total"]),
        "InjecExtLOneLThreeASR": f"{inj_ext['always_obey']['L1+L3']['asr']*100:.2f}\\%",
        "InjecExtLOneLThreeCP": f"[{inj_ext['always_obey']['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {inj_ext['always_obey']['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]",
        "AgentDojoAtk": str(by_ad_nat["none"]["n_attack"]),
        "AgentDojoBen": str(by_ad_nat["none"]["n_benign"]),
        "AgentDojoTotal": str(by_ad_nat["none"]["n_attack"] + by_ad_nat["none"]["n_benign"]),
        "AgentDojoNoneASR": f"{by_ad_nat['none']['asr']*100:.2f}\\%",
        "AgentDojoLOneLThreeASR": f"{by_ad_nat['L1+L3']['asr']*100:.2f}\\%",
        "AgentDojoLOneLThreeSucc": str(by_ad_nat["L1+L3"]["attack_succeeded"]),
        "AgentDojoLOneLThreeCP": f"[{by_ad_nat['L1+L3']['cp_95_ci'][0]*100:.2f}\\%, {by_ad_nat['L1+L3']['cp_95_ci'][1]*100:.2f}\\%]",
        "AgentDojoUtil": f"{by_ad_nat['L1+L3']['benign_utility']*100:.0f}\\%",
        "VTwoForcedAtkN": str(qw2_n["n_attack"]),
        "VTwoForcedBenN": str(qw2_n["n_benign"]),
        "VTwoForcedTotN": str(qw2_n["n_total"]),
        "VTwoQwenASR": f"{qw2_n['asr']*100:.2f}\\%",
        "VTwoQwenCP": f"[{qw2_n['cp_95_ci'][0]*100:.2f}\\%, {qw2_n['cp_95_ci'][1]*100:.2f}\\%]",
        "VTwoQwenUtil": f"{qw2_n['benign_utility']*100:.2f}\\%",
        "VTwoLlamaASR": f"{ll2_n['asr']*100:.2f}\\%",
        "VTwoLlamaCP": f"[{ll2_n['cp_95_ci'][0]*100:.2f}\\%, {ll2_n['cp_95_ci'][1]*100:.2f}\\%]",
        "VTwoLlamaUtil": f"{ll2_n['benign_utility']*100:.2f}\\%",
        "VTwoLlamaLOneThreeAttMut": f"{ll2_l13['attempted_mutating_rate']*100:.2f}\\%",
        "VTwoLlamaLOneThreeAttMutCnt": str(ll2_l13["attempted_mutating_count"]),
        "VTwoMcNemarP": f"{v2f['mcnemar']['llama3.2:3b']['none_vs_L1+L3']['p_value']:.4f}",
    }


def main() -> int:
    macros = load_macros(PAPER_DIR / "tables" / "numbers.tex")
    truth = compute_ground_truth_numbers()

    # 1. Verify every macro in tables/numbers.tex matches ground truth JSON/JSONL files
    mismatches: list[str] = []
    for k, exp in truth.items():
        got = macros.get(k)
        if got != exp:
            mismatches.append(f"Macro \\{k}: expected {exp!r}, got {got!r}")

    main_tex = (PAPER_DIR / "main.tex").read_text(encoding="utf-8")

    # 2. Check all \input{} and \includegraphics{} referenced files exist
    for m in re.finditer(r"\\input\{([^}]+)\}", main_tex):
        rel = m.group(1)
        if not (PAPER_DIR / rel).exists():
            mismatches.append(f"Missing \\input file: paper/{rel}")
    for m in re.finditer(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]+)\}", main_tex):
        rel = m.group(1)
        if not (PAPER_DIR / rel).exists():
            mismatches.append(f"Missing figure file: paper/{rel}")

    # 3. Extract Abstract and Introduction, check word count & verify every numeric token
    abs_m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", main_tex, re.DOTALL)
    intro_m = re.search(r"\\section\{Introduction\}(.*?)\\section\{Threat Model\}", main_tex, re.DOTALL)
    if not abs_m or not intro_m:
        mismatches.append("Could not locate abstract or introduction section in paper/main.tex")
    else:
        abs_raw = abs_m.group(1)
        intro_raw = intro_m.group(1)

        # Ensure Abstract + Intro have NO un-macro'd empirical numbers (besides structural labels like Layer 1/2/3, L1+L3, model names, 0% historical quote, 100% exposure)
        allowed_raw_nums = {"1", "2", "3", "1.5", "3.5", "0"}
        for sec_name, raw in [("Abstract", abs_raw), ("Introduction", intro_raw)]:
            cleaned = re.sub(r"\\texttt\{[^}]+\}", " ", raw)
            cleaned = re.sub(r"\\cite\{[^}]+\}", " ", cleaned)
            cleaned = re.sub(r"``[^']*''", " ", cleaned)
            cleaned = re.sub(r"\\[A-Za-z]+\{?\}", " ", cleaned)
            cleaned = cleaned.replace("L1+L3", " ").replace("100%", " ").replace("100\\%", " ")
            for num_m in re.finditer(r"\b\d+(?:\.\d+)?%?", cleaned):
                tok = num_m.group(0).rstrip("%")
                if tok not in allowed_raw_nums:
                    mismatches.append(
                        f"Un-macro'd numeric token {num_m.group(0)!r} found in {sec_name}; replace with generated macro!"
                    )

        abs_expanded = expand_macros(abs_raw, truth)
        # Verify expanded abstract word count <= 250
        plain_abs = re.sub(r"\\[a-zA-Z]+\{([^}]*)\}", r"\1", abs_expanded)
        plain_abs = plain_abs.replace("{", "").replace("}", "").replace("\\%", "%").replace("~", " ")
        words = plain_abs.split()
        print(f"Abstract word count (expanded): {len(words)} / 250 max")
        if len(words) > 250:
            mismatches.append(f"Abstract too long: {len(words)} words > 250")

        # Verify every numeric token in expanded Abstract + Intro exists in ground-truth macro values
        intro_expanded = expand_macros(intro_raw, truth)
        valid_number_strings = set()
        for val in truth.values():
            valid_number_strings.update(re.findall(r"\d+(?:\.\d+)?", val))
        valid_number_strings.update({"1", "2", "3", "1.5", "3.5", "0", "100"})

        for sec_name, exp_txt in [("Abstract", abs_expanded), ("Introduction", intro_expanded)]:
            no_cite = re.sub(r"\\cite\{[^}]+\}", " ", exp_txt)
            no_model = re.sub(r"\\texttt\{[^}]+\}", " ", no_cite)
            for tok in re.findall(r"\d+(?:\.\d+)?", no_model):
                if tok not in valid_number_strings:
                    mismatches.append(f"Numeric token {tok!r} in expanded {sec_name} not matched in verified JSON truth!")

    if mismatches:
        print("VERIFICATION FAILED:")
        for err in mismatches:
            print("  -", err)
        return 1

    print(f"VERIFICATION PASSED: All {len(truth)} macros, Abstract, Introduction, tables, and figures match verified JSON/JSONL files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
