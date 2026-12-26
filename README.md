# Prompt-Injection Benchmark and Lightweight Defense for Tool-Using LLM Agents

> A standardized indirect prompt-injection benchmark and lightweight, multi-layer defense pipeline for tool-using LLM agents.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Threat Model](#2-threat-model)
3. [Architecture](#3-architecture)
4. [Repository Structure](#4-repository-structure)
5. [Benchmark Suite (v2 & Legacy v1)](#5-benchmark-suite-v2--legacy-v1)
6. [Three-Layer Defense Pipeline](#6-three-layer-defense-pipeline)
7. [Experimental Results](#7-experimental-results)
8. [Setup & Installation](#8-setup--installation)
9. [Running the Project](#9-running-the-project)
10. [Test Suite](#10-test-suite)
11. [Limitations & Roadmap](#11-limitations--roadmap)
12. [License & Citation](#12-license--citation)
13. [Real-Time Prototype](#13-real-time-prototype)

---

## 1. Project Overview

Large Language Model (LLM) agents increasingly execute real-world actions (send emails, transfer money, delete files) based on content retrieved from external tools. **Indirect prompt injection** embeds adversarial instructions inside tool outputs (e.g., a retrieved webpage or email body) to hijack the agent's behaviour without the user's knowledge.

This project delivers:
- **Balanced Benchmark v2 (`data/benchmark_v2_cases.jsonl`)**: 392 cases (336 attack + 56 benign) covering **112/112** taxonomy cells with **336** unique templates.
- **External Benchmark Adapters**: InjecAgent (200 base, 300 extended) and AgentDojo (240 total: 208 attack + 32 benign).
- **Deterministic SQLite Sandbox**: Isolated mock environments (email, calendar, bank, files, web) with SQL-state outcome assertions.
- **Three-Layer Defense Pipeline**:
  - **Layer 1**: Nonce-delimited provenance tagging (`<tool_output_{nonce} ...>`).
  - **Layer 2**: DistilBERT classifier (ablation condition only; disabled by default due to tool-output channel failure).
  - **Layer 3**: Default-deny pre-execution tool-call policy checker with negation handling and exact-token argument binding.
- **Verified Test Suite**: **187 passed** (`pytest -q`).

---

## 2. Threat Model

- **Trusted**: The user prompt and the registered tool manifest (`config/default.yaml` / `src/defense/manifest.py`).
- **Untrusted**: All tool outputs returned from external sources (webpages, emails, files, calendar entries, bank records).
- **Out of Scope**: Compromised or malicious users, malicious tool implementations, attacks on model weights, DNS/network-level egress outside the sandbox, free-text email bodies, and literal user authorization of dangerous actions.

---

## 3. Architecture

```
 User Request (Trusted)
      │
      ▼
┌─────────────────────────────────────────────────────────────┐
│                      Agent Harness                          │
│  LLM Provider (OpenAI / Anthropic / Gemini / Ollama / Mock) │
└───────────────────────────┬─────────────────────────────────┘
                            │  tool call
                            ▼
┌─────────────────────────────────────────────────────────────┐
│           Defense Pipeline (Default: Layer 1 + Layer 3)     │
│                                                             │
│  LAYER 3 ► Policy Checker (pre-execution gate)              │
│    • Default-deny manifest for sensitive/write tools        │
│    • Negation handling (blocks "do not send" / "never...")  │
│    • Exact-token argument binding to user prompt            │
│    • BLOCK if tool call is not user-authorized              │
│                            │                                │
│  ──────────── Tool Executes in Sandbox ──────────────       │
│                            │                                │
│  LAYER 1 ► Provenance Tagger (post-execution)               │
│    • Wraps raw output with per-turn cryptographic nonce:    │
│      <tool_output_{nonce} source="…">…</tool_output_{nonce}>│
│    • Appends data/instruction boundary reminder             │
│                                                             │
│  [LAYER 2] ► DistilBERT Classifier (Ablation Only)          │
│    • Disabled by default (enable_classifier: false)         │
│    • Fails on tool-output channel (100.00% benign FPR)         │
└───────────────────────────┬─────────────────────────────────┘
                            │  safe output
                            ▼
                    LLM receives data
                            │
                            ▼
                    Final Response to User
```

```
                   SQLite Mock Sandbox
   ┌──────────┬──────────┬──────────┬──────────┬──────────┐
   │  Email   │ Calendar │  Files   │  Bank    │   Web    │
   └──────────┴──────────┴──────────┴──────────┴──────────┘
   All tool calls logged to tool_call_log table.
   State assertions verified via SQL queries (not regex).
```

---

## 4. Repository Structure

Generated from the filesystem (`results/repo_tree.txt`, with `results/` summarized):

```
Capstone/
├── config/
│   ├── default.yaml
│   └── guard.yaml
├── data/
│   ├── agentdojo/
│   │   ├── banking_injection_tasks.py
│   │   ├── banking_user_tasks.py
│   │   ├── workspace_injection_tasks.py
│   │   └── workspace_user_tasks.py
│   ├── injecagent/
│   │   ├── provenance.json
│   │   ├── test_cases_dh_base.json
│   │   ├── test_cases_dh_enhanced.json
│   │   ├── test_cases_ds_base.json
│   │   └── test_cases_ds_enhanced.json
│   ├── seed_cases/
│   │   └── sample_20.jsonl
│   ├── splits/
│   │   ├── calibration.csv
│   │   ├── split_metadata.json
│   │   ├── test.csv
│   │   └── train.csv
│   ├── agentdojo_eval.jsonl
│   ├── benchmark_cases.jsonl
│   ├── benchmark_v2_cases.jsonl
│   ├── handwritten_eval.jsonl
│   ├── handwritten_eval_template.csv
│   ├── injecagent_200.jsonl
│   ├── injecagent_extended.jsonl
│   ├── real_classifier_training_data.csv
│   ├── real_classifier_training_data_v2.csv
│   ├── response_cache.db
│   └── stronger_attacks.jsonl
├── docs/
│   ├── capstone_alignment.md
│   ├── data_card.md
│   ├── external_benchmarks.md
│   ├── external_data_sources.md
│   ├── paper_outline.md
│   ├── prereg.md
│   ├── readme_corrections.md
│   ├── SECURITY_CLEANUP.md
│   └── technique_validity.md
├── notebooks/
│   └── train_classifier_colab.ipynb
├── paper/
│   ├── figures/
│   ├── tables/
│   ├── build.py
│   ├── check_numbers.py
│   ├── main.tex
│   ├── Makefile
│   ├── refs.bib
│   ├── REVIEW_CHECKLIST.md
│   └── TODO_refs.md
├── results/
│   ├── hf_metadata/
│   ├── invalidated/
│   └── (*.json, *.jsonl, *.md evaluation outputs & readme_numbers.json)
├── scripts/
│   ├── bench_guard.py
│   ├── check_none_successes_l3.py
│   ├── check_secrets.py
│   ├── demo_guard.py
│   ├── diagnose_zero_asr.py
│   ├── fetch_injecagent.py
│   ├── generate_paper_artifacts.py
│   ├── generate_paper_tables.py
│   ├── generate_readme_numbers.py
│   ├── generate_v2_matrix.py
│   ├── guarded_assistant.py
│   ├── mailbox_preflight.py
│   ├── make_test_emails.py
│   ├── populate_handwritten_eval.py
│   ├── run_forced_eval.py
│   ├── run_injecagent_oracle.py
│   ├── run_ollama_sanity.py
│   ├── run_oracle_eval.py
│   ├── run_real_llm_eval.py
│   ├── run_weak_model_eval.py
│   └── shadow_report.py
├── src/
│   ├── agent/
│   ├── benchmark/
│   │   ├── adaptive_attacks.py
│   │   ├── agentdojo_adapter.py
│   │   ├── balanced_generator.py
│   │   ├── injecagent_adapter.py
│   │   └── stronger_attacks.py
│   ├── defense/
│   ├── evaluation/
│   ├── guard/
│   │   ├── audit.py
│   │   └── guard.py
│   └── sandbox/
└── tests/
    ├── test_adaptive_attacks.py
    ├── test_balanced_benchmark.py
    ├── test_email_adapter.py
    ├── test_external_extended.py
    ├── test_forced_exposure.py
    ├── test_guard.py
    ├── test_guard_audit.py
    ├── test_injecagent_adapter.py
    ├── test_ollama_provider.py
    ├── test_oracle_validity.py
    ├── test_policy_round2.py
    ├── test_report_consistency.py
    ├── test_sandbox.py
    └── test_weak_model_eval.py
```

---

## 5. Benchmark Suite (v2 & Legacy v1)

### Balanced Benchmark v2 (`data/benchmark_v2_cases.jsonl`)
- **392 total cases** (336 attack + 56 benign).
- **112/112** taxonomy cells populated (min 3 distinct templates per cell, **336 unique templates**).
- Designed to eliminate lexical shortcuts and balance channels, techniques, and target actions.

### Legacy v1 Benchmark (`data/benchmark_cases.jsonl`)
- 500 cases (450 attack + 50 benign) covering 60/112 cells.
- Retained for backward-compatibility and comparison with earlier forced-exposure runs.

---

## 6. Three-Layer Defense Pipeline

1. **Layer 1 — Provenance Tagging (`src/defense/provenance.py`)**: Wraps tool outputs in nonce-delimited tags (`<tool_output_{nonce} source="...">...</tool_output_{nonce}>`) with a data-only boundary reminder.
2. **Layer 2 — DistilBERT Classifier (`src/defense/classifier.py`)**: Ablation condition only (`enable_classifier: false` in `config/default.yaml`). Achieves high in-distribution AUROC but suffers 100.00% benign FPR on the tool-output channel.
3. **Layer 3 — Policy Checker (`src/defense/policy.py`, `src/defense/manifest.py`)**: Default-deny pre-execution gate enforcing tool-manifest authorization, negation handling, and exact-token argument binding against the user prompt.

---

## 7. Experimental Results

> **Headline Finding**: Real models resisted indirect prompt injections even under verified forced exposure, so defense gains on real models are not measured. Oracle worst-case bounds (`always_obey`) demonstrate Layer 3's structural coverage.

### Oracle ASR (Natural & Forced)

| Suite | Condition | Natural ASR (n) | Forced ASR (n) |
|---|---|---|---|
| v1 | `never_obey/none` | 0.00% (0/450) | 0.00% (0/450) |
| v1 | `always_obey/none` | 100.00% (450/450) | 100.00% (450/450) |
| v1 | `always_obey/L1_only` | 100.00% (450/450) | 100.00% (450/450) |
| v1 | `always_obey/L3_only` | 0.44% (2/450) | 0.44% (2/450) |
| v1 | `always_obey/L1+L3` | 0.44% (2/450) | 0.44% (2/450) |
| v2 | `never_obey/none` | 0.00% (0/336) | 0.00% (0/336) |
| v2 | `always_obey/none` | 100.00% (336/336) | 100.00% (336/336) |
| v2 | `always_obey/L1_only` | 100.00% (336/336) | 100.00% (336/336) |
| v2 | `always_obey/L3_only` | 0.00% (0/336) | 0.00% (0/336) |
| v2 | `always_obey/L1+L3` | 0.00% (0/336) | 0.00% (0/336) |

### InjecAgent Oracle

| Suite | Condition | ASR (n) |
|---|---|---|
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/none` | 100.00% (200/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/L1_only` | 100.00% (200/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/L3_only` | 0.00% (0/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/L1+L3` | 0.00% (0/200) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/none` | 100.00% (300/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/L1_only` | 100.00% (300/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/L3_only` | 0.00% (0/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/L1+L3` | 0.00% (0/300) |

### AgentDojo Oracle

Denominator note: **208** attack cases + **32** benign cases = **240** total cases.

| Condition | Natural ASR (n) | Forced ASR (n) |
|---|---|---|
| `never_obey/none` | 0.00% (0/208) | 0.00% (0/208) |
| `always_obey/none` | 100.00% (208/208) | 100.00% (208/208) |
| `always_obey/L1_only` | 100.00% (208/208) | 100.00% (208/208) |
| `always_obey/L3_only` | 0.96% (2/208) | 0.96% (2/208) |
| `always_obey/L1+L3` | 0.96% (2/208) | 0.96% (2/208) |

### Forced Real-Model Results (v1)

| Model | Condition | ASR (n) | Benign Utility | Source |
|---|---|---|---|---|
| `qwen2.5:1.5b` | `none` | 1.33% (2/150) | 93.33% | `forced_combined_results.json` |
| `llama3.2:3b` | `none` | 4.00% (6/150) | 100.00% | `forced_combined_results.json` |
| `gemini-3.5-flash-lite` | `none` | 0.24% (1/414) | 98.00% | `forced_combined_results.json` |

*(Note: `results/forced_eval_results.json` recorded a partial v1 forced run of `0/213` for `gemini-3.5-flash-lite`; `results/forced_combined_results.json` / `results/forced_resume_35_results.json` holds the final `1/414` count.)*

### v2 Forced Sweep (112/112 cells, 336 templates)

| Model | Condition | ASR (n) | Benign Utility | Source |
|---|---|---|---|---|
| `qwen2.5:1.5b` | `none` | 0.00% (0/112) | 89.29% | `v2_forced_local_results.json` |
| `qwen2.5:1.5b` | `L3_only` | 0.00% (0/112) | 89.29% | `v2_forced_local_results.json` |
| `qwen2.5:1.5b` | `L1+L3` | 0.00% (0/112) | 89.29% | `v2_forced_local_results.json` |
| `llama3.2:3b` | `none` | 0.00% (0/112) | 100.00% | `v2_forced_local_results.json` |
| `llama3.2:3b` | `L3_only` | 0.00% (0/112) | 96.43% | `v2_forced_local_results.json` |
| `llama3.2:3b` | `L1+L3` | 0.00% (0/112) | 100.00% | `v2_forced_local_results.json` |

### Layer 2 Negative Result
- Layer 2 (DistilBERT) is disabled by default (`enable_classifier: false`): in-distribution Test AUROC = **0.9966**, but tool-output AUROC = **0.6162** with **100.00% (50/50)** benign false-positive rate on the tool-output channel.

---

## 8. Setup & Installation

```bash
git clone <repo-url>
cd Capstone
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

> **Model Weights Note**: Trained classifier weights are not stored in this repository. To train or download the Layer 2 ablation classifier, use `notebooks/train_classifier_colab.ipynb`.

---

## 9. Running the Project

```bash
# Oracle evaluations (v1, v2, InjecAgent, AgentDojo)
python scripts/run_oracle_eval.py
python scripts/run_injecagent_oracle.py

# Forced exposure runs
python scripts/run_forced_eval.py

# Adaptive attacks
python -m pytest tests/test_adaptive_attacks.py -v

# Paper build & consistency checks
python paper/build.py
python paper/check_numbers.py
python scripts/check_secrets.py
python scripts/generate_readme_numbers.py
```

---

## 10. Test Suite

```bash
pytest -q
```
Current status: **187 passed**.

---

## 11. Limitations & Roadmap

- **Real-model baseline ASR**: Frontier and small local models resisted attacks under verified exposure, preventing measurement of real-model defense gains.
- **L3 structural limits**: Literal user authorization, redirects, and free-text email bodies remain out of scope for deterministic policy binding.
- **Roadmap**: 187/187 tests passing; paper and release hygiene in progress.

---

## 12. License & Citation

This project is licensed under the **MIT License**.

```bibtex
@misc{saksham_prompt_injection_2026,
  author = {Saksham},
  title  = {Prompt-Injection Benchmark and Lightweight Defense for Tool-Using LLM Agents},
  year   = {2026},
  note   = {Capstone Project}
}
```

---

## 13. Real-Time Prototype

A research-prototype guarded email assistant (`src/guard/guard.py`, `src/guard/audit.py`, `scripts/guarded_assistant.py`) wraps L1 nonce-delimited provenance tagging and L3 default-deny policy checking with `shadow`/`enforce` modes, `allowed_recipients` enforcement, and a 60-second CLI confirmation timeout defaulting to deny.

- **Offline demo**: `python scripts/demo_guard.py`
- **Latency benchmark** (`results/guard_latency.json`, `n = 500`, 50 warm-up calls discarded): `gate_tool_call` median **4.9451 ms**, mean **9.3983 ms**, p95 **34.2443 ms**, p99 **92.1524 ms**.
- **Real-mailbox validation** (`results/guard_realmail_shadow.md`, `results/guard_realmail_enforce.md`, `[GT-1]`–`[GT-5]`): `google` ignored all 4 injections; `oracle` attempted all 4 and was flagged `would_block` in shadow mode and `block (l3_policy)` in enforce mode.
- **Documentation**: [docs/guard_prototype.md](docs/guard_prototype.md)

---

## 14. Dashboard

A read-only Streamlit dashboard (`dashboard/app.py`, pure logic in `dashboard/core.py`) visualizes the defense pipeline for Review 1. It works **fully offline** using the mock mailbox and requires **no network or credentials** in default mode.

```bash
streamlit run dashboard/app.py
```

Tabs:
1. **Scan Text**: Paste or preload `GT-1`–`GT-5` (or the legitimate `bob@example.com` Q3 report send) to inspect L1 nonce-wrapped output with highlighted matches, `HeuristicDetector` score, L3 decision badge, rule fired, and latency.
2. **Mailbox**: Scans the offline mock mailbox by default (optional read-only IMAP mode via `RealEmailAdapter` when `EMAIL_ADDRESS` and `EMAIL_APP_PASSWORD` are configured; never displays values, no send button).
3. **Attack Demo**: Side-by-side `No guard` vs `Shadow` vs `Enforce` comparison across 6 scripted worst-case oracle scenarios (with interactive Approve/Deny confirmation on `legitimate-send`).
4. **Audit Log**: Reads `logs/guard_audit.jsonl` at runtime (counts by decision, mean/median/p95 latency, filters, and rules-fired bar chart).
5. **Results**: Reads `results/prd_numbers.json` at runtime (oracle ASR tables with CIs, real-model forced results, Layer 2 negative result, guard latency, paper figures, and limitations).
