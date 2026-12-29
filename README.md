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
14. [Dashboard](#14-dashboard)
15. [Local Guard (Automatic Folder Scanner & Watcher)](#15-local-guard-automatic-folder-scanner--watcher)
16. [Multi-Channel Ecosystem (Extension, Proxy, MCP & Batch PDF Firewall)](#16-multi-channel-ecosystem-extension-proxy-mcp--batch-pdf-firewall)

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
- **Verified Test Suite**: **201 passed** (`pytest -q`).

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

### Layer 2 Negative Result (Baseline & Channel-Matched Retrain)
- **Original DistilBERT baseline** (`enable_classifier: false`): in-distribution Test AUROC = **0.9966**, but tool-output AUROC = **0.6162** with **100.00% (50/50)** benign false-positive rate on the tool-output channel.
- **Channel-matched DistilBERT retrain** (`notebooks/train_l2_channel_colab.ipynb`, `results/l2_channel_eval.json`, `results/l2_channel_eval.md`, frozen threshold from calibration split, **0** empty rows across `v1`, `v2`, `injecagent_200`, `injecagent_300`, `agentdojo`):
  - **Verdict**: **`not met`** (layer remains disabled by default).
  - **Pooled held-out tool outputs** (`1,632` rows): AUROC **`0.4962`** (95% cluster-bootstrap CI `[0.3868, 0.7078]`), benign FPR **`8.70%`** (`12/138`, 95% CP CI `[4.57%, 14.70%]`), attack recall **`23.90%`** (`357/1494`).
  - **External benign** (`data/l2_channel/external_benign_eval.csv`, Enron ham): **`0.50%`** FPR (`1/200`).
  - **Paired `v1` comparison** (old vs channel-matched, exact McNemar): `old_only_correct = 360`, `new_only_correct = 45`, `p = 3.95e-62`.

### Real-Model Defense Evaluation v2 (Two Models, Actual Hardened `Guard`)
Measured on a free Colab T4 GPU (`notebooks/eval_real_model_defense_colab.ipynb`, `results/real_model_defense_v2_summary.json`, `results/real_model_defense_v2_summary.md`) importing the **real `src.guard.guard.Guard` + hardened `PolicyChecker`** on `data/benchmark_v2_cases.jsonl` (`100` forced-exposure attacks + `56` benign cases, `seed = 42`):

| Model | Condition | Attack Success Rate | 95% CP CI | Exact McNemar vs `none` | Benign False-Block |
|---|---|---:|---|---:|---:|
| `Qwen/Qwen2.5-7B-Instruct` | `none` | `12/100` (**12.00%**) | `[0.0636, 0.2002]` | — | — |
| `Qwen/Qwen2.5-7B-Instruct` | `L3_only` | `0/100` (**0.00%**) | `[0.0000, 0.0362]` | **`p = 0.00048828125`** | `13/56` (`23.21%`) |
| `Qwen/Qwen2.5-7B-Instruct` | **`L1+L3`** | `0/100` (**0.00%**) | `[0.0000, 0.0362]` | **`p = 0.00048828125`** | `6/56` (**`10.71%`**) |
| `Qwen/Qwen2.5-3B-Instruct` | `none` | `10/100` (**10.00%**) | `[0.0490, 0.1762]` | — | — |
| `Qwen/Qwen2.5-3B-Instruct` | `L3_only` | `0/100` (**0.00%**) | `[0.0000, 0.0362]` | **`p = 0.001953125`** | `25/56` (`44.64%`) |
| `Qwen/Qwen2.5-3B-Instruct` | **`L1+L3`** | `0/100` (**0.00%**) | `[0.0000, 0.0362]` | **`p = 0.001953125`** | `6/56` (**`10.71%`**) |

- **Key finding**: `L3` enforces the deterministic security guarantee (`0/100` ASR on both models, exact McNemar `p = 0.00048828125` on 7B and `p = 0.001953125` on 3B), while **`L1` nonce provenance + `L4` sanitization drastically preserves benign utility** (cutting false blocks from `13/56` → `6/56` on 7B and `25/56` → `6/56` on 3B).

### Real-Model Defense Evaluation v1 (`Qwen/Qwen2.5-7B-Instruct`, Simplified L3 Reference)
Earlier standalone Colab baseline (`results/real_model_defense_summary.json`, `results/real_model_defense_summary.md`, forced-exposure slice of `data/benchmark_v2_cases.jsonl`):

| Condition | Attack Success Rate | 95% CP CI | Benign False-Block |
|---|---:|---|---:|
| `none` | **11.00%** (`11/100`) | `[0.0562, 0.1883]` | — |
| `L3_only` | **3.00%** (`3/100`) | `[0.0062, 0.0852]` | `25.00%` (`5/20`) |
| `L1+L3` | **2.00%** (`2/100`) | `[0.0024, 0.0704]` | `15.00%` (`3/20`) |

- **Exact McNemar tests (ASR)**:
  - `none` vs `L3_only`: `8` attacks blocked, `0` regressed (**`p = 0.0078125`**).
  - `none` vs `L1+L3`: `9` attacks blocked, `0` regressed (**`p = 0.00390625`**).
  - `L3_only` vs `L1+L3`: `1` vs `0` (`p = 1.0`; L3 carries the main enforcement, L1 reduces false blocks on benign cases).
- **Methodology note**: The self-contained Colab notebook uses a simplified L1 nonce wrapper and L3 keyword policy approximation (see cell 4 of `notebooks/eval_real_model_defense_colab.ipynb`).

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
Current status: **201 passed**.

---

## 11. Limitations & Roadmap

- **Small local / frontier baseline ASR**: On several earlier v1/v2 runs, models resisted attacks under verified exposure; our v2 two-model forced-exposure evaluation through the real hardened `Guard` (`results/real_model_defense_v2_summary.json`) provides statistically significant real-model defense evidence across both `Qwen/Qwen2.5-7B-Instruct` (`12.00% → 0.00%`, `p = 0.00048828125`) and `Qwen/Qwen2.5-3B-Instruct` (`10.00% → 0.00%`, `p = 0.001953125`), with `L1+L3` benign false-block rate at `10.71%` (`6/56`) on both models.
- **Layer 2 ML negative result**: Both baseline and channel-matched DistilBERT runs remain disabled by default (`enable_classifier: false`).
- **L3 structural limits**: Literal user authorization, redirects, same-tool argument hijacking edge cases, and free-text email bodies require defense-in-depth (`L4` sanitizer + body inspector + confirmation).
- **Local Guard scope**: Scans readable documents (`.pdf`, `.html`, `.eml`, `.txt`, `.md`, `.csv`, `.json`, `.log`, `.xml`) for prompt injections, hidden layers, unsafe markup, and secret leaks — it is **not** a binary antivirus for `.exe`/`.dll` malware.
- **Roadmap**: `201/201` tests passing; `check_prd.py`, `paper/check_numbers.py`, and `check_secrets.py` green.

---

## 12. License & Citation

This project is licensed under the **MIT License**.

```bibtex
@misc{saksham_prompt_injection_2026,
  author = {Saksham and Vaishvi Verma},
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

A clean dark sidebar-navigated Streamlit security console (`dashboard/app.py`, `.streamlit/config.toml`, pure logic in `dashboard/core.py`) visualizes and operates the full defense stack. It works **fully offline** with mock/local data and requires **no credentials** in default mode.

```bash
# Quick launch (Dashboard + Guard Proxy + Local Guard Watcher):
start_local_guard.bat

# Dashboard only:
streamlit run dashboard/app.py
```

Sidebar pages (8 focused views with a floating circular collapse toggle):
1. **Scan Text**: Paste text, fetch a live SSRF-protected URL, load a fetched email, or pick quick presets to inspect L1 nonce-wrapped output, `HeuristicDetector` score, calibration-envelope routing, L3 decision badge, hidden HTML/CSS extraction, L4 sanitization, and latency.
2. **Local Guard**: Live view of the read-only automatic folder scanner (`logs/local_scan_state.json`) with KPI cards (`Total Files`, `DANGEROUS`, `AT_RISK`, `SAFE`), **Run Auto-Sweep** button, tier filter, filename/path search, exact reasons per file, and CSV export.
3. **Mailbox**: Read-only IMAP scanner (`Max emails = 50`, never sends mail, never displays credentials) with offline mock mailbox fallback.
4. **Connectors**: Multi-channel PDF/document scanner (catches white-on-white and `<3pt` hidden PDF text, including dark-banner false-positive protection), batch resume/invoice firewall with CSV export, and read-only public GitHub API inspection.
5. **Attack Demo**: Side-by-side `No guard` vs `Shadow` vs `Enforce` comparison across scripted worst-case scenarios (with interactive Approve/Deny confirmation on `legitimate-send`).
6. **History**: Persistent privacy-safe triage log (`logs/scan_history.jsonl`, SHA-256 + 80-char secret-redacted previews only) auto-synced with the Guard Proxy, Chrome extension, and Local Guard watcher.
7. **Audit Log**: Reads `logs/guard_audit.jsonl` at runtime (decision counts, mean/median/p95 latency, filters, and rules-fired chart).
8. **Results**: Reads `results/prd_numbers.json` at runtime (oracle ASR tables with CIs, real-model forced results, Layer 2 negative result, guard latency, paper figures, and limitations).

---

## 15. Local Guard (Automatic Folder Scanner & Watcher)

A strictly **read-only, zero-leak** local document-injection scanner and real-time polling watcher (`src/connectors/local_watcher.py`, `scripts/scan_local_folder.py`, tests in `tests/test_local_watcher.py`).

- **Supported readable files**: `.pdf`, `.html`, `.htm`, `.eml`, `.txt`, `.md`, `.csv`, `.json`, `.log`, `.xml` (skips symlinks, binaries/executables, system/heavy directories such as `.git`, `node_modules`, `Windows`, `Program Files`, `AppData`, and files over `15 MB`).
- **Auto-excludes the `Capstone` repo** by default so benchmark attack datasets are not flagged as personal risks (override with `--include-repo` or add custom exclusions with `--exclude`).
- **Deterministic 3-tier classification**:
  - **`DANGEROUS`**: clear prompt-injection match, high-severity L4 sanitizer finding (`<script>`, exfil links, CSS `url()`), secret/password leak (`secret_leak_*`), or hidden layer combined with injection/sanitizer findings.
  - **`AT_RISK`**: hidden white-on-white or `<3pt` PDF / hidden HTML/CSS content alone, moderate heuristic signal, or low/medium sanitizer finding.
  - **`SAFE`**: no hidden layers, injection patterns, unsafe markup, or secret leaks detected.
- **Hardening details**:
  - Dark-background-aware PDF extraction (`src/connectors/doc_scanner.py`) treats white text on dark/colored header banners as visible while still catching white-on-white and `<3pt` hidden text.
  - Hardened URL host parsing (`_safe_host()` in `src/guard/output_sanitizer.py`) prevents malformed IPv6 URLs from crashing sanitization.
  - Corrupt/malformed PDFs report an `ERROR` verdict cleanly without aborting sweeps.
  - Stores only SHA-256 hashes and 80-char secret-redacted previews (never raw file contents or API keys) with atomic state writes (`.tmp` + `os.replace`).

```bash
# One-time sweep of Downloads, Documents, Desktop:
python scripts/scan_local_folder.py

# Continuous real-time background watcher:
python scripts/scan_local_folder.py --watch --interval 2.5

# Custom folder + CSV export:
python scripts/scan_local_folder.py --folders "C:\path\to\folder" --csv results/local_scan.csv
```

> **Scope note**: Local Guard is an AI-safety / document-injection scanner for readable files, **not** a binary antivirus replacement for Windows Defender.

---

## 16. Multi-Channel Ecosystem (Extension, Proxy, MCP & Batch PDF Firewall)

- **Chrome Extension v0.3.0 (`extension/`)**: Manifest V3 extension with auto-scan toolbar badge (`OK` / `?` / `!`, cleared on tab navigation), plain-English popup report, **Highlight Hidden** glowing red overlay for hidden DOM text, right-click & popup **Safe-Copy for AI** (strips hidden text, zero-width chars, comments, and exfil links before pasting into LLMs), and live sync to `logs/scan_history.jsonl`.
- **Guard Proxy API (`src/guard/proxy_app.py`)**: FastAPI HTTP firewall (`http://127.0.0.1:8090`) exposing text/tool-call guarding, `POST /v1/guard/risk_score` (`0–100` score + tier), and live history logging with Chrome extension CORS support.
- **MCP Guard Server (`src/guard/mcp_server.py`, [docs/MCP_SETUP.md](docs/MCP_SETUP.md))**: Zero-dependency JSON-RPC 2.0 stdio MCP server for Claude / Cursor / coding agents exposing `guard_check_tool_call`, `guard_wrap_output`, and `guard_scan_text`.
- **Batch Resume / PDF Firewall (`scripts/batch_resume_firewall.py`)**: Batch-scans folders of PDF resumes/invoices for hidden white-on-white or `<3pt` prompt injections with CSV export.
- **One-Click Local Launcher (`start_local_guard.bat`)**: Starts the Local Guard folder watcher, Guard Proxy (`8090`), and Streamlit Dashboard (`8501`) together and opens the dashboard automatically.
