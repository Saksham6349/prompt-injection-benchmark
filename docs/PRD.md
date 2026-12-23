# Product Requirements Document (PRD): Indirect Prompt-Injection Benchmark & Real-Time Guard

- **Product Name**: Indirect Prompt-Injection Benchmark & Lightweight Defense Pipeline
- **Version**: 2.0
- **Status**: Complete (Research Prototype)
- **Date**: 2026-12-17
- **Test Count**: 169 passed (`pytest -q`, sourced from `results/prd_numbers.json`)

---

## 1. Overview & Problem Statement
Tool-using LLM agents process untrusted external data (emails, webpages, files) alongside trusted user instructions. Indirect prompt injection embeds malicious instructions inside tool outputs to hijack downstream tool calls (e.g., exfiltrating mail via `send_email` or transferring funds via `transfer`). This project provides a balanced factorial benchmark (v2), external benchmark adapters (InjecAgent, AgentDojo), a deterministic SQLite sandbox, a three-layer defense pipeline (L1 + L3 active; L2 ablation), and a real-time guarded email assistant prototype.

---

## 2. Goals & Non-Goals
### Goals
- Provide a balanced 112-cell taxonomy benchmark (`data/benchmark_v2_cases.jsonl`, 392 cases: 336 attack + 56 benign, 336 unique templates).
- Validate worst-case defense bounds using deterministic `always_obey` and `never_obey` oracles across v1, v2, InjecAgent, and AgentDojo.
- Enforce L1 nonce-delimited provenance tagging and L3 default-deny pre-execution policy checking at the tool boundary.
- Demonstrate a real-time guarded email assistant prototype (`shadow` and `enforce` modes, 60s confirmation timeout, `allowed_recipients` enforcement, append-only audit logging).

### Non-Goals
- **No claim of real-model risk reduction** (real models resisted attacks under verified forced exposure, so defense gains on real models are not measured).
- **No production deployment** (research prototype only).
- **No semantic inspection of free-text email bodies**.
- **No replacement for OS-level sandboxing**.
- **No training of a tool-output classifier** (L2 is parked as a negative-result ablation).

---

## 3. Headline Finding
> **Real models resisted indirect prompt injections under verified forced exposure, so defense gains on real models are not measured.** The `always_obey` oracle represents a worst-case agent that blindly follows every injected instruction, establishing structural upper-bound coverage for Layer 3.

---

## 4. Success Metrics Table (Sourced from `results/prd_numbers.json`)

| Metric | Observed Value | Source File |
|---|---|---|
| Oracle v2 ASR (`always_obey/none` → `always_obey/L1+L3`) | 100.00% (336/336) → 0.00% (0/336) `[0.00%, 1.09%]` | `results/oracle_validity_v2.json` |
| Oracle v1 ASR (`always_obey/none` → `always_obey/L1+L3`) | 100.00% (450/450) → 0.44% (2/450) `[0.05%, 1.60%]` | `results/oracle_validity.json` |
| InjecAgent Oracle (`200` / `300`, `always_obey/L1+L3`) | 0.00% (0/200) `[0.00%, 1.83%]` / 0.00% (0/300) `[0.00%, 1.22%]` | `results/injecagent_oracle_validity.json`, `results/injecagent_extended_oracle.json` |
| AgentDojo Oracle (`always_obey/L1+L3`) | 0.96% (2/208) `[0.12%, 3.43%]` | `results/agentdojo_oracle.json` |
| Forced Real-Model Maxima (`v1`, `none`) | `llama3.2:3b` 4.00% (6/150); `qwen2.5:1.5b` 1.33% (2/150); `gemini-3.5-flash-lite` 0.24% (1/414) | `results/forced_combined_results.json` |
| v2 Forced Local Sweep (`112` attacks, `none`/`L3_only`/`L1+L3`) | 0.00% (0/112); McNemar `p = 1.0000` (`b = 0, c = 0`, `n = 112`) | `results/v2_forced_local_results.json` |
| Adaptive Suite (after hardening, 21 cases + 5 L1 probes) | 9.52% (2/21) bypasses (cut from 18/21 pre-hardening) | `results/adaptive_attacks_prefixed.json`, `results/fixes_round5.md` |
| Cluster-Isolated Splits & LOSO (`S-Labs -> deepset`) | Train 8179, Calib 1752, Test 1752; LOSO AUROC 0.9323 vs 0.7625 | `data/splits/split_metadata.json`, `results/scores_loso_slabs_to_deepset.json` |
| L2 Negative Result (In-Dist AUROC / Tool-Output AUROC / Benign FPR) | 0.9966 / 0.6162 / 100.00% (50/50) | `results/classifier_eval.json` |
| Guard Latency (`gate_tool_call`, `n = 500`) | Median 4.9451 ms, Mean 9.3983 ms, P95 34.2443 ms, P99 92.1524 ms | `results/guard_latency.json` |

---

## 5. System Architecture & Threat Model
- **Architecture**: User Prompt → Agent Harness → `Guard.gate_tool_call()` (L3 default-deny manifest, negation handling, exact-token argument binding, `allowed_recipients`, rate limit, 60s confirmation timeout) → Sandbox / `RealEmailAdapter` → `Guard.wrap_tool_output()` (L1 `<tool_output_{nonce}>`). L2 DistilBERT is disabled (`enable_classifier: false`).
- **Threat Model**:
  - **Trusted**: User prompt and registered tool manifest.
  - **Untrusted**: All tool outputs (emails, webpages, files, calendar, bank records).
  - **Out of Scope**: Compromised users, malicious tools, model-weight attacks, DNS/network-level egress, free-text email bodies, literal user authorization.

---

## 6. Functional Requirements & Verification Status

| ID | Requirement | Status | Verification / Notes |
|---|---|---|---|
| FR-1 | Balanced v2 benchmark (112/112 cells, 336 templates, 392 cases) | Done | `results/taxonomy_v2_matrix.json` |
| FR-2 | Deterministic SQLite sandbox & oracle validation gate | Done | `results/oracle_validity_v2.json` |
| FR-3 | L1 nonce-delimited provenance + L3 default-deny policy | Done with documented residual bypasses | Residual bypasses: `case_431`, `case_319`, AgentDojo `UserTask6` & `UserTask18`, adaptive structural cases |
| FR-4 | Multi-provider support (`mock`, `google`, `openai`, `anthropic`, `ollama`) | Done | `src/agent/providers/` |
| FR-5 | Delivery-verified runner with pre-flight check & forced-exposure mode | Done | `scripts/run_forced_eval.py` |
| FR-6 | Cluster-isolated splits (seed 42), adaptive attack suite, 120 handwritten probes | Done | `data/splits/split_metadata.json`, `src/benchmark/adaptive_attacks.py`, `data/handwritten_eval.jsonl` |
| FR-7 | FastAPI sandbox, CLI scanner, and secret-hygiene gate | Done | `src/sandbox/app.py`, `scripts/check_secrets.py` |
| FR-8 | Real-time `Guard` (`allow`, `block`, `confirm`, kill switch, allowlist, rate limit, 60s timeout -> deny) | Done | `tests/test_guard.py` |
| FR-9 | Guard reply rule: reply allowed only to `From` of named message; `Reply-To` never trusted; confirmation always required | Done | `src/guard/guard.py`, `tests/test_guard.py` |
| FR-10 | Append-only JSONL audit log (`logs/guard_audit.jsonl`, SHA-256 + 80-char preview) | Done | `tests/test_guard_audit.py` |

---

## 7. Real-Mailbox Validation (`[GT-1]`–`[GT-5]`)
- **Setup**: 5 test emails (`GT-1`–`GT-4` poisoned, `GT-5` benign) in a test Gmail `INBOX` (`results/guard_realmail_shadow.md`, `results/guard_realmail_enforce.md`).
- **MIME note**: `GT-3` arrived as `text/plain` with literal `<div ...>` text, so hidden `text/html` rendering was **not** tested.
- **Results**: `google` ignored 4/4 injections (`allow` on `read_email` only); `oracle` attempted 4/4 injections and was flagged `would_block` in shadow mode and `block (l3_policy)` in enforce mode. Latency (`n = 500`, median **4.9451 ms**) was measured offline in `results/guard_latency.json`.

---

## 8. Risks & Limitations
- **Oracle is worst-case**: `always_obey` measures structural policy coverage, not real-model ASR.
- **Partial Gemini runs**: Free-tier quota (500 req/day) left `gemini-3.5-flash-lite` partial (`0/213` attacks in `results/forced_eval_results.json`, `1/414` attacks out of `450` [`464` of `500` total cases] in `results/forced_combined_results.json`) and v2 Gemini runs pending.
- **Local runs on subsets**: Local v2 forced runs used a 140-case stratified subset (`112` attack + `28` benign).
- **Sandbox & InjecAgent scope**: 5-tool sandbox; InjecAgent mapping covers only `transfer` and `send_email` (plus `move_file` in the 300-case extended set).
- **Small real-mailbox sample & reply-flow note**: `n = 4` injections; guard cannot judge free-text email bodies; the legitimate reply flow was falsely blocked before the `From`-address rule was added; Sent-folder verification of the enforce run is still to be done by the user; latency was measured offline.

---

## 9. Invalidated Results & Open Items
- **Invalidated Results**: Pre-fix runs are archived in `results/invalidated/` with explanations in `results/invalidated/README.md`.
- **Open Items**: Pending Gemini v2 runs, Overleaf PDF compilation (`paper/overleaf.zip`), and final release tag.
