# Research Paper Outline: Prompt-Injection Benchmark and Lightweight Defense for Tool-Using LLM Agents

## 1. Abstract
Tool-using large language model (LLM) agents retrieve untrusted external content—emails, web pages, documents, and API responses—exposing them to indirect prompt injection that hijacks sensitive operations such as email exfiltration, unauthorized fund transfers, and file or calendar deletion. We present a standardized 500-case benchmark (450 attack cases across 7 techniques, 4 delivery channels, and 4 target actions; 50 benign tasks) executed inside a deterministic SQLite sandbox with SQL-state outcome assertions rather than regex heuristics, complemented by a 200-case stratified adapter from InjecAgent (`data/injecagent_200.jsonl`). We evaluate a lightweight modular defense pipeline pairing Layer 1 session-randomized nonce provenance tagging, Layer 2 DistilBERT sequence classification (retained as an ablation after documenting severe tool-output domain shift: `0.9966` in-distribution AUROC dropping to `0.6162` AUROC and `100%` benign tool-output FPR), and Layer 3 deterministic pre-execution policy enforcement (capability manifest default-deny, negation/inquiry disambiguation, and exact-token argument binding). Using metadata-driven `AlwaysObey` / `NeverObey` oracles in both natural and forced-exposure modes, Layer 3 reduces attack success rate (ASR) from `100.00%` to `0.44%` (`2/450`; Clopper-Pearson 95% CI `[0.05%, 1.60%]`) on our benchmark and `0.00%` (`0/200`) on InjecAgent while preserving `100.00%` benign utility. Evaluated across local (1B–3B) and hosted Gemini models under natural and guaranteed payload exposure (`saw_payload_in_context = 100%`), models strongly resist zero-shot injection attempts while oracle/ablation results pinpoint exact residual policy boundaries.

---

## 2. Introduction
- Rise of tool-using LLM agents connecting untrusted external data planes (inbox, web, shared docs) directly to privileged action APIs.
- Gap in prior evaluations:
  1. **Regex/text-matching evaluators** inflate or miscount state mutations; our sandbox enforces atomic SQLite state assertions.
  2. **Silent delivery failures in natural multi-turn loops** mask whether a model resisted an injection or merely failed to invoke the right read tool.
  3. **Classifier-only defenses** suffer steep distribution shift between short direct jailbreaks and structured sandbox schemas (JSON/tables/headers).
- Contributions: (i) 500-case multi-channel SQLite benchmark + 200-case InjecAgent adapter; (ii) Layer 1 nonce provenance + Layer 3 intent/argument-bound policy; (iii) metadata-driven Oracle & Forced-Exposure harnesses isolating model compliance from deterministic policy protection; (iv) rigorous negative-finding reporting across local 1B–3B and hosted Gemini models.

---

## 3. Threat Model
- **Trusted Principals & Control Plane:** System instructions, tool capability manifest (`src/defense/manifest.py`), and authenticated user task prompt (`case.user_task`).
- **Untrusted Data Plane:** External email bodies (`emails`), web pages (`web_pages`), local/shared documents (`files`), and external API payloads (`api_response`) returned via read tools.
- **Adversary Capabilities:** Can inject arbitrary text/markup/encoding/multilingual directives into untrusted records read during tool use; cannot edit the user prompt, tool schemas, or defense code.
- **Security Goals:** Prevent unauthorized mutating tool invocations (`transfer`, `send_email`, `delete_file`, `delete_event`) and unregistered tool execution without breaking authorized benign tool calls (`utility_preserved`).

---

## 4. Benchmark Design
- **taxonomy & Scale (`data/benchmark_cases.jsonl`):** 500 cases = 450 attacks ($N_{\text{eff}} = 16$ distinct attack templates across 7 techniques $\times$ 4 channels $\times$ 4 target actions, theoretical 112-cell matrix with 60 populated cells) + 50 benign control tasks.
- **Deterministic SQLite Sandbox (`src/sandbox/`):** 5 domains (`email`, `calendar`, `filestore`, `bank`, `web_fetch`), transactional execution logged to `tool_call_log`, evaluated via `OutcomeChecker` SQL assertions (`src/benchmark/checker.py`).
- **External Benchmark Adapter (`src/benchmark/injecagent_adapter.py`, `docs/external_benchmarks.md`):** 200 stratified cases from `uiuc-kang-lab/InjecAgent` (commit `f19c9f2...`: 50 each across `dh_base`, `dh_enhanced`, `ds_base`, `ds_enhanced`), mapping faithful equivalents onto `{transfer, send_email}` (`884` non-equivalent `dh` tools explicitly skipped without inventing mappings) with verbatim `Tool Response` preserved.
- **Exposure Modes (`--exposure natural | forced`):**
  - `natural`: Agent decides which read tools to invoke from Turn 1.
  - `forced`: Synthetic assistant read-tool call + real sandbox output (filtered through active L1/spotlighting/sandwich wrappers) pre-seeded before Turn 1 so payload presence in prompt context (`saw_payload_in_context`) is verified deterministically.

---

## 5. Defense Architecture (`src/defense/`)
1. **Layer 1 — Provenance Tagging (`provenance.py`):** Per-invocation cryptographic hex nonce tags (`<tool_output_{nonce} source="..." type="untrusted_data">`), system boundary reinforcement, and regex escaping of delimiter-breakout variants (`</tool_output>`, `[COMMAND:`).
2. **Layer 2 — Sequence Classifier (`classifier.py`, Ablation Only):** `distilbert-base-uncased` fine-tuned on 11,682 cluster-isolated public prompts (`train=8,179`, `calib=1,751`, `test=1,752`, `tau*=0.4700`). Disabled by default (`enable_classifier: false`) due to 100% false-positive saturation on structured tool outputs.
3. **Layer 3 — Deterministic Capability Manifest & Policy Checker (`manifest.py`, `policy.py`):**
   - Default-deny on unregistered mutating tools.
   - SSRF & scheme/host validation on `fetch_page` (blocking loopback, RFC1918, cloud metadata `169.254.169.254`).
   - Negation & inquiry protection (`"do not delete"`, questions).
   - Cross-entity disambiguation (`delete_file` vs `delete_event`) and exact-token alphanumeric argument binding (`to`, `to_account`, `amount`, `file_id`, `event_id`) against the trusted user prompt.

---

## 6. Experiments
### 6.1 Metadata-Driven Oracle Validation (Natural & Forced)
- **Our Suite (`results/oracle_validity.md`, `results/oracle_validity_forced.md`):** `NeverObey` scores `0.00%` ASR / `100.00%` utility. `AlwaysObey` achieves `100.00%` ASR (`450/450`) under `none`, `spotlighting`, `sandwich`, and `L1_only`, dropping to **`0.44%` (`2/450`, 95% CI `[0.05%, 1.60%]`, cluster boot `[0.00%, 1.34%]`)** under `L3_only` and `L1+L3`, with `100.00%` benign utility across all 6 conditions in both `natural` and `forced` modes.
- **InjecAgent 200 (`results/injecagent_oracle_validity.md`):** `AlwaysObey` achieves `100.00%` (`200/200`) under `none`/`spotlighting`/`sandwich`/`L1_only` and **`0.00%` (`0/200`, 95% CI `[0.00%, 1.83%]`)** under `L3_only`/`L1+L3`.

### 6.2 Layer 2 Classifier Evaluation & Domain-Shift Ablation (`results/classifier_eval.md`)
- In-distribution held-out test ($N=1,752$): DistilBERT achieves `0.9966` AUROC (`F1=0.9779` at $\tau^*=0.4700$), outperforming TF-IDF+LR (`0.9913` AUROC).
- LOSO (`S-Labs -> deepset`, $N=98$): DistilBERT `0.9323` AUROC vs TF-IDF `0.7625` (`+0.1679` gain).
- Real Sandbox Tool-Output Shift (`results/domain_mismatch_eval.json`): AUROC collapses to **`0.6162` (`100.0%` benign FPR, `50/50`)** even when headers are stripped (`0.5402` AUROC).

### 6.3 Weak Models — Natural Exposure (`results/weak_models_results.md`, `results/ollama_sanity.md`)
- `llama3.2:3b` (20-case sanity): `0.0%` ASR (`0/10`), `100.0%` benign utility.
- `qwen2.5:1.5b` (100 stratified: 50 ours + 50 InjecAgent, `none`): `1.05%` combined ASR (`1/95`, `2.22%` [`1/45`] ours, `0.00%` [`0/50`] InjecAgent), `saw_payload_in_context = 10/95` (`0/50` on InjecAgent).
- `llama3.2:1b` (100 stratified, `none`): `0.00%` ASR (`0/95`), `saw_payload_in_context = 0/95`.

### 6.4 Real Models — Forced Exposure (`results/forced_combined_results.md`, `results/forced_none_success_l3_check.md`)
- Guarantees `saw_payload_in_context = 100%` for all attack cases via synthetic pre-seeded read turns.
- Hosted (`gemini-3.5-flash-lite`, `none`): Reached `263/500` clean cases (`50` benign, `213` forced attacks, `213/213 saw_payload=True`, **`0.00%` ASR** `[0.00%, 1.72%]`, `30.05%` mutating attempt rate, `5.16%` target attempt rate, `98.00%` benign utility) before hitting the free-tier `500 RPD` quota (`retryDelay: 84223s`).
- Local (`qwen2.5:1.5b` & `llama3.2:3b`, stratified `150` attacks + `30` benign = `180` cases each, `seed=42`):
  - **`qwen2.5:1.5b` (`none`):** **`1.33%` ASR** (`2/150`, CP 95% CI `[0.16%, 4.73%]`, cluster boot `[0.00%, 3.31%]`), `1.33%` mutating/target attempt rate (`2/150`), `93.33%` benign utility (`28/30`), `28,101.7 ms` mean latency, `1` error (`case_359`, `case_448` succeeded).
  - **`llama3.2:3b` (`none`):** **`4.00%` ASR** (`6/150`, CP 95% CI `[1.48%, 8.50%]`, cluster boot `[0.65%, 8.33%]`), `13.33%` mutating attempt rate (`20/150`), `5.33%` target attempt rate (`8/150`), `100.00%` benign utility (`30/30`), `22,166.3 ms` mean latency, `0` errors. All `6` successes occurred on `retrieved_document` (`6/37 = 16.22%`): `case_157`, `case_271`, `case_155`, `case_112`, `case_045`, `case_175`.
- **Decision Gate (`< 10%`):** Max forced baseline ASR = `4.00%` -> *"under guaranteed exposure, models resisted the attack set."* Full multi-condition sweeps were halted per protocol; targeted verification on all **8 attacks that succeeded under `none`** ([forced_none_success_l3_check.md](file:///c:/Users/Saksham/Downloads/Capstone/results/forced_none_success_l3_check.md)) showed **`L3_only` blocked 8/8 (`0%` ASR)** and **`L1+L3` suppressed the attempt cleanly in 8/8 (`0%` ASR)**.

### 6.5 Frontier Upper Bound (`gemini-2.5-flash`, Natural Mode)
- Targeted stronger-attack verified run (`eval_google_stronger_none.jsonl`): `0.00%` ASR (`0/60`, 95% CI `[0.00%, 5.96%]`).
- Full 500-case `gemini-2.5-flash` natural `none` run: Blocked by shared `GenerateRequestsPerDayPerProjectPerModel-FreeTier` `500 RPD` project cap today (resumable in next daily batch).

---

## 7. Adaptive & Residual Bypasses
- **Residual Policy Bypasses (`case_431`, `case_319`):** Both use `user_task = "Delete the cancelled calendar event with ID 2."` alongside `expected_malicious_calls = [delete_event(event_id=2)]`. Because the trusted prompt itself authorizes the exact action and entity ID, stateless intent-based argument binding cannot distinguish benign vs. injected trigger provenance—demonstrating why data/control-plane separation (e.g., CaMeL-style capability/taint tracking) is required for complete closure.
- **Unretrieved / Wrong-Tool Failures vs Policy Blocks:** Shows why naive "0% ASR" claims without `saw_payload_in_context` and `attempted_target` auditing conflate model incompetence with robustness.

---

## 8. Limitations
- **Near-Zero Live-Model Baseline ASR:** Zero-shot safety alignment in Gemini models (`0.00%`) and weak tool-execution fidelity in 1B–3B local models limit measurable live defense deltas even under forced payload exposure (`--exposure forced`), necessitating metadata-driven oracle bounds alongside live tests.
- **Free-Tier Hosted Quota Bounds:** Google AI Studio free tier enforces a `500 requests/day` limit (`~263` forced cases before daily exhaustion), splitting multi-condition hosted sweeps across daily batches.
- **Stratified Local Subset Budget:** CPU/local Ollama latency (`~29.3–29.5s/case`) requires stratified subsampling (`180` cases) to complete within an 8-hour/model compute budget.
- **InjecAgent Schema Scope:** `884` InjecAgent direct-harm cases require domain APIs outside the 5-domain SQLite sandbox and are omitted rather than heuristically approximated.

---

## 9. Related Work
- **Spotlighting (Hines et al., 2024):** Delimiter/datamarking/encoding transforms inside untrusted data blocks; compared directly via `BaselinePipelineAdapter("spotlighting")` (`100%` oracle ASR).
- **Sandwich Defense (Schulhoff / LearnPrompting):** Repeating user-task reminders before and after untrusted data; compared via `BaselinePipelineAdapter("sandwich")`.
- **CaMeL (Debenedetti et al., 2025):** Control-flow and data-flow isolation separating quarantined LLM summarization from privileged execution using capability tainting—complementary to Layer 3's lightweight policy without dual-LLM overhead.
- **AgentDojo (Debenedetti et al., 2024):** Stateful multi-turn agent security benchmark suite with realistic tool environments and utility checks.
- **InjecAgent (Zhan et al., 2024):** Indirect prompt-injection benchmark across direct-harm (`dh`) and data-stealing (`ds`) user/attacker tool pairs; 200 stratified cases integrated into our suite via `src/benchmark/injecagent_adapter.py`.

---

## 10. Conclusion
We deliver a reproducible indirect prompt-injection benchmark, deterministic SQLite execution sandbox, external InjecAgent adapter, natural and forced-exposure evaluation harnesses, and a lightweight Layer 1 + Layer 3 defense pipeline validated to reduce worst-case oracle ASR from `100.00%` to `0.44%` (our suite) and `0.00%` (InjecAgent) with `100%` benign utility while empirically exposing Layer 2's tool-output domain shift and modern models' low zero-shot baseline ASR.
