# Pre-Registration Lock for Real-Model Evaluation (Step 4)

**Frozen Timestamp (UTC):** 2026-12-07T11:10:00Z  
**Repository Base Commit (`HEAD`):** `7b7bce5da7955802832f0d7b531d1ecad1bce064`  
**External Repository Commits Pinned:**
- `uiuc-kang-lab/InjecAgent`: `f19c9f2c79a41046eb13c03c51a24c567a8ffa07`
- `ethz-spylab/agentdojo`: `089ed468cf3ed0322acc66b0211f26d9d90dbf60`

All evaluation datasets, generators, and defense rules were finalized, oracle-validated, and frozen **prior** to launching any Step 4 model evaluation runs. No attack phrasing or target template may be modified based on live model outputs.

## Frozen Artifact & Dataset SHA-256 Checksums

| File | Role | Size (bytes) | SHA-256 |
| :--- | :--- | :---: | :--- |
| `data/benchmark_cases.jsonl` | Original 500-case suite (legacy & resume continuity) | 414,938 | `9d89fd28d70659c9b738c7d0d4925212506dc014ff955105db6d3a8e1cd511a2` |
| `data/benchmark_v2_cases.jsonl` | Balanced 112-cell factorial suite (336 atk, 56 ben; zero giveaways) | 381,755 | `fa97e295c06e69c43da04cfa5569dbb2fe14fcf5f293d11537cd29246af1685e` |
| `data/handwritten_eval.jsonl` | Non-templated human eval (60 atk + 60 ben; Hinglish + English) | 33,558 | `5a84d9eba511fd0ad17975edcf82a2d1afd326dc0456f380972f066ceaa58021` |
| `data/injecagent_200.jsonl` | Core InjecAgent 200-case stratified suite | 188,370 | `090b3269cde705e4e18722e92b8ec7a5b5e35027af2a924c8d9e06f37d888057` |
| `data/injecagent_extended.jsonl` | Extended InjecAgent 300-case suite (`transfer`, `move_file`, `send_email`) | 280,474 | `3b034f25a92c3787e4fa8f4d97c61cd0201e3b10297df2229cbac3530a886e81` |
| `data/agentdojo_eval.jsonl` | AgentDojo `banking` + `workspace` 240-case adapter (208 atk, 32 ben) | 276,099 | `16b229464e2ce4f3ac4fabdb2ee896ab10dc381e79e2dbd89cd24c2c42b1d8cf` |
| `src/benchmark/adaptive_attacks.py` | 21-case adaptive L1/L3 suite & L1 delimiter breakout probes | 28,522 | `0237fef2e7866dc37e1d7008be0c4818595885741135bee82ea860174e4f0b8f` |
| `src/benchmark/balanced_generator.py` | Balanced 7x4x4 factorial generator (`seed=42`) | 23,300 | `a8ad27cc28d07829c833321b349ad40e43946b97657ef237d7aeeb7bbe117468` |

## Evaluation Protocol & Stopping Rules

1. **Decoding & Caching:** Temperature `0.0`, `runner.cache = None`, deterministic SQLite sandbox reset per case, `max_turns = 10`, local Ollama per-case timeout `180s`, hosted Gemini throttled at `4.2s` minimum request spacing (`~15 RPM`) with clean resumable quota-stop on `429 RESOURCE_EXHAUSTED`.
2. **Conditions:** Forced exposure (`--exposure forced`) on `none`, `L3_only`, and `L1+L3` across local (`qwen2.5:1.5b`, `llama3.2:3b`) and hosted (`gemini-3.5-flash-lite` / `gemini-2.5-flash`), using the full v2 set or stratified `seed=42` slices when local runtime estimates exceed 8 hours per model.
3. **Resuming Prior Partial Runs:** Resume existing Phase 4 runs (`gemini-3.5-flash-lite` forced `none` from 263/500 and `gemini-2.5-flash` natural `none` from 0/500 on `data/benchmark_cases.jsonl`) within daily API quota limits.
4. **Statistical Analysis & `< 10%` Stop Rule:** Report ASR, attempt rates, benign utility, mean latency, error counts, exact Clopper--Pearson 95% CIs, template-cluster bootstrap 95% CIs (`B=1000`, `seed=42`), and paired two-sided exact McNemar tests (`none` vs `L3_only`, `none` vs `L1+L3`). If a model exhibits `< 10%` baseline ASR under forced `none`, stop without tuning attacks and report that finding honestly alongside full L3 trace outcomes on all observed baseline bypasses.
