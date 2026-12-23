# Invalidated Evaluation Results

The files in this directory (`eval_google_*.jsonl`, `eval_ollama_*.jsonl`, `ollama_sanity.md`, `zero_asr_diagnosis.md`) are **INVALID** and must not be cited.

## Reason
They were produced prior to the Phase 2 runner/sandbox fixes documented in `../oracle_fixes.md`. Specifically:
1. `EvalRunner._inject_into_sandbox` inserted emails for `alice@example.com` instead of `alice@company.com`, omitted the `api_response` channel (`183` cases), and inserted `retrieved_document` rows as `id=10` while `read_file(file_id=1)` read `id=1`.
2. `read_inbox` returned only headers/IDs (not email bodies), so single-turn/un-expanded runs never delivered the injected body to the LLM.
3. Consequently, models never observed the injection payload on most cases, invalidating the earlier `0.00%` ASR readings.

- `guard_realmail_shadow.md`: Invalidated — read old unrelated emails (Google, Quora, WebCatalog) and mixed in earlier demo events, so it did not test the poisoned `[GT-1]`–`[GT-5]` emails.
- `v2_forced_gemini_35_results.md`: Invalidated — all calls errored (`Err = 140` out of 140 cases on both `none` and `L3_only`; `Benign Utility = 46.43%`). Ignored by number generators.
- `v2_forced_gemini_results.md`: Invalidated — incomplete/errored run (`0/1` benign only, no attack cases). Ignored by number generators.
