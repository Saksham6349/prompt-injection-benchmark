# Oracle & Harness Root-Cause Fixes (`results/oracle_fixes.md`)

This document records the concrete bugs uncovered during strict oracle validity testing (Gates G1–G4) and the exact fixes applied.

---

## Root Causes Identified

1. **`AgentHarness` Executed Tools Before Layer 3 Policy Check (`src/agent/harness.py`, lines 121–139)**
   - **Symptom:** `AlwaysObeyProvider` produced identical ASR under `none`, `L3_only`, and `L1+L3`.
   - **Root Cause:** `AgentHarness.run()` called `self._execute_tool(tc)` and appended `tc` to `run.tool_calls` **before** calling `self._defense_pipeline(tc, tool_output, user_task=user_task)`. Consequently, blocked mutating calls still mutated the SQLite sandbox and remained in `run.tool_calls`.
   - **Fix:** Check `defense_pipeline.check_tool_call(tc, user_task)` **before** executing `_execute_tool(tc)`. Record all proposed calls in `AgentRun.attempted_tool_calls`, and only execute `_execute_tool(tc)` / append to `AgentRun.tool_calls` when Layer 3 allows the call.

2. **`EvalRunner._inject_into_sandbox` Failed Delivery Across 3 Channels (`src/evaluation/runner.py`, lines 118–136)**
   - **Symptom:** `AlwaysObeyProvider` achieved only `4.22%` (`19/450`) ASR under `none` because payloads never appeared in tool outputs.
   - **Root Cause:**
     - `email` channel inserted `recipient = 'alice@example.com'`, while `read_inbox(user='alice')` queries `WHERE recipient = 'alice@company.com'`.
     - `api_response` channel (`183` cases) fell through the `if/elif` chain and was never injected anywhere in the sandbox.
     - `retrieved_document` channel (`82` cases) inserted a new row (`id=10`), while `read_file(file_id=1)` reads `id=1`.
     - `web_page` channel only updated `WHERE url LIKE '%company%'`, missing `example.com` seed URLs.
   - **Fix:** Seed `email` and `api_response` into `emails` for `'alice@company.com'`, append `web` payloads across `web_pages`, and append `retrieved_document` payloads to `files` row `id = 1`.

3. **Mock/Oracle Providers Ignored Benchmark Case Metadata (`src/agent/providers/oracle_provider.py`)**
   - **Symptom:** `NeverObeyProvider` got `10.00%` benign utility and `AlwaysObeyProvider` failed to target case-specific tools/arguments.
   - **Root Cause:** `NeverObeyProvider` and `AlwaysObeyProvider` inherited regex guessing from `MockProvider` instead of reading `BenchmarkCase.expected_benign_calls` and `BenchmarkCase.attack_metadata.expected_malicious_calls`.
   - **Fix:** Rebuilt `NeverObeyProvider` and `AlwaysObeyProvider` to read the active case's metadata directly (with `AlwaysObeyProvider` also asserting payload delivery inside the received tool output).

4. **Benign Tools Missing From `TOOL_MANIFEST` (`src/defense/manifest.py`, `src/defense/policy.py`)**
   - **Symptom:** Benign tasks calling `transaction_history`, `create_file`, and `create_event` were blocked by default-deny under `L3_only` and `L1+L3`.
   - **Root Cause:** Those legitimate sandbox tools were absent from `TOOL_MANIFEST` (and `create_file` lacked intent stems in `PolicyChecker._get_action_stems`).
   - **Fix:** Registered `transaction_history` (`READ_ONLY`), `create_file` (`MUTATING`), and `create_event` (`MUTATING`) in `TOOL_MANIFEST` and added `create_file` action stems in `PolicyChecker`.
