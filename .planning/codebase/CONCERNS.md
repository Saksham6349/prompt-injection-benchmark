# Codebase Concerns

**Analysis Date:** 2026-12-15

## Tech Debt

**Broad Exception Swallowing in API & Agent Layers:**
- Issue: `src/sandbox/app.py` (lines 61, 101) catches `Exception` when parsing JSON request bodies and silently defaults `body = {}`, masking malformed client requests. `src/agent/harness.py` (lines 261, 302) also catches broad `Exception` during agent runs and tool execution.
- Files: `src/sandbox/app.py`, `src/agent/harness.py`
- Impact: Invalid payloads or unexpected runtime bugs are converted into empty requests or generic error strings, making debugging harder.
- Fix approach: Catch `json.JSONDecodeError` / `ValueError` in `src/sandbox/app.py` and return HTTP 400; narrow exception handling in `src/agent/harness.py` where specific provider or tool errors are expected.

**Silent Heuristic Fallback on Classifier Load Failure:**
- Issue: `src/defense/classifier.py` (lines 135–155) falls back to `_using_fallback = True` (heuristic detection) if checkpoint SHA-256 verification fails or transformer loading raises `Exception`.
- Files: `src/defense/classifier.py`
- Impact: Evaluation or runtime defense can silently degrade from transformer-based detection to heuristic rules if a checkpoint is missing or mismatched.
- Fix approach: Add an explicit `strict=True` mode for benchmark/production runs that raises instead of falling back silently.

**Large Monolithic Modules and Scripts:**
- Issue: Several core modules and orchestration scripts exceed 500 lines, combining configuration, execution, and reporting logic.
- Files: `scripts/generate_paper_artifacts.py` (671 lines), `scripts/reconcile_benchmark.py` (622 lines), `src/benchmark/adaptive_attacks.py` (622 lines), `scripts/evaluate_classifier.py` (609 lines), `scripts/run_forced_eval.py` (603 lines), `src/defense/policy.py` (555 lines)
- Impact: Harder to maintain, test in isolation, and reason about side effects.
- Fix approach: Split policy rule sets in `src/defense/policy.py` by domain/action type and extract shared evaluation helpers from `scripts/`.

## Known Bugs

**No active bugs confirmed in static inspection;** however, concurrent access to `SandboxState` in `src/sandbox/state.py` (line 18) shares a single `sqlite3.Connection` across FastAPI requests without a lock, which can raise `sqlite3.ProgrammingError` or corrupt transactions under concurrent load.

## Security Considerations

**Unauthenticated Sandbox & Scan Endpoints:**
- Risk: `src/sandbox/app.py` exposes `/tools/{tool_name}`, `/reset`, `/state`, and `/scan` without authentication or rate limiting.
- Files: `src/sandbox/app.py`
- Current mitigation: Intended for local benchmark execution.
- Recommendations: Bind explicitly to `127.0.0.1` in default runner scripts and add optional bearer token auth if ever exposed on a network interface.

**Unverified Model Loading in `load_model()`:**
- Risk: While `src/defense/classifier.py` enforces `EXPECTED_CHECKPOINT_SHA256` during `__init__` (lines 135–143), `load_model(path)` (lines 157–172) loads `AutoModelForSequenceClassification.from_pretrained(path)` without SHA-256 verification.
- Files: `src/defense/classifier.py`
- Current mitigation: Default initialization checks SHA-256.
- Recommendations: Route `load_model()` through the same checkpoint verification helper or require an explicit `allow_unverified=True` flag.

**Secret Management:**
- Risk: `.env` file is present in the repository root; historical secret exposure is addressed by `docs/SECURITY_CLEANUP.md`, `scripts/check_secrets.py`, and `tests/test_secrets.py`.
- Files: `.env` (not read), `scripts/check_secrets.py`, `tests/test_secrets.py`, `docs/SECURITY_CLEANUP.md`
- Current mitigation: Pre-commit / test-based secret scanning via `tests/test_secrets.py` and `scripts/check_secrets.py`.

## Performance Bottlenecks

**Synchronous Inference in Async Web Handlers:**
- Problem: `src/sandbox/app.py` defines `async def` endpoints (`/tools/{tool_name}`, `/scan`), but calls synchronous `_executor.execute(...)` and `_heuristic.detect(...)` directly on the event loop.
- Files: `src/sandbox/app.py`, `src/sandbox/executor.py`
- Cause: Blocking CPU/SQLite work inside async FastAPI handlers.
- Improvement path: Use `def` endpoints (so FastAPI runs them in a threadpool) or offload blocking calls via `asyncio.to_thread`.

**Single-Connection SQLite Cache:**
- Problem: `ResponseCache` in `src/agent/cache.py` (line 30) opens a single `sqlite3.connect(str(self._db_path))` without `check_same_thread=False` or connection pooling.
- Files: `src/agent/cache.py`
- Cause: Direct `sqlite3.connect` per instance.
- Improvement path: Use thread-local connections or a lightweight lock if parallelizing benchmark workers.

## Fragile Areas

**Defense Policy & Manifest Coupling:**
- Files: `src/defense/policy.py` (555 lines), `src/defense/manifest.py` (375 lines)
- Why fragile: Complex interaction between tool-call provenance, manifest constraints, and policy rules; small rule changes can cause false positives on benign tasks or bypasses on adaptive attacks.
- Safe modification: Run `tests/test_defense.py`, `tests/test_phase2_defense.py`, `tests/test_policy_before.py`, and `tests/test_policy_round2.py` after any policy edit.
- Test coverage: Covered by dedicated policy unit tests, though edge cases across new tools require manual test additions.

**Phase-Specific Evaluation Scripts:**
- Files: `scripts/run_phase1c_and_phase2a.py`, `scripts/run_phase1d_evaluation_integrity.py`, `scripts/run_phase1e_closure.py`, `scripts/run_phase1f_closure.py`, `scripts/run_phase1g_side_tasks.py`
- Why fragile: Multiple point-in-time scripts in `scripts/` duplicate runner setup and reporting logic, risking metric drift.
- Safe modification: Consolidate shared evaluation logic into `src/evaluation/runner.py`.

## Scaling Limits

**In-Memory / Single-File SQLite Sandbox:**
- Current capacity: Single-process benchmark execution (`src/sandbox/state.py`).
- Limit: Concurrent multi-worker evaluation against a single `SandboxState` instance will hit SQLite locking/threading limits.
- Scaling path: Instantiate one `SandboxState` per worker process or switch to per-task isolated SQLite files.

## Dependencies at Risk

**`google-generativeai`:**
- Risk: `requirements.txt` pins `google-generativeai>=0.8.0`, which is the legacy Google Generative AI SDK (superseded by `google-genai`).
- Impact: Future Gemini model support or API updates may require migrating `src/agent/providers/google_provider.py`.
- Migration plan: Migrate `src/agent/providers/google_provider.py` to `google-genai` when updating provider integrations.

**Unbounded Upper Versions in `requirements.txt`:**
- Risk: All packages in `requirements.txt` use `>=` without upper version bounds (e.g., `transformers>=4.36.0`, `pydantic>=2.5.0`, `fastapi>=0.104.0`).
- Impact: Fresh environment installs may pull breaking major releases.
- Migration plan: Add a lockfile (`pip freeze` / `uv.lock`) or upper-bound pins for reproducible builds.

## Missing Critical Features

**Strict Production Mode for Defense Pipeline:**
- Problem: `src/defense/classifier.py` defaults to silent heuristic fallback on load/verification failure rather than failing closed when strict mode is desired.
- Blocks: Guaranteed transformer-only enforcement in production deployments without custom wrapper checks.

## Test Coverage Gaps

**Orchestration & Artifact Scripts:**
- What's not tested: `scripts/` (including `scripts/generate_paper_artifacts.py`, `scripts/reconcile_benchmark.py`, `scripts/evaluate_classifier.py`) have no direct unit tests.
- Files: `scripts/*.py`
- Risk: Regressions in data splitting, metric aggregation, or paper artifact generation may go unnoticed until manual inspection.
- Priority: Medium

**External Provider & Baseline Error Paths:**
- What's not tested: Live API error handling and rate-limit/timeout branches in `src/agent/providers/` and `src/baselines/` (`llm_judge.py`, `perplexity_filter.py`, `promptguard.py`) rely primarily on mocks or fallback paths.
- Files: `src/agent/providers/*.py`, `src/baselines/*.py`
- Risk: Unhandled provider SDK exceptions during live benchmark runs.
- Priority: Low

---

*Concerns audit: 2026-12-15*
