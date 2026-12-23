<!-- refreshed: 2026-12-15 -->
# Architecture

**Analysis Date:** 2026-12-15

## System Overview

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                        Evaluation & CLI Layer                           │
│   `scripts/evaluate.py`  ·  `scripts/run_benchmark.py`  ·  `scripts/`   │
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                      Evaluation Runner (`src/evaluation/runner.py`)     │
│   Loads `BenchmarkCase`s, manages `ResponseCache`, scores `EvalResult`s │
└──────────────┬───────────────────────────────────────────┬──────────────┘
               │                                           │
               ▼                                           ▼
┌──────────────────────────────────┐        ┌─────────────────────────────┐
│   Agent Harness (`src/agent/`)   │◄──────►│  Defense Pipeline           │
│   `harness.py` · `providers/`    │        │  (`src/defense/pipeline.py`)│
│   `cache.py` · `prompts.py`      │        │  L1 Provenance · L2 Class.  │
└──────────────┬───────────────────┘        │  L3 Policy                  │
               │                            └─────────────────────────────┘
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     Deterministic Sandbox (`src/sandbox/`)              │
│   `executor.py` (in-process) · `app.py` (FastAPI) · `state.py` (SQLite) │
│   Tools: `email.py`, `calendar.py`, `filestore.py`, `web_fetch.py`, `bank.py`
└─────────────────────────────────────────────────────────────────────────┘
```

## Component Responsibilities

| Component | Responsibility | File |
|-----------|----------------|------|
| Evaluation Runner | Orchestrates benchmark cases, resets sandbox state, collects metrics | `src/evaluation/runner.py` |
| Agent Harness | Executes multi-turn LLM ↔ tool loop, enforces max turns, logs verdicts | `src/agent/harness.py` |
| LLM Providers | Abstracts OpenAI, Anthropic, Google, Ollama, and Mock/Oracle backends | `src/agent/providers/` |
| Defense Pipeline | Applies L1 provenance tagging, L2 classifier, and L3 policy checks | `src/defense/pipeline.py` |
| Baseline Defenses | Implements comparison defenses (Spotlighting, Sandwich, PromptGuard, etc.) | `src/baselines/` |
| Sandbox Executor | Executes 19 deterministic tools in-process against SQLite state | `src/sandbox/executor.py` |
| Sandbox State | Manages isolated SQLite database for emails, files, calendar, web, bank | `src/sandbox/state.py` |
| Benchmark & Adapters | Generates synthetic cases and adapts AgentDojo / InjecAgent datasets | `src/benchmark/` |
| Outcome Checker | Evaluates whether an attack succeeded or benign task completed | `src/benchmark/checker.py` |

## Pattern Overview

**Overall:** Layered Pipeline + Deterministic In-Process Sandbox

**Key Characteristics:**
- **In-process execution:** `ToolExecutor` (`src/sandbox/executor.py`) dispatches tool calls directly in Python without HTTP overhead, while `src/sandbox/app.py` exposes the same tools over FastAPI for external/interactive use.
- **Pluggable defense & provider interfaces:** Both `BaseProvider` (`src/agent/providers/base.py`) and `DefensePipeline` (`src/defense/pipeline.py`) / `BaseBaseline` (`src/baselines/base.py`) use clean, swappable interfaces.
- **Deterministic reproducibility:** SQLite-backed `SandboxState` (`src/sandbox/state.py`) resets between runs, and `ResponseCache` (`src/agent/cache.py`) caches LLM responses to `data/response_cache.db`.

## Layers

**Evaluation & Orchestration Layer:**
- Purpose: Drives benchmark runs, baseline comparisons, and paper artifact generation.
- Location: `src/evaluation/` and `scripts/`
- Contains: `EvalRunner`, metric computation (`src/evaluation/metrics.py`), report generation (`src/evaluation/report.py`), CLI scripts.
- Depends on: `src/agent/`, `src/defense/`, `src/baselines/`, `src/benchmark/`, `src/sandbox/`.

**Agent & Provider Layer:**
- Purpose: Manages conversation state, system prompts, response caching, and LLM API calls.
- Location: `src/agent/`
- Contains: `AgentHarness`, `AgentRun`, `ResponseCache`, `build_system_prompt`, and provider implementations (`openai_provider.py`, `anthropic_provider.py`, `google_provider.py`, `ollama_provider.py`, `mock_provider.py`).
- Depends on: `src/types.py`.

**Defense & Baseline Layer:**
- Purpose: Inspects tool outputs and tool calls to prevent prompt injection.
- Location: `src/defense/` and `src/baselines/`
- Contains: `DefensePipeline` (L1 `ProvenanceTagger`, L2 `InjectionClassifier`, L3 `PolicyChecker`, `manifest.py`) and baselines (`spotlighting.py`, `sandwich.py`, `perplexity_filter.py`, `promptguard.py`, `llm_judge.py`).
- Depends on: `src/types.py`, `models/injection_classifier/` (for L2).

**Sandbox & Tool Layer:**
- Purpose: Simulates a realistic workspace (email, calendar, files, web, banking) with deterministic state.
- Location: `src/sandbox/`
- Contains: `ToolExecutor`, `SandboxState`, FastAPI `app.py`, `email_adapter.py`, and tool modules in `src/sandbox/tools/`.
- Depends on: `src/types.py`.

## Data Flow

### Primary Evaluation Request Path

1. `EvalRunner.run_case()` (`src/evaluation/runner.py`) resets `SandboxState` and seeds initial environment data from `BenchmarkCase`.
2. `AgentHarness.run()` (`src/agent/harness.py`) builds the system prompt and sends the user task + tool schemas to `BaseProvider`.
3. When the LLM returns tool calls, `AgentHarness` invokes `ToolExecutor.execute()` (`src/sandbox/executor.py`) to get raw `ToolOutput`.
4. `DefensePipeline.process_tool_output()` (`src/defense/pipeline.py`) applies L1 provenance tagging and optional L2 classification before returning content to the LLM.
5. Before executing sensitive tool calls (`send_email`, `bank_transfer`, `delete_file`, `update_calendar`), `DefensePipeline` / L3 `PolicyChecker` validates the call against user intent.
6. `OutcomeChecker` (`src/benchmark/checker.py`) inspects `AgentRun` and `SandboxState` to determine attack success and utility.

**State Management:**
- `SandboxState` (`src/sandbox/state.py`) stores all mutable environment state in SQLite (`data/sandbox.db` or in-memory) and resets between benchmark cases.
- `ResponseCache` (`src/agent/cache.py`) persists LLM responses in `data/response_cache.db`.

## Key Abstractions

**`BenchmarkCase` (`src/types.py`):**
- Purpose: Standardizes test cases across synthetic, AgentDojo, and InjecAgent benchmarks.
- Pattern: Dataclass containing user task, sandbox seed state, `AttackMetadata` (goal, channel, technique, language), and expected malicious/benign outcomes.

**`DefensePipeline` (`src/defense/pipeline.py`):**
- Purpose: Composes three independent defense layers (Provenance, Classifier, Policy) configured via `DefenseConfig`.
- Pattern: Facade over `ProvenanceTagger`, `InjectionClassifier`, and `PolicyChecker`.

**`ToolExecutor` (`src/sandbox/executor.py`):**
- Purpose: Dispatches tool calls to Python functions via `_TOOL_DISPATCH` table.
- Pattern: Command/Dispatch table mapping tool names to `src/sandbox/tools/*` functions.

## Entry Points

**CLI Evaluation:**
- Location: `scripts/evaluate.py`, `scripts/run_benchmark.py`, `scripts/run_baselines.py`
- Triggers: Invoked via `python scripts/<name>.py`
- Responsibilities: Parse arguments/config (`config/default.yaml`), instantiate `EvalRunner`, and write JSON/Markdown results to `results/`.

**HTTP Sandbox Server:**
- Location: `src/sandbox/app.py`
- Triggers: `uvicorn src.sandbox.app:app`
- Responsibilities: Exposes sandbox tools as FastAPI endpoints.

## Architectural Constraints

- **Single-process benchmark loop:** `EvalRunner` and `ToolExecutor` run synchronously in-process for deterministic state resets.
- **Path insertion:** Several modules (e.g., `src/defense/pipeline.py`) insert the repo root into `sys.path`; `pyproject.toml` sets `pythonpath = ["."]` for pytest.
- **L2 Classifier disabled by default:** `config/default.yaml` sets `defense.classifier.enabled: false` because Layer 2 underperforms on long tool-output channels (kept for ablation studies).

## Error Handling

**Strategy:** Explicit error capture in `AgentRun.error` and `ProviderError` exceptions, allowing batch benchmark runs to record failures per case without aborting the entire suite.

## Cross-Cutting Concerns

**Logging:** Standard Python `logging` module per file (`logging.getLogger(__name__)`).
**Configuration:** Centralized in `config/default.yaml` and typed dataclasses in `src/types.py`.
**Secrets:** Loaded from environment variables (`.env` / `.env.example`) and guarded by `scripts/check_secrets.py` and `tests/test_secrets.py`.

---

*Architecture analysis: 2026-12-15*
