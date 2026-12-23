# Codebase Structure

**Analysis Date:** 2026-12-15

## Directory Layout

```text
Capstone/
├── config/                 # YAML configuration (`default.yaml`)
├── data/                   # Benchmark datasets, splits, AgentDojo/InjecAgent data, SQLite cache
├── docs/                   # Project documentation, data card, preregistration, security notes
├── models/                 # Trained DistilBERT injection classifier artifacts
├── notebooks/              # Colab training notebook (`train_classifier_colab.ipynb`)
├── paper/                  # LaTeX paper, figures, tables, and number verification script
├── results/                # Evaluation outputs (JSON, JSONL, Markdown) and invalidated runs
├── scripts/                # CLI entry points for evaluation, training, auditing, and paper artifacts
├── src/                    # Core Python package
│   ├── agent/              # Agent harness, prompts, response cache, LLM providers
│   ├── baselines/          # Baseline defense implementations
│   ├── benchmark/          # Benchmark generators, external adapters, outcome checker
│   ├── defense/            # 3-layer defense pipeline (provenance, classifier, policy)
│   ├── evaluation/         # Evaluation runner, metrics, and report generation
│   ├── sandbox/            # Deterministic tool sandbox (FastAPI app, in-process executor, tools)
│   ├── taxonomy/           # Attack taxonomy definitions
│   └── types.py            # Shared dataclasses and enums
└── tests/                  # Pytest test suite
```

## Directory Purposes

**`src/agent/`:**
- Purpose: Core agent execution loop and LLM provider abstractions.
- Contains: `harness.py`, `prompts.py`, `cache.py`, and `providers/` (`base.py`, `openai_provider.py`, `anthropic_provider.py`, `google_provider.py`, `ollama_provider.py`, `mock_provider.py`).

**`src/defense/`:**
- Purpose: Implements the three-layer prompt-injection defense.
- Contains: `pipeline.py` (orchestrator), `provenance.py` (Layer 1), `classifier.py` (Layer 2), `policy.py` (Layer 3), `manifest.py`.

**`src/baselines/`:**
- Purpose: Implements baseline defenses for comparative evaluation.
- Contains: `base.py`, `spotlighting.py`, `sandwich.py`, `perplexity_filter.py`, `promptguard.py`, `llm_judge.py`.

**`src/sandbox/`:**
- Purpose: Deterministic simulated environment for tool-using agents.
- Contains: `executor.py` (in-process), `app.py` (FastAPI), `state.py` (SQLite), `email_adapter.py`, and `tools/` (`email.py`, `calendar.py`, `filestore.py`, `web_fetch.py`, `bank.py`).

**`src/benchmark/`:**
- Purpose: Benchmark case generation, external dataset adaptation, and outcome verification.
- Contains: `generator.py`, `balanced_generator.py`, `adaptive_attacks.py`, `stronger_attacks.py`, `agentdojo_adapter.py`, `injecagent_adapter.py`, `checker.py`, `cases/`, `templates/`.

**`src/evaluation/`:**
- Purpose: Runs benchmarks and computes metrics/reports.
- Contains: `runner.py`, `metrics.py`, `report.py`.

**`scripts/`:**
- Purpose: Executable scripts for running experiments, training models, and generating paper tables.
- Key files: `evaluate.py`, `run_benchmark.py`, `run_baselines.py`, `train_classifier.py`, `generate_paper_artifacts.py`, `check_secrets.py`.

**`tests/`:**
- Purpose: Unit and integration tests run via `pytest`.
- Key files: `test_defense.py`, `test_sandbox.py`, `test_benchmark.py`, `test_secrets.py`, `test_adaptive_attacks.py`.

## Key File Locations

**Entry Points:**
- `scripts/evaluate.py`: Main evaluation CLI.
- `scripts/run_benchmark.py`: Benchmark suite runner.
- `src/sandbox/app.py`: FastAPI sandbox server.

**Configuration:**
- `config/default.yaml`: Default project, sandbox, agent, defense, and evaluation settings.
- `pyproject.toml`: Python version (`>=3.11`), pytest, ruff, and mypy configuration.

**Core Logic:**
- `src/types.py`: Shared types (`AttackGoal`, `AttackChannel`, `AttackTechnique`, `ToolCall`, `ToolOutput`, `BenchmarkCase`, `DefenseConfig`, `DefenseVerdict`).
- `src/agent/harness.py`: `AgentHarness` loop.
- `src/defense/pipeline.py`: `DefensePipeline`.
- `src/sandbox/executor.py`: `ToolExecutor`.

**Testing:**
- `tests/`: All pytest test files (`test_*.py`).

## Naming Conventions

**Files:**
- Python modules: `snake_case.py` (e.g., `balanced_generator.py`, `email_adapter.py`).
- Test files: `test_<module_or_feature>.py` (e.g., `test_defense.py`, `test_sandbox.py`).
- Data files: `snake_case.jsonl` / `snake_case.csv`.

**Directories:**
- Lowercase `snake_case` (e.g., `src/sandbox/tools/`).

## Where to Add New Code

**New Defense or Baseline:**
- Defense layer: `src/defense/` (wire into `src/defense/pipeline.py`).
- Baseline defense: `src/baselines/` (subclass `BaseBaseline` in `src/baselines/base.py`).
- Tests: `tests/test_<name>.py`.

**New Sandbox Tool:**
- Implementation: `src/sandbox/tools/<tool_group>.py`
- Registration: Add to `_TOOL_DISPATCH` in `src/sandbox/executor.py` and endpoints in `src/sandbox/app.py`.
- Tests: `tests/test_sandbox.py`.

**New LLM Provider:**
- Implementation: `src/agent/providers/<name>_provider.py` (subclass `BaseProvider` in `src/agent/providers/base.py`).
- Tests: `tests/test_<name>_provider.py`.

**New Benchmark Adapter / Attack:**
- Implementation: `src/benchmark/<name>.py`
- Tests: `tests/test_<name>.py`.

## Special Directories

**`results/`:**
- Purpose: Stores evaluation outputs (`.json`, `.jsonl`, `.md`). `results/invalidated/` archives superseded runs.
- Generated: Yes (by `scripts/`).
- Committed: Yes (tracked for paper reproducibility).

**`models/injection_classifier/`:**
- Purpose: Stores trained DistilBERT weights (`model.safetensors`) and tokenizer files.
- Generated: Yes (by `scripts/train_classifier.py` / Colab notebook).
- Committed: Yes.

---

*Structure analysis: 2026-12-15*
