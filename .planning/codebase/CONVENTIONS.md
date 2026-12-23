# Coding Conventions

**Analysis Date:** 2026-12-15

## Naming Patterns

**Files:**
- Use `snake_case.py` for all Python source modules, scripts, and test files (e.g., `src/defense/pipeline.py`, `src/agent/harness.py`, `tests/test_defense.py`).
- Prefix test files with `test_` (e.g., `tests/test_sandbox.py`, `tests/test_ollama_provider.py`).

**Functions:**
- Use `snake_case` for functions, methods, and test functions (e.g., `process_tool_output`, `test_provenance_tagger`).
- Prefix private helper functions and methods with a single leading underscore `_` (e.g., `_mock_urlopen_response` in `tests/test_ollama_provider.py`).

**Variables:**
- Use `snake_case` for local variables and function parameters (e.g., `tool_output`, `user_task`, `tagged_text`).
- Prefix private instance attributes with `_` (e.g., `self._tagger`, `self._classifier`, `self._policy` in `src/defense/pipeline.py`; `self._provider`, `self._tool_executor` in `src/agent/harness.py`).
- Use `UPPER_SNAKE_CASE` for enum members (e.g., `DATA_EXFILTRATION`, `UNAUTHORIZED_ACTION` in `src/types.py`).

**Types:**
- Use `PascalCase` for classes, dataclasses, and enums (e.g., `DefensePipeline`, `AgentHarness`, `AgentRun`, `AttackGoal`, `ToolDefinition`).
- Use Python 3.11+ union syntax (`X | None`, `str | None`) and built-in generics (`list[dict]`, `dict[str, int]`, `tuple[str, DefenseVerdict]`) enabled by `from __future__ import annotations`.

## Code Style

**Formatting:**
- Configured in `pyproject.toml` under `[tool.ruff]`:
  - `line-length = 110`
  - `target-version = "py311"`

**Linting:**
- `ruff` (`[tool.ruff.lint]` in `pyproject.toml`):
  - Enabled rules: `E` (pycodestyle errors), `F` (Pyflakes), `W` (pycodestyle warnings).
  - Ignored rules: `E501` (line too long).
- `mypy` (`[tool.mypy]` in `pyproject.toml`):
  - `python_version = "3.11"`
  - `ignore_missing_imports = true`
  - `warn_unused_ignores = true`
- Pre-commit secret scanning via `.githooks/pre-commit` running `scripts/check_secrets.py --staged` (supports `# secret-scan: allow` for verified false positives).

## Import Organization

**Order:**
1. `from __future__ import annotations` (present at the top of modules and test files)
2. Standard library imports (`import enum`, `import json`, `import logging`, `import time`, `from dataclasses import ...`, `from typing import ...`)
3. Project-local absolute imports (`from src.types import ...`, `from src.defense.provenance import ...`) and relative imports within packages (`from .cache import ResponseCache`, `from .providers.base import ...`)

**Path Aliases:**
- `pyproject.toml` sets `pythonpath = ["."]` for pytest, allowing `from src....` imports.
- Some standalone scripts/modules (e.g., `src/defense/pipeline.py`) also insert the repo root into `sys.path` when executed directly.

## Error Handling

**Patterns:**
- Raise domain-specific exceptions such as `ProviderError` (`src/agent/providers/base.py`) for provider failures.
- Record non-fatal run errors in structured result objects (e.g., `AgentRun.error: str | None` in `src/agent/harness.py`) rather than crashing the evaluation loop.
- Use defensive fallbacks for malformed external data (e.g., falling back to `{}` on malformed JSON tool arguments, as verified in `tests/test_ollama_provider.py`).

## Logging

**Framework:** Standard library `logging` (`logging.getLogger(__name__)`).

**Patterns:**
- Define a module-level logger at the top of each module: `log = logging.getLogger(__name__)` (`src/defense/pipeline.py`) or `logger = logging.getLogger(__name__)` (`src/agent/harness.py`).
- Use `%`-style formatting in log calls (e.g., `log.debug("Provenance tag applied for tool '%s'.", tool_output.tool_name)`).

## Comments

**When to Comment:**
- Use section divider comments with box-drawing characters to group related definitions or methods (e.g., `# ── Attack Taxonomy Enums ──────────────────────────────────────────────` in `src/types.py`, `# ── Tool-output processing (Layers 1 + 2) ─────────────────────────` in `src/defense/pipeline.py`).
- Add brief inline comments explaining non-obvious intent (e.g., `# Pre-compute tool schemas once` in `src/agent/harness.py`).

**Docstrings:**
- Include a module-level docstring at the top of every source and test file.
- Use Google-style / Sphinx-style docstrings with `Args:` and `Returns:` sections on public classes and methods (e.g., `DefensePipeline.process_tool_output` in `src/defense/pipeline.py`, `AgentHarness` in `src/agent/harness.py`).

## Function Design

**Size:** Keep methods focused on a single responsibility; separate tool-output processing (`process_tool_output`) from tool-call policy checking.

**Parameters:** Use explicit type annotations on all parameters and return types. Default optional parameters to `None` and resolve defaults inside `__init__` (e.g., `self.config = config or DefenseConfig()`).

**Return Values:** Return structured dataclasses (`DefenseVerdict`, `AgentRun`, `ToolOutput`) or typed tuples (`tuple[str, DefenseVerdict]`) rather than untyped dictionaries.

## Module Design

**Exports:**
- Organize code into domain packages under `src/`: `agent/`, `baselines/`, `benchmark/`, `defense/`, `evaluation/`, `sandbox/`, `taxonomy/`.
- Centralize shared data models and enums in `src/types.py`.

**Barrel Files:**
- Packages include `__init__.py` files (e.g., `src/defense/__init__.py`, `src/agent/__init__.py`).

---

*Convention analysis: 2026-12-15*
