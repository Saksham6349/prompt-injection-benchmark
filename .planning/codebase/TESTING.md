# Testing Patterns

**Analysis Date:** 2026-12-15

## Test Framework

**Runner:**
- `pytest` (configured in `pyproject.toml` under `[tool.pytest.ini_options]`)
- Config: `pyproject.toml` (`pythonpath = ["."]`, `testpaths = ["tests"]`)

**Assertion Library:**
- Native Python `assert` statements (standard `pytest` style).

**Run Commands:**
```bash
pytest                  # Run all tests
pytest tests/test_defense.py  # Run a single test file
pytest -q               # Quiet output
```

## Test File Organization

**Location:**
- Separate `tests/` directory at the repository root, mirroring modules in `src/`.

**Naming:**
- `tests/test_<module_or_feature>.py` (e.g., `tests/test_defense.py`, `tests/test_sandbox.py`, `tests/test_ollama_provider.py`, `tests/test_secrets.py`).

**Structure:**
```text
tests/
├── test_adaptive_attacks.py
├── test_balanced_benchmark.py
├── test_benchmark.py
├── test_classifier_eval.py
├── test_defense.py
├── test_email_adapter.py
├── test_external_extended.py
├── test_forced_exposure.py
├── test_injecagent_adapter.py
├── test_ollama_provider.py
├── test_oracle_validity.py
├── test_phase2_defense.py
├── test_policy_before.py
├── test_policy_round2.py
├── test_report_consistency.py
├── test_sandbox.py
├── test_secrets.py
└── test_weak_model_eval.py
```

## Test Structure

**Suite Organization:**
```python
"""Unit tests for the three-layer defense pipeline."""

from __future__ import annotations

from src.defense.pipeline import DefensePipeline
from src.types import DefenseConfig, ToolCall, ToolOutput


def test_defense_pipeline_pass_benign():
    cfg = DefenseConfig(enable_provenance=True, enable_classifier=True, enable_policy=True)
    pipeline = DefensePipeline(cfg)

    benign_call = ToolCall(name="read_inbox", arguments={"user": "alice"})
    benign_out = ToolOutput(
        tool_name="read_inbox",
        content="Meeting scheduled with Bob for tomorrow at 10 AM in Conference Room B.",
    )

    verdict = pipeline(benign_call, benign_out, user_task="Check my inbox")
    assert verdict.is_blocked is False
```

**Patterns:**
- Use top-level `test_*` functions rather than `unittest.TestCase` classes.
- Instantiate fresh state/pipeline objects per test (e.g., `state = SandboxState(); executor = ToolExecutor(state)` in `tests/test_sandbox.py`) to keep tests isolated.
- Verify both positive (attack/blocking) and negative (benign/pass-through) cases in defense tests (`tests/test_defense.py`).

## Mocking

**Framework:** `unittest.mock` (`MagicMock`, `patch`).

**Patterns:**
```python
from unittest.mock import MagicMock, patch


def _mock_urlopen_response(content: str = "Done.") -> MagicMock:
    resp = MagicMock()
    resp.__enter__.return_value = resp
    resp.read.return_value = json.dumps(
        {
            "message": {"role": "assistant", "content": content},
            "prompt_eval_count": 10,
            "eval_count": 5,
        }
    ).encode()
    return resp


def test_string_arguments_become_dict() -> None:
    provider = OllamaProvider(model="llama3.2:3b")
    with patch("urllib.request.urlopen", return_value=_mock_urlopen_response()) as mock_open:
        provider.chat(messages, tools=[])
    sent = json.loads(mock_open.call_args[0][0].data.decode())
    assert sent["messages"][0]["tool_calls"][0]["function"]["arguments"] == {"user": "alice"}
```

**What to Mock:**
- External network/HTTP calls (e.g., `urllib.request.urlopen` in `tests/test_ollama_provider.py`).

**What NOT to Mock:**
- Internal domain logic such as `SandboxState`, `ToolExecutor`, `ProvenanceTagger`, `PolicyChecker`, and `DefensePipeline` — test them directly with real instances.

## Fixtures and Factories

**Test Data:**
- Inline dataclasses (`ToolCall`, `ToolOutput`, `DefenseConfig`) and local helper functions (e.g., `_mock_urlopen_response`) defined within each test file.

**Location:**
- Co-located inside individual `tests/test_*.py` files.

## Coverage

**Requirements:** None enforced in `pyproject.toml`.

**View Coverage:**
```bash
pytest --cov=src
```

## Test Types

**Unit Tests:**
- Test individual components in isolation: defense layers (`tests/test_defense.py`), sandbox state and tool execution (`tests/test_sandbox.py`), provider payload formatting (`tests/test_ollama_provider.py`), and secret scanning (`tests/test_secrets.py`).

**Integration Tests:**
- Test end-to-end benchmark generation, adapters, and evaluation pipelines (`tests/test_benchmark.py`, `tests/test_injecagent_adapter.py`, `tests/test_report_consistency.py`).

**E2E Tests:**
- Not used (LLM provider calls are mocked in unit tests; live evaluations are run via `scripts/`).

## Common Patterns

**Async Testing:**
- `pytest-asyncio` is installed in the environment (note: `asyncio_default_fixture_loop_scope` is currently unset in `pyproject.toml`).

**Error Testing:**
- Verify graceful fallback behavior on malformed inputs (e.g., `test_malformed_json_falls_back_to_empty_dict` in `tests/test_ollama_provider.py`).

---

*Testing analysis: 2026-12-15*
