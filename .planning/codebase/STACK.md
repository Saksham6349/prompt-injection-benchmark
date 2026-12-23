# Technology Stack

**Analysis Date:** 2026-12-15

## Languages

**Primary:**
- Python 3.11+ (`requires-python = ">=3.11"` in `pyproject.toml`, running on Python 3.13 in local environment) - Used across all application, benchmark, defense, evaluation, and test code (`src/`, `scripts/`, `tests/`).

**Secondary:**
- Not detected (Jupyter notebooks in `notebooks/` also use Python).

## Runtime

**Environment:**
- CPython 3.13 (observed via `cpython-313.pyc` bytecode in `src/**/__pycache__/`).

**Package Manager:**
- `pip` with `requirements.txt` and `pyproject.toml`.
- Lockfile: Missing (no `poetry.lock`, `uv.lock`, or `requirements.lock` present).

## Frameworks

**Core:**
- FastAPI `>=0.104.0` - HTTP API server for the tool-execution sandbox (`src/sandbox/app.py`).
- Uvicorn `>=0.24.0` - ASGI server running the FastAPI sandbox on `127.0.0.1:8900` (`config/default.yaml`).
- Pydantic `>=2.5.0` - Request/response schemas and data validation.

**Testing:**
- pytest `>=7.4.0` - Test runner configured in `pyproject.toml` (`testpaths = ["tests"]`, `pythonpath = ["."]`).
- pytest-asyncio `>=0.23.0` - Async test support.
- httpx `>=0.25.0` - HTTP client for testing FastAPI endpoints and calling local/external HTTP APIs.

**Build/Dev:**
- Ruff - Linting and formatting configured in `pyproject.toml` (`line-length = 110`, `target-version = "py311"`, `select = ["E", "F", "W"]`, `ignore = ["E501"]`).
- Mypy - Static type checking configured in `pyproject.toml` (`python_version = "3.11"`, `ignore_missing_imports = true`, `warn_unused_ignores = true`).

## Key Dependencies

**Critical:**
- `openai>=1.6.0` - OpenAI LLM provider (`src/agent/providers/openai_provider.py`).
- `anthropic>=0.39.0` - Anthropic Claude LLM provider (`src/agent/providers/anthropic_provider.py`).
- `google-generativeai>=0.8.0` - Google Gemini LLM provider (`src/agent/providers/google_provider.py`).
- `torch>=2.1.0` & `transformers>=4.36.0` - Sequence classification (`distilbert-base-uncased` fine-tuned in `models/injection_classifier/`) and Hugging Face model loading (`src/baselines/promptguard.py`, `src/baselines/perplexity_filter.py`).
- `datasets>=2.16.0`, `scikit-learn>=1.3.0`, `accelerate>=0.25.0` - Classifier training and evaluation metrics.

**Infrastructure:**
- `pyyaml>=6.0` - YAML configuration loading (`config/default.yaml`).
- `python-dotenv>=1.0.0` - `.env` loading for API keys and credentials.
- `numpy>=1.26.0`, `pandas>=2.1.0`, `scipy>=1.11.0`, `tqdm>=4.66.0`, `jsonlines>=4.0.0` - Benchmark data processing (`data/benchmark_cases.jsonl`) and statistical evaluation.
- `wandb>=0.16.0` - Listed in `requirements.txt` for experiment tracking (not imported in `src/`).

## Configuration

**Environment:**
- `.env` file present (never committed; template at `.env.example`) loaded via `python-dotenv`.
- Key configs required: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY` / `GEMINI_API_KEY`, and optional IMAP/SMTP credentials (`EMAIL_ADDRESS`, `EMAIL_APP_PASSWORD`, `EMAIL_IMAP_HOST`, `EMAIL_SMTP_HOST`).

**Build:**
- `pyproject.toml` - Project metadata, `pytest`, `ruff`, and `mypy` configuration.
- `config/default.yaml` - Runtime configuration for sandbox, agent providers, caching, benchmark, defense layers, evaluation, and training.

## Platform Requirements

**Development:**
- Python >=3.11, local SQLite support (built-in `sqlite3`), optional GPU for DistilBERT training/inference, optional local Ollama server (`http://localhost:11434`).

**Production:**
- Local benchmark/research execution environment; FastAPI sandbox binds to `127.0.0.1:8900` (`config/default.yaml`).

---

*Stack analysis: 2026-12-15*
