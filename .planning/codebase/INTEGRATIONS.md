# External Integrations

**Analysis Date:** 2026-12-15

## APIs & External Services

**LLM Providers:**
- OpenAI (`gpt-4o`) - Primary cloud LLM provider for agent harness (`src/agent/providers/openai_provider.py`).
  - SDK/Client: `openai>=1.6.0`
  - Auth: `OPENAI_API_KEY`
- Anthropic (`claude-sonnet-4-20250514`) - Cloud LLM provider for agent harness (`src/agent/providers/anthropic_provider.py`).
  - SDK/Client: `anthropic>=0.39.0`
  - Auth: `ANTHROPIC_API_KEY`
- Google Gemini (`gemini-2.5-flash`) - Cloud LLM provider for agent harness (`src/agent/providers/google_provider.py`).
  - SDK/Client: `google-generativeai>=0.8.0`
  - Auth: `GOOGLE_API_KEY` (or `GEMINI_API_KEY` in `.env.example`)
- Ollama (`llama3.2:3b`) - Local LLM inference server (`src/agent/providers/ollama_provider.py`).
  - SDK/Client: HTTP via `httpx` to `http://localhost:11434` (`config/default.yaml`)
  - Auth: None (local)

**Email (Optional Real Adapter):**
- IMAP/SMTP (`imap.gmail.com` / `smtp.gmail.com`) - Optional real email adapter (`src/sandbox/email_adapter.py`).
  - SDK/Client: Python stdlib `imaplib` and `smtplib`
  - Auth: `EMAIL_ADDRESS`, `EMAIL_APP_PASSWORD`, `EMAIL_IMAP_HOST`, `EMAIL_SMTP_HOST`

## Data Storage

**Databases:**
- SQLite - Sandbox state persistence (`data/sandbox.db` via `src/sandbox/state.py`) and LLM response caching (`data/response_cache.db` via `src/agent/cache.py`).
  - Connection: Local file paths configured in `config/default.yaml`
  - Client: Python stdlib `sqlite3`

**File Storage:**
- Local filesystem only (`data/`, `models/injection_classifier/`, `results/`).

**Caching:**
- SQLite-backed LLM response cache at `data/response_cache.db` (`src/agent/cache.py`, enabled in `config/default.yaml`).

## Authentication & Identity

**Auth Provider:**
- None (local research/benchmark sandbox with no user authentication; API keys authenticate outbound LLM requests).

## Monitoring & Observability

**Error Tracking:**
- None

**Logs:**
- Python standard logging / console output; evaluation results written to `results/`.

## CI/CD & Deployment

**Hosting:**
- Local execution (`127.0.0.1:8900` for FastAPI sandbox).

**CI Pipeline:**
- None detected (`.githooks/` directory present for local git hooks).

## Environment Configuration

**Required env vars:**
- `OPENAI_API_KEY`
- `ANTHROPIC_API_KEY`
- `GOOGLE_API_KEY` / `GEMINI_API_KEY`
- Optional: `EMAIL_ADDRESS`, `EMAIL_APP_PASSWORD`, `EMAIL_IMAP_HOST`, `EMAIL_SMTP_HOST`

**Secrets location:**
- `.env` file at repository root (gitignored; template in `.env.example`).

## Webhooks & Callbacks

**Incoming:**
- None

**Outgoing:**
- None

---

*Integration audit: 2026-12-15*
