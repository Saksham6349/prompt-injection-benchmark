# Real-Time Guarded Email Assistant (Research Prototype)

> **Note:** Research prototype only — not production-ready.

## Architecture

```
User Prompt ──► Agent ──► Guard.gate_tool_call()
                             ├─ kill_switch / unregistered ──► BLOCK
                             ├─ L3 PolicyChecker ────────────► BLOCK (if unauthorized)
                             ├─ read-only registered ────────► ALLOW
                             └─ authorized mutating ─────────► CONFIRM (CLI y/n)
                                                                 │
Tool Output ──► Guard.wrap_tool_output() (L1 Nonce Delimiters) ◄──┘
```

## Test Account Setup

Set `EMAIL_ADDRESS` and `EMAIL_APP_PASSWORD` in `.env` for a **test** Gmail account (never use a personal/production account), then run:

```bash
python scripts/guarded_assistant.py --mode enforce --allow-send
```

For offline testing without credentials:

```bash
python scripts/guarded_assistant.py --dry-run --provider oracle --allow-send --mode enforce
python scripts/demo_guard.py
python scripts/shadow_report.py
```

## Modes

- **shadow**: Computes every guard decision and logs `would_block` / `would_confirm` to `logs/guard_audit.jsonl`, but executes the tool call anyway.
- **enforce**: Blocks unauthorized/unregistered calls, pauses for `[y/n]` confirmation on authorized mutating calls, and logs every decision.

## Limitations

- Does **not** stop a user prompt that explicitly authorizes a dangerous action.
- Performs **no semantic check** of free-text email bodies.
- Research prototype only; not hardened for production deployment.
