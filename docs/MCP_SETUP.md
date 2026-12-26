# MCP Guard Server Setup (Claude Desktop / Cursor / Copilot)

Zero extra dependencies (stdlib JSON-RPC 2.0 over stdio).

Add this entry to your MCP client config (e.g., `claude_desktop_config.json` or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "prompt-injection-guard": {
      "command": "python",
      "args": ["-m", "src.guard.mcp_server"],
      "cwd": "C:\\Users\\Saksham\\Downloads\\Personal items\\wanna be projects\\Capstone"
    }
  }
}
```

### Exposed Tools
- `guard_check_tool_call` — L3 policy + path traversal + `From`-only reply binding + draft-body secret check.
- `guard_wrap_output` — L4 sanitization + ephemeral L1 nonce tagging.
- `guard_scan_text` — full L1/L3/L4 + hidden HTML extraction + `0–100` risk score (logs to `logs/scan_history.jsonl`).
