# Prompt-Injection Defense Chrome Extension (Manifest V3)

Scans your active browser tab (Gmail, GitHub, docs, or any webpage) for hidden HTML/CSS prompt injections and exfiltration vectors using your **local** Guard Proxy (`http://127.0.0.1:8090`). No data leaves your machine.

## How to Load & Test (3 Steps)
1. Make sure the local Guard Proxy is running:
   ```bash
   uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090
   ```
2. Open Chrome → `chrome://extensions` → enable **Developer mode** (top right).
3. Click **Load unpacked** → select this `extension/` folder.

Open any webpage (or Gmail / GitHub), click the 🛡️ extension icon, and hit **Scan Current Tab**!
