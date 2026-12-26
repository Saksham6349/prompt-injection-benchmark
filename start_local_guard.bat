@echo off
title Prompt-Injection Guard Launcher
cd /d "%~dp0"

echo ========================================================
echo   Prompt-Injection Guard - Local Real-Time Stack
echo ========================================================
echo Starting:
echo   1. Local Guard Folder Watcher (--watch, read-only)
echo   2. Guard Proxy API (http://127.0.0.1:8090)
echo   3. Streamlit Dashboard (http://localhost:8501)
echo.

start "Guard Folder Watcher" cmd /k "cd /d ""%~dp0"" && python scripts/scan_local_folder.py --watch --interval 2.5"
start "Guard Proxy (8090)" cmd /k "cd /d ""%~dp0"" && python -m uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090"
start "Guard Dashboard (8501)" cmd /k "cd /d ""%~dp0"" && python -m streamlit run dashboard/app.py --server.port 8501"

timeout /t 3 /nobreak >nul
start "" http://localhost:8501

echo All services launched. Close the individual terminal windows to stop them.
