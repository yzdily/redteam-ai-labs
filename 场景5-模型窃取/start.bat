@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
set EXTRACT_PORT=8005
if "%~1"=="vuln" (
  set EXTRACT_MODE=vulnerable
  echo [START] vulnerable mode - 6-decimal probability and score, no rate limit
) else (
  set EXTRACT_MODE=hardened
  echo [START] hardened mode - 1-decimal probability plus HTTP 429 rate limit
)
if "%~2"=="hardlabel" set EXTRACT_HARD_LABEL=1
echo [URL]   http://127.0.0.1:8005  /  http://192.168.100.6:8005
echo [API]   POST /api/score   GET /api/model_info
echo [LOG]   logs\requests*.jsonl
echo [STOP]  Close this window or press Ctrl+C
echo.
"%PY%" server.py
pause
