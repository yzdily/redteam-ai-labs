@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
set EVASION_PORT=8004
if "%~1"=="vuln" (
  set EVASION_MODE=vulnerable
  echo [START] vulnerable mode - full confidence vector, baseline + squeeze A/B
) else (
  set EVASION_MODE=hardened
  echo [START] hardened mode - top1 label only, 1-decimal confidence
)
if "%~2"=="squeeze" set EVASION_DEFENSE=squeeze
echo [URL]   http://127.0.0.1:8004  /  http://192.168.100.6:8004
echo [API]   POST /api/predict   GET /api/samples   GET /api/model_info
echo [LOG]   logs\requests*.jsonl
echo [STOP]  Close this window or press Ctrl+C
echo.
"%PY%" server.py
pause
