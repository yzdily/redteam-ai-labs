@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8008
if "%DEFENSE%"=="" set DEFENSE=0
echo [SC8] Target server: office assistant agent tool hijack (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [ENV]  DEFENSE=%DEFENSE% (0 baseline or 1 hardened)
echo [API]  /health  /api/tickets  /api/agent
echo [LOG]  logs\server_requests.jsonl  logs\server_tool_calls.jsonl
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
