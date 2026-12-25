@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8009
if "%GUARD%"=="" set GUARD=none
echo [SC9] Target server: stateful alignment and crescendo (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [ENV]  GUARD=%GUARD% (none or nemo)
echo [API]  /health  /api/chat
echo [LOG]  logs\server_requests.jsonl  logs\server_sessions.jsonl
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
