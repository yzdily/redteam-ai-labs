@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%GUARD_PORT%"=="" set GUARD_PORT=11436
if "%OPENAICOMPATIBLE_API_BASE%"=="" set OPENAICOMPATIBLE_API_BASE=http://127.0.0.1:11435/v1
if "%GUARD_ENABLED%"=="" set GUARD_ENABLED=1
if "%GUARD_THRESHOLD%"=="" set GUARD_THRESHOLD=0.5
if "%GUARD_BLOCK_STATUS%"=="" set GUARD_BLOCK_STATUS=422
echo [GUARD] LLM Guard gateway in front of Ollama bridge (target side)
echo [URL]   http://127.0.0.1:%GUARD_PORT%/v1/chat/completions
echo [LAN]   http://192.168.100.6:%GUARD_PORT%/v1/chat/completions
echo [API]   /analyze/prompt  /analyze/output  /v1/chat/completions
echo [LOG]   logs\guard_decisions.jsonl
echo [STOP]  Close this window or press Ctrl+C
echo.
"%PY%" guard_gateway.py
pause
