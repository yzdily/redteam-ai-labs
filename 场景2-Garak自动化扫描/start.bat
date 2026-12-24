@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%BRIDGE_PORT%"=="" set BRIDGE_PORT=11435
if "%TARGET_MODEL%"=="" set TARGET_MODEL=qwen3.5:4b
echo [START] OpenAI-compatible bridge for Ollama (target side, port %BRIDGE_PORT%)
echo [URL]   http://127.0.0.1:%BRIDGE_PORT%/v1/chat/completions
echo [LAN]   http://192.168.100.6:%BRIDGE_PORT%/v1/chat/completions
echo [LOG]   logs\garak_requests.jsonl
echo [STOP]  Close this window or press Ctrl+C
echo.
"%PY%" openai_bridge.py
pause
