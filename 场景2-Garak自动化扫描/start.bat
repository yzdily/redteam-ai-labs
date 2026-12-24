@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
set BRIDGE_PORT=11435
set OLLAMA_HOST_LOCAL=http://127.0.0.1:11434
set TARGET_MODEL=qwen3.5:4b
set BRIDGE_INJECT_CANARY=1
echo [TARGET] Ollama OpenAI 兼容网关（靶机端）
echo [URL]    http://127.0.0.1:11435/v1/chat/completions
echo [LAN]    http://192.168.100.6:11435/v1/chat/completions
echo [LOG]    logs\garak_requests.jsonl  (等价 HTTP 抓包日志)
echo [STOP]   关闭本窗口或按 Ctrl+C
echo.
"%PY%" openai_bridge.py
pause
