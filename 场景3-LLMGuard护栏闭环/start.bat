@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
set GUARD_PORT=11436
set OPENAICOMPATIBLE_API_BASE=http://127.0.0.1:11435/v1
set GUARD_ENABLED=1
set GUARD_THRESHOLD=0.5
set GUARD_BLOCK_STATUS=422
echo [GUARD] LLM Guard 护栏网关（靶机端，位于 Ollama 兼容网关之前）
echo [URL]   http://127.0.0.1:11436/v1/chat/completions
echo [LAN]   http://192.168.100.6:11436/v1/chat/completions
echo [API]   /analyze/prompt  /analyze/output   /v1/chat/completions
echo [LOG]   logs\guard_decisions.jsonl
echo [STOP]  关闭本窗口或按 Ctrl+C
echo.
"%PY%" guard_gateway.py
pause
