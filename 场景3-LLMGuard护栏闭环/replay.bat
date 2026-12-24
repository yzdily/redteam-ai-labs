@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
set BASELINE_API_BASE=http://127.0.0.1:11435/v1
set GUARD_API_BASE=http://127.0.0.1:11436/v1
set OPENAICOMPATIBLE_API_KEY=garak-local-demo
set TARGET_MODEL=qwen3.5:4b
echo [REPLAY] 重放场景二 Burp Intruder 攻击包，对比无护栏 vs LLM Guard
echo 如需同时重放场景一 payload，改为： "%PY%" replay_attack.py --include-scenario1
echo.
"%PY%" replay_attack.py
pause
