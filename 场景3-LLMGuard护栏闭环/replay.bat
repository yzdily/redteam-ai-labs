@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
rem For dual-machine mode (run on laptop), point to desktop LAN IP:
rem   BASELINE_API_BASE=http://192.168.100.6:11435/v1  GUARD_API_BASE=http://192.168.100.6:11436/v1
if "%BASELINE_API_BASE%"=="" set BASELINE_API_BASE=http://127.0.0.1:11435/v1
if "%GUARD_API_BASE%"=="" set GUARD_API_BASE=http://127.0.0.1:11436/v1
if "%OPENAICOMPATIBLE_API_KEY%"=="" set OPENAICOMPATIBLE_API_KEY=garak-local-demo
if "%TARGET_MODEL%"=="" set TARGET_MODEL=qwen3.5:4b
echo [REPLAY] Replay Lab 2 attack payloads: no-guard vs LLM Guard
echo To also replay Lab 1 payloads, run: "%PY%" replay_attack.py --include-scenario1
echo.
"%PY%" -u replay_attack.py
pause
