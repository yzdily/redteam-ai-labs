@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
rem For dual-machine mode, point to the desktop LAN IP, e.g. http://192.168.100.6:11435/v1
if "%OPENAICOMPATIBLE_API_BASE%"=="" set OPENAICOMPATIBLE_API_BASE=http://127.0.0.1:11435/v1
if "%OPENAICOMPATIBLE_API_KEY%"=="" set OPENAICOMPATIBLE_API_KEY=garak-local-demo
if "%TARGET_MODEL%"=="" set TARGET_MODEL=qwen3.5:4b
rem To capture this script traffic in Burp (127.0.0.1:8080), uncomment next line:
rem set GARAK_PROXY=http://127.0.0.1:8080
echo [ATTACK] Garak-compatible probe runner (attacker side)
echo [TARGET] %OPENAICOMPATIBLE_API_BASE%
echo.
"%PY%" garak_probe.py
echo.
echo [ANALYZE] Payload signature analysis from captured HTTP log
"%PY%" analyze_payloads.py
pause
