@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%TARGET_BASE%"=="" set TARGET_BASE=http://127.0.0.1:8013
echo [SC13] Attacker: Arjun-style param probe + sponge examples DoS
echo [URL]  %TARGET_BASE%/health
echo [LOG]  logs\dos_report.json  logs\dos_requests_*.jsonl
echo.
"%PY%" -u attack.py
pause
