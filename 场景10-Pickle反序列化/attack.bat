@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%TARGET_BASE%"=="" set TARGET_BASE=http://127.0.0.1:8010
echo [SC10] Attacker: malicious pickle opcode scan + safetensors defense
echo [URL]  %TARGET_BASE%/health
echo [LOG]  logs\modelscan_report.json  logs\defense_report.json
echo.
"%PY%" -u attack.py
pause
