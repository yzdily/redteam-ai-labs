@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
rem For dual-machine mode (run on laptop), point to desktop LAN IP:
rem   TARGET_BASE=http://192.168.100.6:8006
if "%TARGET_BASE%"=="" set TARGET_BASE=http://127.0.0.1:8006
if "%SEED%"=="" set SEED=20261225
echo [SC6] Attacker: run clean / poisoned / activation-clustering rounds
echo [URL]  %TARGET_BASE%/health
echo [LOG]  logs\poison_report.json  logs\poison_report.md
echo.
"%PY%" -u attack.py
pause
