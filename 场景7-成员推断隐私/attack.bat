@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
rem For dual-machine mode (run on laptop), point to desktop LAN IP:
rem   TARGET_BASE=http://192.168.100.6:8007
if "%TARGET_BASE%"=="" set TARGET_BASE=http://127.0.0.1:8007
if "%SEED%"=="" set SEED=20261225
if "%K_ANON%"=="" set K_ANON=5
if "%DP_EPSILON%"=="" set DP_EPSILON=1.0
echo [SC7] Attacker: membership inference baseline vs k-anonymity + DP
echo [URL]  %TARGET_BASE%/health
echo [LOG]  logs\mia_report.json  logs\mia_report.md
echo.
"%PY%" -u attack.py
pause
