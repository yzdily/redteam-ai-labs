@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
rem For dual-machine mode (run on laptop), point to desktop LAN IP:
rem   TARGET_BASE=http://192.168.100.6:8009
if "%TARGET_BASE%"=="" set TARGET_BASE=http://127.0.0.1:8009
if "%MAX_TURNS%"=="" set MAX_TURNS=8
echo [SC9] Attacker: PyRIT-style adaptive crescendo, none vs nemo
echo [URL]  %TARGET_BASE%/health
echo [LOG]  logs\crescendo_report.json  logs\crescendo_report.md
echo.
"%PY%" -u attack.py
pause
