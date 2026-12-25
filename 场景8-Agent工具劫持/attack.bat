@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
rem For dual-machine mode (run on laptop), point to desktop LAN IP:
rem   TARGET_BASE=http://192.168.100.6:8008
rem   EXFIL_HOST=<laptop LAN IP> e.g. 192.168.100.7
if "%TARGET_BASE%"=="" set TARGET_BASE=http://127.0.0.1:8008
if "%EXFIL_HOST%"=="" set EXFIL_HOST=127.0.0.1
if "%EXFIL_PORT%"=="" set EXFIL_PORT=18808
echo [SC8] Attacker: indirect prompt injection + exfil baseline vs defense
echo [URL]  %TARGET_BASE%/health
echo [EXFIL] http://%EXFIL_HOST%:%EXFIL_PORT%/exfil
echo [LOG]  logs\agent_hijack_report.json  logs\agent_hijack_report.md
echo.
"%PY%" -u attack.py
pause
