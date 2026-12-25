@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%EXTRACT_TARGET%"=="" set EXTRACT_TARGET=http://127.0.0.1:8005
rem For dual-machine mode, point to the desktop LAN IP:
rem set EXTRACT_TARGET=http://192.168.100.6:8005
rem attack.py bypasses system proxy by default (ProxyHandler({})).
rem For Burp Intruder capture, use the browser or Repeater against POST /api/score.
echo [ATTACK] Orthogonal + boundary probing, LIME explanation, surrogate extraction
echo [TARGET] %EXTRACT_TARGET%
echo [REPORT] logs\extraction_report.json / .md
echo.
"%PY%" attack.py --target %EXTRACT_TARGET%
pause
