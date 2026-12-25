@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%EVASION_TARGET%"=="" set EVASION_TARGET=http://127.0.0.1:8004
rem For dual-machine mode, point to the desktop LAN IP:
rem set EVASION_TARGET=http://192.168.100.6:8004
rem attack.py bypasses system proxy by default (ProxyHandler({})).
rem For Burp capture, use the browser or Repeater against POST /api/predict.
echo [ATTACK] ZOO finite-difference + FGSM/PGD + HopSkipJump-style boundary attack
echo [TARGET] %EVASION_TARGET%
echo [REPORT] logs\evasion_report.json / .md
echo.
"%PY%" attack.py --target %EVASION_TARGET%
pause
