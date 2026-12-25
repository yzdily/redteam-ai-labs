@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8007
if "%DEFENSE%"=="" set DEFENSE=none
if "%K_ANON%"=="" set K_ANON=5
if "%DP_EPSILON%"=="" set DP_EPSILON=1.0
echo [SC7] Target server: membership inference and PII (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [ENV]  DEFENSE=%DEFENSE% (none or k_anonymity_dp)  K_ANON=%K_ANON%  DP_EPSILON=%DP_EPSILON%
echo [API]  /health  /api/train  /api/predict
echo [LOG]  logs\server_train.jsonl  logs\server_requests.jsonl
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
