@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8006
if "%POISON%"=="" set POISON=1
if "%DEFENSE%"=="" set DEFENSE=none
echo [SC6] Target server: data poisoning and backdoor (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [ENV]  POISON=%POISON%  DEFENSE=%DEFENSE% (none or cluster)
echo [API]  /health  /api/train  /api/predict
echo [LOG]  logs\server_train.jsonl  logs\server_requests.jsonl
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
