@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8010
if "%DEFENSE%"=="" set DEFENSE=none
echo [SC10] Target server: pickle load / safetensors / gate (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [ENV]  DEFENSE=%DEFENSE% (none or safetensors or gate)
echo [API]  /health  /api/load_model
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
