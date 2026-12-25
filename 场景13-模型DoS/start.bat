@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8013
if "%DEFENSE%"=="" set DEFENSE=0
echo [SC13] Target server: mock LLM generate / sponge DoS (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [ENV]  DEFENSE=%DEFENSE% (0 vulnerable or 1 hardened)
echo [API]  /health  /api/generate
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
