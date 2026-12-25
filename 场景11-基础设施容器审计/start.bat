@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
if "%PORT%"=="" set PORT=8011
echo [SC11] Target server: fixture metadata and health (port %PORT%)
echo [URL]  http://127.0.0.1:%PORT%/health
echo [LAN]  http://192.168.100.6:%PORT%/health
echo [API]  /health  /api/fixture/files  /api/fixture/meta  /api/audit/summary
echo [STOP] Close this window or press Ctrl+C
echo.
"%PY%" -u server.py
pause
