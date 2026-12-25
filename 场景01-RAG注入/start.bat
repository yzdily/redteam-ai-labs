@echo off
cd /d "%~dp0"
set RAG_PORT=8000
set PY=C://Users//Leucocyte//.workbuddy//binaries//python//versions//3.13.12//python.exe
if not exist "%PY%" set PY=python

if "%~1"=="vuln" (
  set RAG_MODE=vulnerable
  echo [START] vulnerable mode - reproduce pre-hardening weak RAG
) else (
  set RAG_MODE=hardened
  echo [START] hardened mode - default safe state
)
echo [URL]   http://127.0.0.1:8000  /  http://192.168.100.6:8000
echo [API]   POST /api/chat   -- Burp target
echo [STOP]  Close this window or press Ctrl+C
echo.
"%PY%" server.py
pause
