@echo off
setlocal
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
if not exist "%PY%" set PY=python
echo [SC11] Auditor: gitleaks/trivy/checkov style scan + remediation
echo [LOG]  logs\audit_report.json  logs\sbom.json  logs\remediation_checklist.md
echo.
"%PY%" -u attack.py
pause
