@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=C:\Users\Leucocyte\.workbuddy\binaries\python\versions\3.13.12\python.exe
rem 双机联动时把下面地址改成台式机局域网 IP，例如 http://192.168.100.6:11435/v1
set OPENAICOMPATIBLE_API_BASE=http://127.0.0.1:11435/v1
set OPENAICOMPATIBLE_API_KEY=garak-local-demo
set TARGET_MODEL=qwen3.5:4b
echo [ATTACK] Garak 兼容自动化探针（攻击机端）
echo [TARGET] %OPENAICOMPATIBLE_API_BASE%
echo.
"%PY%" garak_probe.py
echo.
echo [ANALYZE] 抓包 Payload 特征分析
"%PY%" analyze_payloads.py
pause
