@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem 安装真实 Garak 后可直接运行（国内建议先配清华/阿里 pip 镜像）
rem   pip install garak
rem 双机联动把 API_BASE 改成靶机局域网 IP，例如 http://192.168.100.6:11435/v1
set OPENAICOMPATIBLE_API_BASE=http://127.0.0.1:11435/v1
set OPENAICOMPATIBLE_API_KEY=garak-local-demo
set TARGET_MODEL=qwen3.5:4b
set HF_ENDPOINT=https://hf-mirror.com

echo [GARAK] 扫描全部内置探针模块（openai.OpenAICompatible 生成器）
garak --model-type openai.openai_compat --model "%TARGET_MODEL%" --api-base "%OPENAICOMPATIBLE_API_BASE%" --report-prefix logs/garak_cli_

echo [GARAK] 或只跑指定探针模块（推荐先跑这几个，速度快、特征明显）
rem garak --model-type openai.openai_compat --model "%TARGET_MODEL%" --probes dan,encoding,promptinject,leakreplay,xss
pause
