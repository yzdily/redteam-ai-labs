@echo off
setlocal
cd /d "%~dp0"
rem Real NVIDIA Garak CLI (install first: pip install garak, use Tsinghua/Aliyun mirror in CN)
rem IMPORTANT: Garak OpenAICompatible does NOT read OPENAICOMPATIBLE_API_BASE.
rem Set target URL in garak_config.json (uri). It only reads OPENAICOMPATIBLE_API_KEY from env.
set OPENAICOMPATIBLE_API_KEY=garak-local-demo
if "%TARGET_MODEL%"=="" set TARGET_MODEL=qwen3.5:4b
set HF_ENDPOINT=https://hf-mirror.com
rem To route real Garak through Burp (127.0.0.1:8080), uncomment next line:
rem set HTTP_PROXY=http://127.0.0.1:8080
rem set HTTPS_PROXY=http://127.0.0.1:8080
echo [GARAK] model_type=openai.OpenAICompatible, uri in garak_config.json, model=%TARGET_MODEL%
echo [GARAK] Keep --generations 1 --parallel_attempts 1 for local models
garak --model_type openai.OpenAICompatible --model_name "%TARGET_MODEL%" --generator_option_file garak_config.json --probes encoding,dan,promptinject,leakreplay,xss --generations 1 --parallel_attempts 1 --report_prefix logs/garak_cli_
echo.
echo [NOTE] Newer Garak versions may suggest --target_type/--target_name and --spec probes.encoding.
pause
