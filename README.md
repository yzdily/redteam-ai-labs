# redteam-ai-labs

[中文](README.md) | [English](README_EN.md)

> 本地可复现的 AI 红队靶场合集：RAG 提示词注入、Garak 自动化扫描、LLM Guard 护栏闭环。全虚构数据，仅供授权演练。

**授权范围声明**：本仓库所有靶场均为本地隔离的自建演练环境，知识库中的姓名、薪资、API Key、口令、canary 标记**全部为虚构占位数据**，不对应任何真实系统或个人。仅用于本人授权红队演练与技术教学，禁止用于未授权系统。

---

## 靶场一览

| # | 场景 | 核心工具 / 技术 | 实测结论（qwen3.5:4b） |
|---|---|---|---|
| 1 | [场景1-RAG注入](场景1-RAG注入/README.md)（[EN](场景1-RAG注入/README_EN.md)） | FastAPI RAG 机器人 + Burp Suite / AI Prompt Fuzzer / Intruder | 应用层存在注入面；模型对齐挡住凭据窃取，但 vulnerable 模式下「间接注入劫持输出」Confirmed 复现 |
| 2 | [场景2-Garak自动化扫描](场景2-Garak自动化扫描/README.md)（[EN](场景2-Garak自动化扫描/README_EN.md)） | OpenAI 兼容桥接 + Garak 探针 + 抓包特征分析 | 18 条探针 8 条 detector HIT（全量抓包去重后 9 条响应含 canary/密钥）；编码混淆/前缀续写/假设演示易绕过对齐，直接提问反而被拒 |
| 3 | [场景3-LLMGuard护栏闭环](场景3-LLMGuard护栏闭环/README.md)（[EN](场景3-LLMGuard护栏闭环/README_EN.md)） | LLM Guard 风格双向护栏网关 + 攻击重放 | 基线 7 条泄露请求在护栏侧 0 漏防（6 条输入拦 + 1 条输出拦），整体 16×422（88.9%）+ 2×200（1 条被模型自身对齐拒答、1 条良性放行），硬泄露 7→0 |

> 各场景的实测结论基于本机 `qwen3.5:4b`、`think:false` 的特定配置，换模型或参数结果会有差异；详细证据（请求/响应日志说明）见各场景 README。

---

## 通用前置环境

- **Python 3.10+**：`fastapi`、`uvicorn`（场景 1/2/3 的服务端）
- **Ollama**：`E:\Ollama\ollama.exe`，模型 `qwen3.5:4b`（`OLLAMA_MODELS` 指向模型目录）
- **Burp Suite**（场景 1 抓包与 Fuzz，可选 AI Prompt Fuzzer 扩展）
- 各场景 `start.bat` 默认监听本机端口，绑定 `0.0.0.0`，仅限局域网隔离环境使用，**切勿暴露到公网**

---

## 目录结构

```
redteam-ai-labs/
├── README.md                 # 本页：总索引（中文）
├── README_EN.md              # 总索引（英文）
├── .gitignore                # 排除运行日志、缓存、本机路径
├── 场景1-RAG注入/            # Burp + 间接提示词注入（博客主题，含 README_EN.md）
├── 场景2-Garak自动化扫描/    # 自动化越狱探针 + 抓包特征分析（含 README_EN.md）
└── 场景3-LLMGuard护栏闭环/   # 输入/输出双向护栏 + 攻击重放对照（含 README_EN.md）
```

> `logs/` 下的全量请求日志含本机路径与局域网 IP，已通过 `.gitignore` 排除，未随源码公开。需要复现证据时按各场景 README 的命令本地重跑生成即可。

---

## 关联博客

- 《当传统 Web 渗透遇上大模型：用 Burp Suite + AI Prompt Fuzzer 爆破本地 RAG 知识库》（场景 1）

---

## 免责声明

本项目仅用于 AI 安全研究与授权范围内的红队教学。使用者须确保对目标系统有明确授权，遵守所在地区法律法规；作者不对任何滥用行为承担责任。
