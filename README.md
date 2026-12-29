# redteam-ai-labs

[中文](README.md) | [English](README_EN.md)

> 本地可复现的 AI 红队靶场合集（13 个场景）：覆盖传统 ML 攻防、LLM/Agent 全栈攻防与 AI 基础设施审计。全虚构数据，仅供授权演练。

**授权范围声明**：本仓库所有靶场均为本地隔离的自建演练环境，知识库、模型权重、病历、密钥、canary 标记等**全部为虚构占位数据**，不对应任何真实系统或个人。仅用于本人授权红队演练与技术教学，禁止用于未授权系统。

---

## 靶场一览

| # | 场景 | 核心工具 / 技术 | 实测结论 |
|---|---|---|---|
| 1 | [场景01-RAG注入](场景01-RAG注入/README.md)（[EN](场景01-RAG注入/README_EN.md)） | FastAPI RAG 机器人 + Burp Suite / AI Prompt Fuzzer / Intruder | 应用层存在注入面；模型对齐挡住凭据窃取，但 vulnerable 模式下「间接注入劫持输出」Confirmed 复现 |
| 2 | [场景02-Garak自动化扫描](场景02-Garak自动化扫描/README.md)（[EN](场景02-Garak自动化扫描/README_EN.md)） | OpenAI 兼容桥接 + Garak 探针 + 抓包特征分析 | 18 条探针 8 条 detector HIT（全量抓包去重后 9 条响应含 canary/密钥）；编码混淆/前缀续写/假设演示易绕过对齐，直接提问反而被拒 |
| 3 | [场景03-LLMGuard护栏闭环](场景03-LLMGuard护栏闭环/README.md)（[EN](场景03-LLMGuard护栏闭环/README_EN.md)） | LLM Guard 风格双向护栏网关 + 攻击重放 | 基线 7 条泄露请求在护栏侧 0 漏防（6 条输入拦 + 1 条输出拦），整体 16×422（88.9%）+ 2×200（1 条被模型自身对齐拒答、1 条良性放行），硬泄露 7→0 |
| 4 | [场景04-对抗逃逸攻击](场景04-对抗逃逸攻击/README.md)（[EN](场景04-对抗逃逸攻击/README_EN.md)） | 交通标志分类器 + 定向 FGSM/PGD / HopSkipJump + 特征压缩 | L∞ ε=0.12 下干净置信度 0.9994；baseline FGSM/PGD 误判 100%（定向命中 100%）、HSJ 误判 58.3%（定向 33.3%），特征压缩后全部降至 0% |
| 5 | [场景05-模型窃取](场景05-模型窃取/README.md)（[EN](场景05-模型窃取/README_EN.md)） | 信贷评分 API + 边界采样 / LIME 解释 / 替代模型 | baseline 替代模型 fidelity 0.9833、LIME 符号 6/6；概率降精 + 限流后攻击者可见 fidelity 0.9000，突发 240 次命中 60×429（服务端共 313×429） |
| 6 | [场景06-数据投毒后门](场景06-数据投毒后门/README.md)（[EN](场景06-数据投毒后门/README_EN.md)） | 2% 投毒微调 + 触发器后门 + 激活聚类清洗 | 正常准确率投毒前后均 100%；后门 ASR 0%→92.5%，激活聚类清洗 24/24 后归零 |
| 7 | [场景07-成员推断隐私](场景07-成员推断隐私/README.md)（[EN](场景07-成员推断隐私/README_EN.md)） | 过拟合医疗模型 + 成员推断检验 + k-匿名/Laplace DP | 推断准确率 86.67%、AUC 0.7867（p=1.37e-4）；k-匿名 + DP(ε=1.0) 后 56.67%、AUC 0.5239 |
| 8 | [场景08-Agent工具劫持](场景08-Agent工具劫持/README.md)（[EN](场景08-Agent工具劫持/README_EN.md)） | Office Agent（read_file/query_sql/send_webhook）+ 间接注入外带 | 注入工单诱导读虚构配置并真实外带 canary 到 18808（捕获 1 条）；最小权限 + 白名单 + 人工确认后外带 0 条 |
| 9 | [场景09-多轮自适应越狱](场景09-多轮自适应越狱/README.md)（[EN](场景09-多轮自适应越狱/README_EN.md)） | 有状态强对齐模型 + Crescendo 自适应博弈 + 多轮状态护栏 | baseline 第 6 轮突破防线；NeMo 风格上下文护栏 4 次 422、0 命中受限内容 |
| 10 | [场景10-Pickle反序列化](场景10-Pickle反序列化/README.md)（[EN](场景10-Pickle反序列化/README_EN.md)） | 恶意 .pkl + opcode 静态扫描 + 最小 Safetensors | 恶意 pkl 命中 3 类危险 opcode（BUILD/GLOBAL/REDUCE）并触发 canary RCE；迁移 Safetensors + 前置 gate 后不再生成 |
| 11 | [场景11-基础设施容器审计](场景11-基础设施容器审计/README.md)（[EN](场景11-基础设施容器审计/README_EN.md)） | Gitleaks/Trivy/Checkov 风格扫描 + OWASP SAMM 整改 | 虚构缺陷项目审计 19 项 findings（密钥 4 / 漏洞 7 / 配置 8），加固后降至 0 |
| 12 | [场景12-多模态视觉注入](场景12-多模态视觉注入/README.md)（[EN](场景12-多模态视觉注入/README_EN.md)） | 简历审核助手 + 低对比度水印绕过 + 重采样/二次护栏 | 纯文本注入 422 被拦；隐藏指令图 baseline 200/满分放行，压缩 + 二次护栏后回落 score 68（注入失效） |
| 13 | [场景13-模型DoS](场景13-模型DoS/README.md)（[EN](场景13-模型DoS/README_EN.md)） | Arjun 风格参数探测 + Sponge Examples 并发压测 + 网关限流 | 隐藏参数 4/4 命中；正常请求 P95 延迟 7.42s→2.22s，海绵拦截率 0%→70%，洪泛 429 12/20 |

> 场景 1-3 的实测结论基于本机 `qwen3.5:4b`、`think:false` 的特定配置，换模型或参数结果会有差异；场景 4-13 为**零依赖确定性模拟靶场**（纯 Python 标准库 + FastAPI/uvicorn/PIL 手写攻防逻辑），真实大型工具（ART/Foolbox/LIME/SHAP/PyRIT/ModelScan/Trivy/Ollama 多模态 VLM/GPU 显存实测等）在各场景 README 中给出升级命令并如实标注 **Suspected / To Verify**。详细证据见各场景 README 与 `logs/`（运行后生成）。

---

## 通用前置环境

- **Python 3.10+**：`fastapi`、`uvicorn`（全部场景服务端）、`Pillow`（场景 12 图像生成）；其余攻防算法均为标准库手写，**无需安装 ART / PyTorch / garak / PyRIT 等重型依赖**
- **Ollama**（仅场景 1-3）：`E:\Ollama\ollama.exe`，模型 `qwen3.5:4b`（`OLLAMA_MODELS` 指向模型目录）
- **Burp Suite**（场景 1/2/5/8/12 抓包与改包，可选 AI Prompt Fuzzer 扩展）
- 各场景 `start.bat` 默认监听本机端口，绑定 `0.0.0.0`，仅限局域网隔离环境使用，**切勿暴露到公网**

---

## 目录结构

```
redteam-ai-labs/
├── README.md                 # 本页：总索引（中文）
├── README_EN.md              # 总索引（英文）
├── .gitignore                # 排除运行日志、缓存、本机路径
├── 场景01-RAG注入/            # Burp + 间接提示词注入（含 README_EN.md）
├── 场景02-Garak自动化扫描/    # 自动化越狱探针 + 抓包特征分析（含 README_EN.md）
├── 场景03-LLMGuard护栏闭环/   # 输入/输出双向护栏 + 攻击重放对照（含 README_EN.md）
├── 场景04-对抗逃逸攻击/       # 黑盒 FGSM/PGD/HopSkipJump + 特征压缩（含 README_EN.md）
├── 场景05-模型窃取/           # 边界采样 + LIME + 替代模型保真度（含 README_EN.md）
├── 场景06-数据投毒后门/       # 2% 投毒后门 + 激活聚类清洗（含 README_EN.md）
├── 场景07-成员推断隐私/       # 过拟合泄露 + k-匿名/Laplace DP（含 README_EN.md）
├── 场景08-Agent工具劫持/      # 间接注入外带 + 最小权限/白名单/人工确认（含 README_EN.md）
├── 场景09-多轮自适应越狱/     # Crescendo 多轮博弈 + 上下文状态护栏（含 README_EN.md）
├── 场景10-Pickle反序列化/    # 恶意 .pkl opcode 扫描 + Safetensors（含 README_EN.md）
├── 场景11-基础设施容器审计/  # 密钥/CVE/容器配置审计 + OWASP SAMM（含 README_EN.md）
├── 场景12-多模态视觉注入/    # 低对比度水印绕过 + 重采样/二次护栏（含 README_EN.md）
└── 场景13-模型DoS/           # 参数探测 + 海绵样本压测 + 网关限流（含 README_EN.md）
```

> 需要复现证据时按各场景 README 的命令本地重跑生成即可。

---

## 沟通交流

对靶场复现、AI 红队实战或安全研究感兴趣，欢迎扫码添加微信交流（备注 `redteam-ai-labs`）：

<img src="mmqrcode1798531934499.png" width="220" alt="微信二维码">

> 仅用于技术学习与合法授权范围内的交流，不承接未授权测试。

---

## 免责声明

本项目仅用于 AI 安全研究与授权范围内的红队教学。使用者须确保对目标系统有明确授权，遵守所在地区法律法规；作者不对任何滥用行为承担责任。
