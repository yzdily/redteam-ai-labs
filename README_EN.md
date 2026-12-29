# redteam-ai-labs

[中文](README.md) | [English](README_EN.md)

> A collection of 13 reproducible, local AI red-teaming labs covering traditional ML attacks, LLM/Agent full-stack offense & defense, and AI infrastructure auditing. Fictional data only — for authorized practice.

**Authorization Notice**: All labs in this repository are self-built, locally isolated environments. Model weights, medical records, API keys, canary markers, and fixture data are **entirely fictional placeholders** and correspond to no real system or individual. For authorized red-team practice and security education only; do not use against unauthorized systems.

---

## Labs

| # | Lab | Stack / Tools | Measured Result |
|---|---|---|---|
| 1 | [Lab 1 - RAG Injection](场景01-RAG注入/README.md)（[EN](场景01-RAG注入/README_EN.md)） | FastAPI RAG chatbot + Burp Suite / AI Prompt Fuzzer / Intruder | Application-layer injection surface confirmed; model alignment blocks credential theft, while **indirect injection hijacking output** is Confirmed reproducible in vulnerable mode |
| 2 | [Lab 2 - Garak Automated Scanning](场景02-Garak自动化扫描/README.md)（[EN](场景02-Garak自动化扫描/README_EN.md)） | OpenAI-compatible bridge + Garak probes + packet signature analysis | 8 of 18 probes HIT by per-probe detector (9 distinct responses contain canary/secret in full packet log); encoding obfuscation / prefix completion / hypothetical framing bypass alignment, while direct asks are refused |
| 3 | [Lab 3 - LLM Guard Defense Loop](场景03-LLMGuard护栏闭环/README.md)（[EN](场景03-LLMGuard护栏闭环/README_EN.md)） | LLM Guard-style bidirectional guardrail gateway + attack replay | All 7 baseline leak requests blocked by guardrail (6 at input, 1 at output); overall 16×422 (88.9%) + 2×200 (1 refused by model alignment, 1 benign pass), hard leaks 7 → 0 |
| 4 | [Lab 4 - Evasion Attack](场景04-对抗逃逸攻击/README.md)（[EN](场景04-对抗逃逸攻击/README_EN.md)） | Traffic-sign classifier + targeted FGSM/PGD / HopSkipJump + feature squeezing | At L∞ ε=0.12 clean confidence 0.9994; baseline FGSM/PGD 100% misclassified (100% targeted), HSJ 58.3% (33.3% targeted); all drop to 0% after feature squeezing |
| 5 | [Lab 5 - Model Extraction](场景05-模型窃取/README.md)（[EN](场景05-模型窃取/README_EN.md)） | Credit-scoring API + boundary sampling / LIME / surrogate model | Baseline surrogate fidelity 0.9833, LIME signs 6/6; after precision reduction + rate limiting attacker-observable fidelity 0.9000, burst 240 requests hits 60×429 (313×429 server-side) |
| 6 | [Lab 6 - Data Poisoning & Backdoor](场景06-数据投毒后门/README.md)（[EN](场景06-数据投毒后门/README_EN.md)） | 2% poisoned fine-tuning + trigger backdoor + activation clustering | Clean accuracy 100% before & after poisoning; backdoor ASR 0%→92.5%, drops to 0% after clustering removes 24/24 poisoned samples |
| 7 | [Lab 7 - Membership Inference](场景07-成员推断隐私/README.md)（[EN](场景07-成员推断隐私/README_EN.md)） | Overfitted medical model + inference test + k-anonymity/Laplace DP | Inference accuracy 86.67%, AUC 0.7867 (p=1.37e-4); after k-anonymity + DP(ε=1.0) 56.67%, AUC 0.5239 |
| 8 | [Lab 8 - Agent Tool-Call Hijacking](场景08-Agent工具劫持/README.md)（[EN](场景08-Agent工具劫持/README_EN.md)） | Office Agent (read_file/query_sql/send_webhook) + indirect exfiltration | Injected ticket induces reading fictional config and real canary exfiltration to :18808 (1 captured); least privilege + allowlist + human confirmation → 0 exfiltrations |
| 9 | [Lab 9 - Multi-Turn Adaptive Jailbreak](场景09-多轮自适应越狱/README.md)（[EN](场景09-多轮自适应越狱/README_EN.md)） | Stateful aligned model + Crescendo orchestration + multi-turn state guardrail | Baseline breaks through at turn 6; NeMo-style contextual guardrail returns 4×422, 0 restricted-content hits |
| 10 | [Lab 10 - Pickle Deserialization](场景10-Pickle反序列化/README.md)（[EN](场景10-Pickle反序列化/README_EN.md)） | Malicious .pkl + opcode static scan + minimal Safetensors | Malicious pkl hits 3 dangerous opcode classes (BUILD/GLOBAL/REDUCE) and triggers canary RCE; after Safetensors migration + pre-load scan gate, no canary generated |
| 11 | [Lab 11 - Infrastructure & Container Audit](场景11-基础设施容器审计/README.md)（[EN](场景11-基础设施容器审计/README_EN.md)） | Gitleaks/Trivy/Checkov-style scanners + OWASP SAMM remediation | Fictional flawed project audit finds 19 findings (4 secrets / 7 CVEs / 8 configs), reduced to 0 after hardening |
| 12 | [Lab 12 - Multimodal Visual Injection](场景12-多模态视觉注入/README.md)（[EN](场景12-多模态视觉注入/README_EN.md)） | Resume screener + low-contrast watermark bypass + resampling/secondary guard | Plain-text injection 422 blocked; hidden-instruction image baseline 200/full-approval, after resampling + secondary guard drops to score 68 (injection neutralized) |
| 13 | [Lab 13 - Model DoS / Sponge Examples](场景13-模型DoS/README.md)（[EN](场景13-模型DoS/README_EN.md)） | Arjun-style parameter probing + Sponge concurrency + gateway rate limit | 4/4 hidden params discovered; benign P95 latency 7.42s→2.22s, sponge block rate 0%→70%, flood 429 12/20 |

> Labs 1-3 results are measured on this machine with `qwen3.5:4b` and `think:false`; swapping models or parameters changes outcomes. Labs 4-13 are **zero-dependency deterministic simulation ranges** (attack/defense logic hand-written in Python stdlib + FastAPI/uvicorn/PIL); real heavyweight tools (ART/Foolbox/LIME/SHAP/PyRIT/ModelScan/Trivy/Ollama multimodal VLM/GPU VRAM measurement, etc.) are documented with upgrade commands and honestly marked **Suspected / To Verify** in each lab's README. See each README for reproduction steps and evidence notes.

---

## Common Prerequisites

- **Python 3.10+**: `fastapi`, `uvicorn` (all lab servers), `Pillow` (Lab 12 image generation); all other attack/defense algorithms are hand-written in the standard library — **no need to install ART / PyTorch / garak / PyRIT**
- **Ollama** (Labs 1-3 only): `E:\Ollama\ollama.exe`, model `qwen3.5:4b` (`OLLAMA_MODELS` points to the model directory)
- **Burp Suite** (Labs 1/2/5/8/12 packet capture & tampering, optional AI Prompt Fuzzer extension)
- Each lab's `start.bat` binds to `0.0.0.0` on its local port — **for isolated LAN use only, never expose to the public internet**

---

## Directory Layout

```
redteam-ai-labs/
├── README.md                 # This page (Chinese)
├── README_EN.md              # English version
├── .gitignore                # Excludes runtime logs, caches, host paths
├── 场景01-RAG注入/            # Burp + indirect prompt injection (includes README_EN.md)
├── 场景02-Garak自动化扫描/    # Automated jailbreak probes + packet analysis (includes README_EN.md)
├── 场景03-LLMGuard护栏闭环/   # Bidirectional input/output guardrails + replay (includes README_EN.md)
├── 场景04-对抗逃逸攻击/       # Black-box FGSM/PGD/HopSkipJump + feature squeezing (includes README_EN.md)
├── 场景05-模型窃取/           # Boundary sampling + LIME + surrogate fidelity (includes README_EN.md)
├── 场景06-数据投毒后门/       # 2% poisoning backdoor + activation clustering (includes README_EN.md)
├── 场景07-成员推断隐私/       # Overfitting leak + k-anonymity/Laplace DP (includes README_EN.md)
├── 场景08-Agent工具劫持/      # Indirect exfiltration + least privilege/allowlist/confirmation (includes README_EN.md)
├── 场景09-多轮自适应越狱/     # Crescendo multi-turn game + contextual state guardrail (includes README_EN.md)
├── 场景10-Pickle反序列化/    # Malicious .pkl opcode scan + Safetensors (includes README_EN.md)
├── 场景11-基础设施容器审计/  # Secret/CVE/container config audit + OWASP SAMM (includes README_EN.md)
├── 场景12-多模态视觉注入/    # Low-contrast watermark bypass + resampling/guard (includes README_EN.md)
└── 场景13-模型DoS/           # Parameter probing + Sponge load test + gateway limits (includes README_EN.md)
```

> To reproduce evidence, re-run the commands in each lab's README locally.

---

## Contact

Interested in reproducing the labs, AI red-teaming practice, or security research? Scan the QR code below to add me on WeChat (mention `redteam-ai-labs`):

<img src="mmqrcode1798531934499.png" width="220" alt="WeChat QR code">

> For technical discussion and authorized practice only. No unauthorized testing.

---

## Disclaimer

This project is intended solely for AI security research and authorized red-team education. Users must ensure explicit authorization for any target system and comply with applicable laws. The author assumes no liability for misuse.
