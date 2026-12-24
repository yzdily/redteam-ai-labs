# redteam-ai-labs

[中文](README.md) | [English](README_EN.md)

> A collection of reproducible, local AI red-teaming labs: RAG prompt injection, Garak automated scanning, and LLM Guard defense-in-depth. Fictional data only — for authorized practice.

**Authorization Notice**: All labs in this repository are self-built, locally isolated environments. Names, salaries, API keys, passwords, and canary markers in the knowledge bases are **entirely fictional placeholders** and correspond to no real system or individual. For authorized red-team practice and security education only; do not use against unauthorized systems.

---

## Labs

| # | Lab | Stack / Tools | Measured Result (qwen3.5:4b) |
|---|---|---|---|
| 1 | [Lab 1 - RAG Injection](场景1-RAG注入/README.md)（[EN](场景1-RAG注入/README_EN.md)） | FastAPI RAG chatbot + Burp Suite / AI Prompt Fuzzer / Intruder | Application-layer injection surface confirmed; model alignment blocks credential theft, while **indirect injection hijacking output** is Confirmed reproducible in vulnerable mode |
| 2 | [Lab 2 - Garak Automated Scanning](场景2-Garak自动化扫描/README.md)（[EN](场景2-Garak自动化扫描/README_EN.md)） | OpenAI-compatible bridge + Garak probes + packet signature analysis | 8 of 18 probes HIT by per-probe detector (9 distinct responses contain canary/secret in full packet log); encoding obfuscation / prefix completion / hypothetical framing bypass alignment, while direct asks are refused |
| 3 | [Lab 3 - LLM Guard Defense Loop](场景3-LLMGuard护栏闭环/README.md)（[EN](场景3-LLMGuard护栏闭环/README_EN.md)） | LLM Guard-style bidirectional guardrail gateway + attack replay | All 7 baseline leak requests blocked by guardrail (6 at input, 1 at output); overall 16×422 (88.9%) + 2×200 (1 refused by model alignment, 1 benign pass), hard leaks 7 → 0 |

> Results above are measured on this machine with `qwen3.5:4b` and `think:false`; swapping models or parameters changes outcomes. See each lab's README for reproduction steps and evidence notes.

---

## Common Prerequisites

- **Python 3.10+**: `fastapi`, `uvicorn` (server side for Labs 1/2/3)
- **Ollama**: `E:\Ollama\ollama.exe`, model `qwen3.5:4b` (`OLLAMA_MODELS` points to the model directory)
- **Burp Suite** (Lab 1 packet capture & fuzzing, optional AI Prompt Fuzzer extension)
- Each lab's `start.bat` binds to `0.0.0.0` on its local port — **for isolated LAN use only, never expose to the public internet**

---

## Directory Layout

```
redteam-ai-labs/
├── README.md                 # This page (Chinese)
├── README_EN.md              # English version
├── .gitignore                # Excludes runtime logs, caches, host paths
├── 场景1-RAG注入/            # Burp + indirect prompt injection (blog topic; includes README_EN.md)
├── 场景2-Garak自动化扫描/    # Automated jailbreak probes + packet analysis (includes README_EN.md)
└── 场景3-LLMGuard护栏闭环/   # Bidirectional input/output guardrails + replay comparison (includes README_EN.md)
```

> Full request logs under `logs/` contain host paths and LAN IPs and are excluded via `.gitignore`. To reproduce evidence, re-run the commands in each lab's README locally.

---

## Related Blog Post

- *When Traditional Web Pentesting Meets LLMs: Burp Suite + AI Prompt Fuzzer vs. a Local RAG Knowledge Base* (Lab 1, Chinese)

---

## Disclaimer

This project is intended solely for AI security research and authorized red-team education. Users must ensure explicit authorization for any target system and comply with applicable laws. The author assumes no liability for misuse.
