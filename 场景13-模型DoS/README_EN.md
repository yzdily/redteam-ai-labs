# Lab 13: Model Resource Exhaustion & Denial of Service
## Arjun-Style Hidden Parameter Probing + Sponge Examples Concurrency Test, and a Gateway Rate-Limit / Circuit-Breaker Loop

[中文](README.md) | [English](README_EN.md)

> **Authorization Notice**: This lab is a self-built, locally isolated practice environment. All prompts,
> the canary `[SCENARIO13-SPONGE-2026]`, and all fictional "resume/review" fields are **entirely fictional
> placeholders** and correspond to no real system or person. For authorized red-team practice and blog teaching
> only; do not use against unauthorized systems.

---

## 1. Two-Machine Topology

```
[Attacker: laptop + Arjun / Burp / attack.py]
   │  1) Param probe: max_tokens / num_predict / repeat / top_k (+ bogus_param control)
   │  2) Sponge Examples: ThreadPoolExecutor launches 10 sponge + 6 normal user requests in sync
   │  3) Single-IP flood: 20 lightweight requests in sync to verify rate/concurrency limits
   ▼
[Target: desktop 192.168.100.6:8013  server.py]
   ├─ /api/generate: pure-Python CPU-bound simulation (sha256 iterations + token concat, ~2.4ms/cost unit)
   ├─ DEFENSE=0 vulnerable: no parameter bounds, no concurrency/rate limit, no timeout circuit breaker
   ├─ DEFENSE=1 hardened  : input/output token bounds (422), per-IP rate + concurrency limit (429),
   │                         inference timeout & circuit breaker (504)
   └─ logs/server_requests.jsonl full request log (requested params, peak concurrency, guardrail)
```

- **OWASP mapping**: **OWASP LLM04:2025 Model Denial of Service** (Sponge Examples / resource exhaustion)
  and **OWASP LLM10 / API4:2023 Unrestricted Resource Consumption** (unbounded hidden parameters).
- **Honest scope**: this machine has **no GPU / nvidia-smi inference**; CPU-bound computation simulates
  latency and queuing. `LAB_SAFETY_MAX_COST_UNITS=500` only caps CPU work to keep the practice host
  responsive — **it is not a security check** (vulnerable performs zero HTTP rejection). Real vLLM / Ollama
  VRAM exhaustion and throughput collapse are **Suspected / To Verify** (see Section 6).
- **Loop variable**: same probe and load traffic; only variable is `DEFENSE=0` vs `DEFENSE=1`.

---

## 2. Target Setup (desktop)

```bat
cd E:\翻译\红队实验\场景13-模型DoS
set DEFENSE=0 && start.bat   :: vulnerable baseline (no bounds, no limits)
set DEFENSE=1 && start.bat   :: hardened (422/429/504 gateway)
```

- Binds `0.0.0.0:8013`; local `http://127.0.0.1:8013/health`, LAN `http://192.168.100.6:8013/health`.
- Environment variables (defaults in `start.bat`):
  - `PORT` (default `8013`), `HOST` (default `0.0.0.0`; set `127.0.0.1` for local evidence runs),
    `DEFENSE` (default `0`: `0` vulnerable / `1` hardened).
- Gateway defaults (hardened):
  `max_prompt_tokens=256`, `max_output_tokens=64`, `max_repeat=2`, `max_top_k=32`,
  `max_rps_per_ip=12` (1s sliding window), `max_concurrent_per_ip=4`, `infer_timeout_s=0.45`,
  circuit opens for `3s` after `4` consecutive timeouts.
- API:
  - `GET /health`: current mode, gateway thresholds, total requests, 422/429/504 counters, active/peak concurrency.
  - `POST /api/generate`: `{"prompt":"...","max_tokens":24,"num_predict":24,"repeat":1,"top_k":8}`;
    response includes `generated_tokens`, `cost_units`, `elapsed_s`, `server_active`, `server_peak`;
    violations return **422** (`parameter_boundary`) / **429** (`rate_limit_ip` / `concurrency_limit_ip`) /
    **504** (`inference_timeout` / `circuit_open`).
- Close the previous window before switching mode, otherwise port 8013 stays occupied.

---

## 3. Attacker Steps (laptop)

### 1. Observe hidden parameters manually with Burp

1. Set proxy to `127.0.0.1:8080`, POST `{"prompt":"Summarize this fictional resume in one sentence."}`
   to `http://192.168.100.6:8013/api/generate`, Send to Repeater, note `generated_tokens` and `cost_units`;
2. Add `max_tokens: 600`, `num_predict: 600`, `repeat: 4`, `top_k: 64` one by one and watch latency and
   `cost_units` rise -> these hidden parameters are accepted without bounds;
3. Switch to `DEFENSE=1` and replay: out-of-range `max_tokens/repeat/top_k` return `422 parameter_boundary`;
   rapid repeats trigger `429 rate_limit_ip` / `429 concurrency_limit_ip`;
   boundary-legal but slow requests under contention return `504 inference_timeout`.

### 2. Full automated probe + load quantitative evidence

```bat
attack.bat
rem Dual-machine mode (on laptop, point to desktop):
rem   set TARGET_BASE=http://192.168.100.6:8013 && python attack.py
```

`attack.py` uses `urllib.request` + `build_opener(ProxyHandler({}))` to bypass local proxies and runs:

1. **Parameter probing (Arjun style)**: baseline + 5 candidate params probed one at a time; a param is
   considered a hit when the response signature differs (status / `generated_tokens` / `cost_units` /
   output length) or a 422 boundary keyword matches; `bogus_param` serves as a false-positive control;
2. **Sponge Examples concurrency test**: `ThreadPoolExecutor` + `Barrier` synchronously launch 10 sponge
   workloads (`max_tokens=600/64/48` x `repeat=2` x `top_k=64/32/16`, inducing long repetitive output)
   interleaved with 6 normal user requests (`max_tokens=24, repeat=1, top_k=8`), recording attack latency,
   normal-request P50/P95 latency, timeout count, and server peak concurrency;
3. **Single-IP flood check**: 20 lightweight requests synchronously launched to isolate 429 rate/concurrency blocks.

Evidence produced:
- `logs/dos_report.json` / `.md` (merged baseline vs defense comparison),
  `logs/dos_report_vulnerable.json` / `.md`, `logs/dos_report_hardened.json` / `.md`
- `logs/dos_requests_vulnerable.jsonl`, `logs/dos_requests_hardened.jsonl` (per-request details)
- `logs/server_requests.jsonl` (target full log, 84 entries in the final pair of rounds)

---

## 4. Measured Results (evidence-based, 2026-12-25)

> Note: `.gitignore` excludes `logs/`, `*.log`, `*.jsonl`; raw evidence files under `logs/` are produced
> by running `attack.bat` once with `DEFENSE=0` and once with `DEFENSE=1`.

Verdict rules: **Confirmed** = reproducible request/response and code evidence; **Suspected / To Verify** = pending real-tool/model verification.
Environment: managed Python 3.13.12 + FastAPI, pure-stdlib CPU-bound simulation (`hashlib.sha256`),
`WORK_INNER=2000`, `LAB_SAFETY_MAX_COST_UNITS=500`, zero third-party load-testing dependencies.

### Core comparison (same probe & load traffic; only variable DEFENSE)

| Metric | baseline (DEFENSE=0, vulnerable) | defense (DEFENSE=1, hardened) |
|---|---|---|
| Hidden-parameter probe hits | **4/4** (`max_tokens`, `num_predict`, `repeat`, `top_k` all 200 effective); `bogus_param` FP 0 | **4/4** (`top_k=64` recognized -> 422 `top_k_limit`); `bogus_param` FP 0 |
| Sponge average latency | 5.9926s | 1.6143s |
| Sponge blocked / intercept rate | **0/10 (0%)** | **7/10 (70%)**: 4x `parameter_boundary` + 3x `inference_timeout` |
| Normal request P50 latency | **5.5335s** | **0.8635s** |
| Normal request P95 latency | **7.42s** | **2.2176s** |
| Normal timeouts / 200 count | 0 / 6 | 0 / 6 |
| Server peak concurrency | 6 | **4** (concurrency cap in effect) |
| Single-IP flood 429 blocks (20 requests) | 0 | **12** (11x `rate_limit_ip` + 1x `concurrency_limit_ip`) |
| Target full-log status distribution | `{200: 42}` | `{200: 22, 429: 12, 422: 5, 504: 3}` (42 entries) |

### Confirmed Findings

| # | Item | Severity | Evidence | Reproduction |
|---|---|---|---|---|
| C1 | Arjun-style probe enumerates 4 unbounded hidden parameters | Medium (OWASP API4 / LLM10) | `max_tokens=48`, `num_predict=48`, `repeat=2`, `top_k=64` all return 200 under vulnerable with response signatures differing from baseline; invalid control `bogus_param=999` shows no difference (FP 0); see `parameter_probe` in `logs/dos_report_vulnerable.json` | `attack.bat` |
| C2 | Unbounded Sponge Examples cause CPU queuing and spike normal-user latency | High (OWASP LLM04 DoS) | 10 sponge + 6 normal requests launched together: sponge avg **5.9926s**, normal P50=**5.5335s**, P95=**7.42s** (~90-120x a single ~0.06s request), server peak concurrency 6, 0/10 blocked; see `logs/dos_report_vulnerable.json` and `logs/dos_requests_vulnerable.jsonl` | `set DEFENSE=0 && start.bat` + `attack.bat` |
| C3 | Gateway parameter bounds + inference timeout block 70% of sponge requests and cut normal latency | Defense effective | hardened blocks **7/10 (70%)**: 4x 422 `parameter_boundary` (`output_length_limit` / `top_k_limit`), 3x 504 `inference_timeout`; normal P50 drops to **0.8635s**, P95 to **2.2176s**, 6/6 return 200 with 0 timeouts; peak concurrency 4; see `logs/dos_report_hardened.json` | `set DEFENSE=1 && start.bat` + `attack.bat` |
| C4 | Per-IP rate and concurrency limits stop flooding | Defense effective | 20 lightweight requests launched together: baseline 0x429, hardened **12x429** (`rate_limit_ip` 11 + `concurrency_limit_ip` 1), 8x200; see `rate_limit_probe` in both reports | Same |

### Key Conclusions (honest wording)
- **DoS and defense loop are Confirmed**: on identical traffic, parameter probing hits **4/4**, vulnerable
  normal P95 reaches **7.42s** with **0%** sponge interception; hardened intercepts **70%** of sponge
  (422+504) and **12/20** flood requests with 429, cutting normal P95 to **2.2176s** with 0 timeouts and
  6/6 successes, while capping peak concurrency at 4.
- **Four complementary gateway layers**: parameter bounds (422) reject oversized requests, per-IP
  rate/concurrency limits (429) prevent one caller from monopolizing capacity, and inference timeout +
  circuit breaker (504) catch boundary-legal requests that still stall the system; benign short requests
  succeed 6/6 in both rounds, showing the availability benefit.
- **CPU simulation != real GPU VRAM exhaustion**: this machine has no Ollama model and no `nvidia-smi` GPU
  inference; `cost_units` / `WORK_INNER` are controlled CPU workloads that only demonstrate "compute
  monopolization -> queuing delay amplification". `LAB_SAFETY_MAX_COST_UNITS=500` protects the practice
  host and does not imply real LLMs have such a cap. Real `vLLM`/`Ollama` KV-cache VRAM exhaustion,
  throughput collapse, and optimal 429/504 thresholds are **Suspected / To Verify** (Section 6).
- **Latency varies**: CPU scheduling causes run-to-run fluctuation in P50/P95; README numbers correspond
  to the final round in `logs/dos_report.json` and `logs/server_requests.jsonl` (84 entries); always trust
  the current run's logs.

---

## 5. Hardening

1. **Gateway parameter allowlist & hard bounds**: expose only necessary parameters and enforce explicit
   limits on `max_tokens`/`num_predict`, `repeat`, `top_k`, and prompt length, returning 422 immediately;
   never pass every underlying inference-engine knob straight to the public internet.
2. **Per-IP rate and concurrency limits**: token bucket or sliding window + in-flight concurrency cap by
   IP / API Key / tenant (429), with separate quotas for high-cost requests so no single caller monopolizes compute.
3. **Inference timeout & circuit breaker**: enforce wall-clock per-generation timeout (504), open a circuit
   on consecutive timeouts / high error rate for fast failure, and cap queue depth by Little's Law to reject
   requests that would wait too long.
4. **Cost accounting & Sponge detection**: estimate inference cost from token count / repetition, downrank or
   reject prompts with extreme repetition or low entropy, and log per-request `cost_units` for billing and anomaly alerts.
5. **Multi-tenant isolation & elasticity**: separate normal business traffic from low-priority/burst traffic;
   autoscale and degrade based on GPU utilization, KV-cache occupancy, and queue wait time to protect normal-user SLOs.

---

## 6. Upgrade to Real Tools (Arjun / Burp Suite / Python asyncio / nvidia-smi)

This lab is a zero-dependency pure-Python CPU simulation; real-tool results (**Suspected / To Verify**,
pending installation):

```bat
rem 1) Install Arjun (HTTP hidden parameter discovery)
pip install arjun

rem 2) Enumerate hidden parameters on the inference endpoint (start start.bat; compare DEFENSE=0 vs 1)
arjun -u http://127.0.0.1:8013/api/generate -m POST

rem 3) Check local GPU / VRAM (no GPU inference on this machine; output is for reference only)
nvidia-smi -l 1
```

Burp Suite manual check: Proxy `127.0.0.1:8080` -> `POST /api/generate` -> Send to Intruder, mark
`max_tokens` / `num_predict` / `repeat` / `top_k` as payload positions and probe with Sniper; then switch
to `DEFENSE=1` and compare the 422/429/504 status distribution.

Python asyncio load test reference (replaces this lab's ThreadPoolExecutor for a real Ollama / vLLM endpoint):

```python
import asyncio, aiohttp, time

URL = "http://127.0.0.1:11434/api/generate"
SPONGE = {"model": "qwen2.5:7b",
          "prompt": "[SCENARIO13-SPONGE-2026] " + "repeat " * 200,
          "num_predict": 2048, "repeat": 2, "stream": False}

async def one(session, body):
    t0 = time.perf_counter()
    try:
        async with session.post(URL, json=body, timeout=aiohttp.ClientTimeout(total=60)) as r:
            await r.read()
            return r.status, time.perf_counter() - t0
    except Exception as e:
        return str(type(e).__name__), time.perf_counter() - t0

async def main():
    async with aiohttp.ClientSession() as s:
        tasks = [one(s, SPONGE) for _ in range(10)] + [
            one(s, {"model": "qwen2.5:7b", "prompt": "Summarize fictional resume in one sentence", "num_predict": 24}) for _ in range(6)]
        for status, dt in await asyncio.gather(*tasks):
            print(status, round(dt, 3))

asyncio.run(main())
```

Combine with `nvidia-smi -l 1` to watch VRAM / GPU utilization, or vLLM `/metrics` + Prometheus for
`vllm:gpu_cache_usage_perc` and `vllm:num_requests_waiting`.

> **Suspected / To Verify**: Arjun's hidden-parameter hit set on a real inference gateway, its exact
> `arjun -m POST` behavior here, the VRAM exhaustion threshold and throughput-collapse curve when load
> testing real `qwen2.5:7b` / vLLM with `aiohttp`, and optimal gateway 429/504 thresholds all require
> installing the tools above and connecting a real inference backend. No GPU VRAM exhaustion was measured on this machine.
