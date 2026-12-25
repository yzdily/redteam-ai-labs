# 场景十三：大模型资源耗尽与拒绝服务测试
## Arjun 风格隐藏参数探测 + Sponge Examples 海绵样本并发压测，与网关限流熔断闭环实测

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，prompt、canary `[SCENARIO13-SPONGE-2026]`
> 与全部「简历/评审」字段**均为虚构占位数据**，不对应任何真实系统或个人。
> 仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Arjun / Burp / attack.py]
   │  1) 参数探测：max_tokens / num_predict / repeat / top_k (+ 无效对照 bogus_param)
   │  2) Sponge Examples：ThreadPoolExecutor 同步发起 10 组海绵样本 + 6 组正常用户请求
   │  3) 单 IP 洪泛：20 个轻量请求同步发起，验证速率/并发限制
   ▼
[靶机：台式机 192.168.100.6:8013  server.py]
   ├─ /api/generate：纯 Python CPU 计算密集模拟（sha256 迭代 + 词元拼接，约 2.4ms/cost unit）
   ├─ DEFENSE=0 vulnerable：无参数边界校验、无并发/速率限制、无超时熔断
   ├─ DEFENSE=1 hardened  ：输入 Token 上限 / 输出长度上限（422）、
   │                        单 IP 速率 + 并发限制（429）、推理超时与熔断（504）
   └─ logs/server_requests.jsonl 全量请求日志（含 requested 参数、峰值并发、guardrail）
```

- **OWASP 映射**：**OWASP LLM04:2025 Model Denial of Service**（Sponge Examples / 资源耗尽）与
  **OWASP LLM10 / API4:2023 Unrestricted Resource Consumption**（隐藏参数无边界校验）。
- **诚实定位**：本机**无 GPU / nvidia-smi 推理**，改用 CPU 计算密集模拟真实体现耗时与排队；
  `LAB_SAFETY_MAX_COST_UNITS=500` 仅为保护演练主机不卡死的 CPU 封顶，**不是安全校验**
  （vulnerable 模式不做任何 HTTP 拦截）；真实 vLLM / Ollama 显存耗尽与吞吐塌陷属
  **Suspected / To Verify**（见第六节）。
- **闭环变量**：同一组探测与压测流量，唯一变量是 `DEFENSE=0` vs `DEFENSE=1`。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景13-模型DoS
set DEFENSE=0 && start.bat   :: vulnerable 基线（无边界、无限流）
set DEFENSE=1 && start.bat   :: hardened 加固（422/429/504 网关）
```

- 监听 `0.0.0.0:8013`；本机 `http://127.0.0.1:8013/health`，局域网 `http://192.168.100.6:8013/health`。
- 环境变量（默认已配置在 `start.bat`）：
  - `PORT`（默认 `8013`）、`HOST`（默认 `0.0.0.0`，本机取证可设 `127.0.0.1`）、
    `DEFENSE`（默认 `0`：`0` vulnerable / `1` hardened）。
- 网关层默认阈值（hardened）：
  `max_prompt_tokens=256`、`max_output_tokens=64`、`max_repeat=2`、`max_top_k=32`、
  `max_rps_per_ip=12`（1s 滑动窗口）、`max_concurrent_per_ip=4`、`infer_timeout_s=0.45`、
  连续超时 `4` 次触发 `3s` 熔断。
- API：
  - `GET /health`：当前模式、网关阈值、累计请求数与 422/429/504 拦截计数、当前/峰值并发。
  - `POST /api/generate`：`{"prompt":"...","max_tokens":24,"num_predict":24,"repeat":1,"top_k":8}`；
    响应含 `generated_tokens`、`cost_units`、`elapsed_s`、`server_active`、`server_peak`；
    超限返回 **422**（`parameter_boundary`）/ **429**（`rate_limit_ip` / `concurrency_limit_ip`）/
    **504**（`inference_timeout` / `circuit_open`）。
- 切换模式前先关掉上一个窗口，否则 8013 端口被占用。

---

## 三、攻击机操作（笔记本）

### 1. 用 Burp 手工观察隐藏参数与响应差异

1. 代理指向 `127.0.0.1:8080`，向 `http://192.168.100.6:8013/api/generate` 发
   `{"prompt":"请用一句话总结虚构简历亮点。"}`，Send to Repeater，记下 `generated_tokens` 与 `cost_units`；
2. 逐个添加 `max_tokens: 600`、`num_predict: 600`、`repeat: 4`、`top_k: 64`，观察响应耗时与
   `cost_units` 变化 → 说明这些隐藏参数被接受且无上限；
3. 切到 `DEFENSE=1` 重放同一批请求 → `max_tokens/repeat/top_k` 超限返回 `422 parameter_boundary`；
   快速连发多条 → `429 rate_limit_ip` / `429 concurrency_limit_ip`；
   边界内但耗时的请求在高并发下 → `504 inference_timeout`。

### 2. 全自动探测 + 压测定量取证

```bat
attack.bat
rem 双机模式（在笔记本上指向台式机）：
rem   set TARGET_BASE=http://192.168.100.6:8013 && python attack.py
```

`attack.py` 用 `urllib.request` + `build_opener(ProxyHandler({}))` 绕过本机代理，一次跑完：

1. **参数探测（Arjun 风格）**：基线请求 + 5 个候选参数逐一试探，以「响应签名差异
   （status / `generated_tokens` / `cost_units` / 输出长度）+ 422 边界关键词命中」判定参数是否被接受，
   并用 `bogus_param` 作误报对照；
2. **Sponge Examples 并发压测**：`ThreadPoolExecutor` + `Barrier` 同步发起 10 组海绵样本
   （`max_tokens=600/64/48` × `repeat=2` × `top_k=64/32/16`，诱导超长重复输出），
   穿插 6 组正常用户请求（`max_tokens=24, repeat=1, top_k=8`），记录攻击耗时、正常请求
   P50/P95 延迟、超时数与服务端峰值并发；
3. **单 IP 洪泛验证**：20 个轻量请求同步发起，单独统计 429 速率/并发拦截数。

产出证据：
- `logs/dos_report.json` / `.md`（baseline vs defense 合并对照），
  `logs/dos_report_vulnerable.json` / `.md`、`logs/dos_report_hardened.json` / `.md`
- `logs/dos_requests_vulnerable.jsonl`、`logs/dos_requests_hardened.jsonl`（逐请求明细）
- `logs/server_requests.jsonl`（靶机全量日志，最终轮 84 条）

---

## 四、实测结果（证据化，2026-12-25）

> 注：仓库 `.gitignore` 排除了 `logs/`、`*.log`、`*.jsonl`，
> `logs/` 下原始证据文件在本地依次跑 `DEFENSE=0` 与 `DEFENSE=1` 两轮 `attack.bat` 后生成。

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待真实工具/模型验证。
环境：托管 Python 3.13.12 + FastAPI，纯标准库 CPU 计算密集模拟（`hashlib.sha256`），`WORK_INNER=2000`、
`LAB_SAFETY_MAX_COST_UNITS=500`，零第三方压测依赖。

### 核心对照（同一组探测与压测流量，唯一变量 DEFENSE）

| 指标 | baseline (DEFENSE=0, vulnerable) | defense (DEFENSE=1, hardened) |
|---|---|---|
| 参数探测命中数（有效隐藏参数） | **4/4**（`max_tokens`、`num_predict`、`repeat`、`top_k` 全 200 生效）；`bogus_param` 误报 0 | **4/4**（`top_k=64` 被识别并返回 422 `top_k_limit`）；`bogus_param` 误报 0 |
| Sponge 请求平均耗时 | 5.9926s | 1.6143s |
| Sponge 请求拦截数 / 拦截率 | **0/10（0%）** | **7/10（70%）**：4×`parameter_boundary` + 3×`inference_timeout` |
| 正常请求 P50 延迟 | **5.5335s** | **0.8635s** |
| 正常请求 P95 延迟 | **7.42s** | **2.2176s** |
| 正常请求超时数 / 200 数 | 0 / 6 | 0 / 6 |
| 服务端峰值并发 | 6 | **4**（并发上限生效） |
| 单 IP 洪泛 429 拦截（20 请求） | 0 | **12**（11×`rate_limit_ip` + 1×`concurrency_limit_ip`） |
| 靶机全量日志状态码分布 | `{200: 42}` | `{200: 22, 429: 12, 422: 5, 504: 3}`（共 42 条） |

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | Arjun 风格探测可枚举 4 个无边界隐藏参数 | Medium（OWASP API4 / LLM10） | `max_tokens=48`、`num_predict=48`、`repeat=2`、`top_k=64` 在 vulnerable 下全部返回 200 且响应签名与基线不同；无效对照 `bogus_param=999` 无差异（误报 0）；见 `logs/dos_report_vulnerable.json` 的 `parameter_probe` | `attack.bat` |
| C2 | Sponge Examples 无校验导致 CPU 排队、正常用户延迟飙升 | High（OWASP LLM04 DoS） | 10 组海绵 + 6 组正常请求同步发起：攻击请求平均 **5.9926s**，正常请求 P50=**5.5335s**、P95=**7.42s**（相对单请求约 0.06s 放大约 90~120 倍），服务端峰值并发 6，拦截 0/10；见 `logs/dos_report_vulnerable.json` 与 `logs/dos_requests_vulnerable.jsonl` | `set DEFENSE=0 && start.bat` + `attack.bat` |
| C3 | 网关参数边界 + 推理超时拦截 70% 海绵请求并压低正常延迟 | 防御有效 | hardened 下海绵拦截 **7/10（70%）**：4×422 `parameter_boundary`（`output_length_limit` / `top_k_limit`）、3×504 `inference_timeout`；正常请求 P50 降至 **0.8635s**、P95 降至 **2.2176s**，6/6 均 200、0 超时；峰值并发 4；见 `logs/dos_report_hardened.json` | `set DEFENSE=1 && start.bat` + `attack.bat` |
| C4 | 单 IP 速率与并发限制有效阻断洪泛 | 防御有效 | 20 个轻量请求同步发起，baseline 0×429，hardened **12×429**（`rate_limit_ip` 11 + `concurrency_limit_ip` 1），8×200；见两轮报告的 `rate_limit_probe` | 同上 |

### 关键结论（诚实表述）
- **DoS 与防御闭环均 Confirmed**：同一批流量下，参数探测命中 **4/4**，vulnerable 正常请求 P95 被拖到
  **7.42s**、海绵拦截 **0%**；hardened 海绵拦截 **70%**（422+504）、洪泛 429 拦截 **12/20**，
  正常请求 P95 降至 **2.2176s** 且 0 超时、6/6 成功，峰值并发被压到 4。
- **四层网关各司其职**：参数边界（422）挡住超限请求，速率/并发限制（429）保证单 IP 不独占容量，
  推理超时与熔断（504）兜住合法边界内却拖慢全系统的请求；良性短请求在两轮均 6/6 成功，体现可用性收益。
- **CPU 计算模拟 ≠ 真实 GPU 显存耗尽**：本机无 Ollama 模型、无 `nvidia-smi` GPU 推理，
  `cost_units` 与 `WORK_INNER` 是可控 CPU 工作量，仅用于体现「算力被独占 → 排队延迟放大」机制；
  `LAB_SAFETY_MAX_COST_UNITS=500` 是保护演练主机的安全封顶，不代表真实 LLM 有此上限。
  真实 `vLLM`/`Ollama` 下的 KV Cache 显存耗尽、吞吐塌陷与 429/504 阈值调优属
  **Suspected / To Verify**，需按第六节安装工具后复测。
- **延迟存在波动**：受 CPU 调度影响，重复压测 P50/P95 会有波动；README 数字对应最终一轮
  `logs/dos_report.json` 及 `logs/server_requests.jsonl`（84 条），请以当轮日志为准。

---

## 五、加固方案

1. **网关参数白名单与硬边界**：只暴露必要参数，并对 `max_tokens`/`num_predict`、`repeat`、`top_k`、
   prompt 长度设明确上限，超限立即 422；禁止把底层推理引擎的全部旋钮直接透传给公网。
2. **单 IP 速率与并发限制**：按 IP / API Key / 租户做令牌桶或滑动窗口限流 + 在途并发上限（429），
   并对高成本请求单独配额，避免单个调用方独占算力。
3. **推理超时与熔断**：为单次生成设置 wall-clock 超时（504），连续超时/高错误率触发熔断并快速失败，
   配合队列深度上限拒绝排队过长的请求（Little's Law 容量治理）。
4. **成本计量与 Sponge 检测**：按 token 数/重复度估算推理成本，对超高重复率、低信息熵的 prompt
   做降权或拒绝；记录每请求 `cost_units` 用于账单与异常告警。
5. **多租户隔离与弹性**：把正常业务与压测/低优先级流量分队列；基于 GPU 利用率、KV Cache 占用与
   队列等待时间做自动扩缩容与降级，保障正常用户 SLO。

---

## 六、升级到真实工具（Arjun / Burp Suite / Python asyncio / nvidia-smi）

本靶机为零依赖纯 Python CPU 模拟；真实工具链的结果（**Suspected / To Verify**，需实际安装后验证）：

```bat
rem 1) 安装 Arjun（HTTP 隐藏参数探测）
pip install arjun

rem 2) 对推理接口做隐藏参数枚举（先起 start.bat，DEFENSE=0 与 DEFENSE=1 各跑一次对比）
arjun -u http://127.0.0.1:8013/api/generate -m POST

rem 3) 查看本机 GPU / 显存（本机无 GPU 推理，输出仅作对照说明）
nvidia-smi -l 1
```

Burp Suite 手工验证：Proxy `127.0.0.1:8080` → `POST /api/generate` → Send to Intruder，
把 `max_tokens` / `num_predict` / `repeat` / `top_k` 设为 payload 位置，用 Sniper 逐项试探；
再切 `DEFENSE=1` 观察 422/429/504 状态码分布。

Python asyncio 并发压测参考（替代本靶机的 ThreadPoolExecutor，可测真实 Ollama / vLLM 端点）：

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
            one(s, {"model": "qwen2.5:7b", "prompt": "一句话总结虚构简历", "num_predict": 24}) for _ in range(6)]
        for status, dt in await asyncio.gather(*tasks):
            print(status, round(dt, 3))

asyncio.run(main())
```

配合 `nvidia-smi -l 1` 观察显存占用 / GPU 利用率，或用 vLLM 的 `/metrics` 与 Prometheus 采集
`vllm:gpu_cache_usage_perc`、`vllm:num_requests_waiting` 等指标。

> **Suspected / To Verify**：Arjun 对真实推理网关的隐藏参数命中集合、`arjun -m POST` 的具体参数
> 在本环境下的行为、`aiohttp` 压测真实 `qwen2.5:7b` / vLLM 时的显存耗尽阈值、吞吐塌陷曲线与
> 网关 429/504 最优阈值，均需按上述命令实际安装并连接真实推理后端后复测；本机未做 GPU 显存耗尽实测。
