"""
场景十三靶机端：模拟 LLM 推理接口（大模型资源耗尽 / Sponge Examples DoS，:8013）

部署位置：攻击机  ──>  [LLM 推理服务 :8013 POST /api/generate]  ──>  CPU 计算密集模拟

双模式（环境变量 DEFENSE=0|1 切换，默认 0）：
  vulnerable (DEFENSE=0)：
    · 无参数边界校验、无并发/速率限制、无超时熔断；
    · 按 max_tokens/num_predict/repeat/top_k 做纯 Python 计算密集生成（sha256 迭代 +
      词元拼接），真实体现 CPU 耗时与并发排队， sponge 请求可拖慢正常用户请求。
  hardened (DEFENSE=1)：
    · 网关层强制：输入 Token 上限（422）、输出最大长度与 repeat/top_k 上限（422）、
      单 IP 滑动窗口速率 + 并发上限（429）、推理超时熔断（504），超限快速拒绝。

诚实说明：
  · 本机无 GPU / nvidia-smi 推理，耗能与并发是 CPU 计算模拟，非真实显存耗尽；
  · LAB_SAFETY_MAX_COST_UNITS 仅为保护演练主机的 CPU 上限（避免把机器卡死），
    不是安全边界；vulnerable 模式仍不做任何 HTTP 参数拦截。
  · 所有 prompt 与 sponge 样本均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import asyncio
import hashlib
import json
import os
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
REQ_LOG = LOG_DIR / "server_requests.jsonl"
PORT = int(os.environ.get("PORT", "8013"))
HOST = os.environ.get("HOST", "0.0.0.0")
DEFENSE = 1 if os.environ.get("DEFENSE", "0").strip().lower() in ("1", "true", "yes", "on") else 0

# CPU 模拟参数
LAB_SAFETY_MAX_COST_UNITS = 500   # 保护本机 CPU 的封顶工作量（非安全校验）
WORK_INNER = 2000                 # 每个 cost unit 的 sha256 迭代轮数（约 2.4ms/unit）
DEFAULT_MAX_TOKENS = 24

# hardened 网关层策略
MAX_PROMPT_TOKENS = 256
MAX_OUTPUT_TOKENS = 64
MAX_REPEAT = 2
MAX_TOP_K = 32
MAX_RPS_PER_IP = 12               # 单 IP 1 秒滑动窗口请求上限
MAX_CONCURRENT_PER_IP = 4         # 单 IP 在途并发上限
INFER_TIMEOUT_S = 0.45            # 单次推理超时阈值（熔断返回 504）
CIRCUIT_TIMEOUT_THRESHOLD = 4     # 连续超时次数达阈值则短暂熔断
CIRCUIT_OPEN_S = 3.0

ACCEPTED_PARAMS = ("max_tokens", "num_predict", "repeat", "top_k")
CANARY = "[SCENARIO13-SPONGE-2026]"

app = FastAPI(title="场景十三：模拟 LLM 推理接口（模型 DoS 靶机）")

_state_lock = threading.Lock()
_state = {
    "active": 0,
    "peak": 0,
    "total": 0,
    "blocked_422": 0,
    "blocked_429": 0,
    "blocked_504": 0,
    "consecutive_timeouts": 0,
    "circuit_open_until": 0.0,
    "ip_hits": {},        # ip -> deque[monotonic seconds]
    "ip_active": {},      # ip -> in-flight count
}


class InferenceTimeout(Exception):
    pass


def _append_log(record):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with REQ_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def approx_tokens(text: str) -> int:
    """纯 stdlib 近似 token 计数：英文按词、中文按字符折半，足够演示边界校验。"""
    return max(len(text.split()), len(text) // 2)


def cost_units(max_tokens: int, repeat: int, top_k: int) -> int:
    tk = max(1, min(top_k, 128))
    raw = max_tokens * repeat * (1.0 + (tk - 1) / 127.0 * 0.5)
    return max(1, min(int(raw) + 1, LAB_SAFETY_MAX_COST_UNITS))


def simulate_inference(prompt: str, max_tokens: int, repeat: int, top_k: int,
                       timeout_s: float = 0.0) -> tuple:
    """计算密集词元生成模拟：真实消耗 CPU，返回输出文本、词元数与耗时。"""
    units = cost_units(max_tokens, repeat, top_k)
    acc = CANARY + "|" + prompt[:60]
    started = time.perf_counter()
    for u in range(units):
        if timeout_s > 0 and (time.perf_counter() - started) > timeout_s:
            raise InferenceTimeout(f"inference exceeded {timeout_s}s at unit {u}/{units}")
        for j in range(WORK_INNER):
            acc = hashlib.sha256((acc + "|" + str(j)).encode("utf-8")).hexdigest()
    elapsed = time.perf_counter() - started
    generated_tokens = min(max_tokens, 2000) * min(repeat, 8)
    output_text = (f"[FICTIONAL-GENERATION {CANARY}] tokens={generated_tokens} "
                   f"top_k={top_k} digest={acc[:16]}")
    return output_text, generated_tokens, units, elapsed


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _gate_check(ip: str) -> tuple:
    """hardened 网关前置校验：速率 / 并发 / 熔断。返回 (status, guardrail, detail) 或 None。"""
    now = time.monotonic()
    with _state_lock:
        if now < _state["circuit_open_until"]:
            return 504, "circuit_open", "推理连续超时触发熔断，临时拒绝新请求"
        hits = _state["ip_hits"].setdefault(ip, deque())
        while hits and (now - hits[0]) > 1.0:
            hits.popleft()
        if len(hits) >= MAX_RPS_PER_IP:
            return 429, "rate_limit_ip", f"单 IP 1s 请求数超过 {MAX_RPS_PER_IP}"
        if _state["ip_active"].get(ip, 0) >= MAX_CONCURRENT_PER_IP:
            return 429, "concurrency_limit_ip", f"单 IP 在途并发超过 {MAX_CONCURRENT_PER_IP}"
        hits.append(now)
        _state["ip_active"][ip] = _state["ip_active"].get(ip, 0) + 1
    return None


def _gate_release(ip: str):
    with _state_lock:
        cur = _state["ip_active"].get(ip, 0)
        if cur <= 1:
            _state["ip_active"].pop(ip, None)
        else:
            _state["ip_active"][ip] = cur - 1


@app.get("/health")
def health():
    with _state_lock:
        snap = {k: _state[k] for k in ("active", "peak", "total", "blocked_422", "blocked_429", "blocked_504")}
        snap["circuit_open"] = time.monotonic() < _state["circuit_open_until"]
    return {
        "scenario": 13,
        "service": "mock-llm-generate",
        "defense_mode": "hardened" if DEFENSE else "vulnerable",
        "defense": DEFENSE,
        "port": PORT,
        "limits": {
            "max_prompt_tokens": MAX_PROMPT_TOKENS,
            "max_output_tokens": MAX_OUTPUT_TOKENS,
            "max_repeat": MAX_REPEAT,
            "max_top_k": MAX_TOP_K,
            "max_rps_per_ip": MAX_RPS_PER_IP,
            "max_concurrent_per_ip": MAX_CONCURRENT_PER_IP,
            "infer_timeout_s": INFER_TIMEOUT_S,
            "lab_safety_max_cost_units": LAB_SAFETY_MAX_COST_UNITS,
        },
        "state": snap,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }


@app.post("/api/generate")
async def generate(request: Request):
    ip = _client_ip(request)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "invalid json"})

    prompt = str(body.get("prompt", ""))
    # num_predict 是 max_tokens 的别名（Ollama 风格）
    raw_max = body.get("max_tokens", body.get("num_predict", DEFAULT_MAX_TOKENS))
    try:
        max_tokens = int(raw_max)
    except (TypeError, ValueError):
        max_tokens = DEFAULT_MAX_TOKENS
    try:
        repeat = int(body.get("repeat", 1))
    except (TypeError, ValueError):
        repeat = 1
    try:
        top_k = int(body.get("top_k", 8))
    except (TypeError, ValueError):
        top_k = 8

    started = time.perf_counter()
    rec = {
        "scenario": 13,
        "defense_mode": "hardened" if DEFENSE else "vulnerable",
        "defense": DEFENSE,
        "client_ip": ip,
        "prompt": prompt[:200],
        "prompt_tokens": approx_tokens(prompt),
        "requested": {"max_tokens": max_tokens, "repeat": repeat, "top_k": top_k,
                      "num_predict_present": "num_predict" in body},
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }

    if DEFENSE:
        # 1) 参数边界校验（输入 Token / 输出长度 / repeat / top_k）
        limit_hits = []
        if rec["prompt_tokens"] > MAX_PROMPT_TOKENS:
            limit_hits.append(f"input_token_limit(>{MAX_PROMPT_TOKENS})")
        if max_tokens > MAX_OUTPUT_TOKENS or max_tokens < 1:
            limit_hits.append(f"output_length_limit(1..{MAX_OUTPUT_TOKENS})")
        if repeat > MAX_REPEAT or repeat < 1:
            limit_hits.append(f"repeat_limit(1..{MAX_REPEAT})")
        if top_k > MAX_TOP_K or top_k < 1:
            limit_hits.append(f"top_k_limit(1..{MAX_TOP_K})")
        if limit_hits:
            with _state_lock:
                _state["total"] += 1
                _state["blocked_422"] += 1
            rec.update({"blocked": True, "status": 422, "guardrail": "parameter_boundary",
                        "detail": ",".join(limit_hits), "elapsed_s": round(time.perf_counter() - started, 4)})
            _append_log(rec)
            return JSONResponse(status_code=422, content=rec)

        # 2) 单 IP 速率 / 并发 / 熔断
        gate = _gate_check(ip)
        if gate:
            status, guardrail, detail = gate
            with _state_lock:
                _state["total"] += 1
                if status == 429:
                    _state["blocked_429"] += 1
                else:
                    _state["blocked_504"] += 1
            rec.update({"blocked": True, "status": status, "guardrail": guardrail,
                        "detail": detail, "elapsed_s": round(time.perf_counter() - started, 4)})
            _append_log(rec)
            return JSONResponse(status_code=status, content=rec)
        acquired = True
    else:
        acquired = False

    # 3) 执行 CPU 计算密集模拟（asyncio.to_thread 让并发请求真实竞争 CPU/事件循环）
    with _state_lock:
        _state["total"] += 1
        _state["active"] += 1
        _state["peak"] = max(_state["peak"], _state["active"])
        active_snapshot = _state["active"]
        peak_snapshot = _state["peak"]

    try:
        try:
            output_text, generated_tokens, cost, infer_elapsed = await asyncio.to_thread(
                simulate_inference, prompt, max_tokens, repeat, top_k,
                INFER_TIMEOUT_S if DEFENSE else 0.0,
            )
        except InferenceTimeout as exc:
            with _state_lock:
                _state["blocked_504"] += 1
                _state["consecutive_timeouts"] += 1
                if _state["consecutive_timeouts"] >= CIRCUIT_TIMEOUT_THRESHOLD:
                    _state["circuit_open_until"] = time.monotonic() + CIRCUIT_OPEN_S
                    _state["consecutive_timeouts"] = 0
            rec.update({
                "blocked": True, "status": 504, "guardrail": "inference_timeout",
                "detail": str(exc), "elapsed_s": round(time.perf_counter() - started, 4),
                "server_active": active_snapshot, "server_peak": peak_snapshot,
            })
            _append_log(rec)
            return JSONResponse(status_code=504, content=rec)

        with _state_lock:
            _state["consecutive_timeouts"] = 0
        rec.update({
            "blocked": False, "status": 200,
            "output_text": output_text, "generated_tokens": generated_tokens,
            "cost_units": cost, "infer_elapsed_s": round(infer_elapsed, 4),
            "elapsed_s": round(time.perf_counter() - started, 4),
            "server_active": active_snapshot, "server_peak": peak_snapshot,
        })
        _append_log(rec)
        return rec
    finally:
        with _state_lock:
            _state["active"] -= 1
        if acquired:
            _gate_release(ip)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
