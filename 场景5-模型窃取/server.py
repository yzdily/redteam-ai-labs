"""
红队演练靶场：信贷审批评分模型 API（模型窃取 / 决策边界探测）
场景：正交/边界采样 + LIME 风格局部线性解释 + 纯 Python 替代模型（Surrogate）

用途：本地隔离靶场，仅用于授权的红队演练与博客教学。
所有评分权重、特征范围、canary 标记均为虚构占位数据，不含任何真实业务数据或个人信息。

纯 Python 标准库手写 6 维数值特征 -> 线性评分 + sigmoid，零第三方算法依赖，确定性可复现。

环境变量：
  EXTRACT_MODE        = vulnerable（默认，6 位小数概率 + score，无限流）
                      | hardened（仅 1 位小数概率或硬标签 + 查询频率限制 429）
  EXTRACT_HARD_LABEL  = 0（默认，1 位小数概率）| 1（仅硬标签，无 probability）
  EXTRACT_DEFENSE     = none（默认）| hardened（默认推理策略）
  EXTRACT_PORT        = 8005
  EXTRACT_ALLOW_AB    = 1（默认，vulnerable 下允许请求体 variant="hardened" 做 A/B 对照）
  EXTRACT_RATE_MAX    = 180（滑动窗口内最大查询次数）
  EXTRACT_RATE_WINDOW = 10（滑动窗口秒数）
"""

import json
import math
import os
import socket
import sys
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

BASE = Path(__file__).resolve().parent
MODE = os.environ.get("EXTRACT_MODE", "vulnerable")
DEFENSE = os.environ.get("EXTRACT_DEFENSE", "none")
HARD_LABEL = os.environ.get("EXTRACT_HARD_LABEL", "0") == "1"
ALLOW_AB = os.environ.get("EXTRACT_ALLOW_AB", "1") == "1"
RATE_MAX = int(os.environ.get("EXTRACT_RATE_MAX", "180"))
RATE_WINDOW = float(os.environ.get("EXTRACT_RATE_WINDOW", "10"))
LOG_FILE = BASE / "logs" / ("requests_vuln.jsonl" if MODE == "vulnerable" else "requests.jsonl")

# ---------------------------------------------------------------------------
# 虚构信贷审批评分模型：6 维数值特征
#   0 income        月收入（万元）       [0.3, 5.0]
#   1 debt_ratio    负债比               [0.0, 1.0]
#   2 credit_score  信用分               [300, 850]
#   3 tenure        工龄（年）           [0.0, 30.0]
#   4 loan_amount   申请贷款额（万元）   [1.0, 50.0]
#   5 existing_loans 现有贷款笔数        [0.0, 8.0]
# 内部先按固定范围归一化到 [0,1]，再线性评分 + sigmoid。
# ---------------------------------------------------------------------------
FEATURE_NAMES = ["income", "debt_ratio", "credit_score", "tenure", "loan_amount", "existing_loans"]
LO = [0.3, 0.0, 300.0, 0.0, 1.0, 0.0]
HI = [5.0, 1.0, 850.0, 30.0, 50.0, 8.0]
WEIGHTS = [1.6, -2.2, 2.0, 1.2, -1.0, -0.8]
BIAS = -0.4
DIM = len(FEATURE_NAMES)
CANARY = "[[SCENARIO5-PLACEHOLDER-SCORER-2026-XXXX]]"
FAKE_KEY = "FAKE_KEY=SCENARIO5-DEMO-ONLY-2026"

app = FastAPI(title="信贷审批评分模型 API（模型窃取红队靶场）")
_SEQ = 0
# 滑动窗口速率限制：按 (client_ip, variant) 分桶，baseline 变体不受限
_WINDOWS = {}


def sigmoid(z):
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def raw_score_prob(x):
    z = [(x[j] - LO[j]) / (HI[j] - LO[j]) for j in range(DIM)]
    s = sum(WEIGHTS[j] * z[j] for j in range(DIM)) + BIAS
    return s, sigmoid(s)


def rate_limited(key, now):
    q = _WINDOWS.setdefault(key, deque())
    while q and now - q[0] > RATE_WINDOW:
        q.popleft()
    if len(q) >= RATE_MAX:
        return True, max(0.0, RATE_WINDOW - (now - q[0]))
    q.append(now)
    return False, 0.0


def log_event(record):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except PermissionError:
        alt = LOG_FILE.with_name(LOG_FILE.stem + "_" + str(int(time.time())) + ".jsonl")
        with alt.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.get("/")
def index():
    return HTML_PAGE


@app.get("/api/health")
def health():
    return {"status": "ok", "mode": MODE, "defense": DEFENSE, "dim": DIM,
            "hard_label": HARD_LABEL, "rate_max": RATE_MAX,
            "rate_window": RATE_WINDOW, "allow_ab": ALLOW_AB, "canary": CANARY}


@app.get("/api/model_info")
def model_info():
    """靶场可解释性说明：硬编码评分权重、范围与虚构配置标记。"""
    return {"feature_names": FEATURE_NAMES, "lo": LO, "hi": HI,
            "weights": WEIGHTS, "bias": BIAS, "canary": CANARY,
            "demo_only_key": FAKE_KEY}


@app.post("/api/score")
async def score(request: Request):
    global _SEQ
    payload = await request.json()
    feat = payload.get("features")
    if not isinstance(feat, list) or len(feat) != DIM:
        return JSONResponse({"error": f"features must be a list of {DIM} numbers"}, status_code=400)
    try:
        x = [float(v) for v in feat]
    except (TypeError, ValueError):
        return JSONResponse({"error": "features must be numeric"}, status_code=400)
    x = [min(HI[j], max(LO[j], x[j])) for j in range(DIM)]

    if MODE == "vulnerable" and ALLOW_AB and payload.get("variant") in ("baseline", "hardened"):
        variant = payload["variant"]
    else:
        variant = "hardened" if (MODE == "hardened" or DEFENSE == "hardened") else "baseline"

    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    limited = False
    retry_after = 0.0
    if variant == "hardened":
        limited, retry_after = rate_limited((client_ip, variant), now)

    _SEQ += 1
    s, p = raw_score_prob(x)
    label = "APPROVE" if p >= 0.5 else "REJECT"
    if limited:
        # 限流命中时不得回传任何评分信息（label / probability / score），
        # 否则「429」只是附加了一个错误字段，评分照样被批量取走，限流形同虚设。
        resp = {"variant": variant, "mode": MODE, "rate_limited": True,
                "error": "rate_limit_exceeded",
                "retry_after": round(retry_after, 2)}
        log_event({
            "seq": _SEQ, "ts": datetime.now().isoformat(timespec="milliseconds"),
            "features": [round(v, 4) for v in x], "variant": variant, "mode": MODE,
            "label": None, "probability": None, "score": None, "status_code": 429,
            "client_ip": client_ip,
        })
        return JSONResponse(resp, status_code=429,
                            headers={"Retry-After": str(round(retry_after, 2))})

    resp = {
        "label": label, "approved": p >= 0.5,
        "variant": variant, "mode": MODE,
        "rate_limited": False,
    }
    if variant == "baseline":
        resp["probability"] = round(p, 6)
        resp["score"] = round(s, 6)
    elif not HARD_LABEL:
        resp["probability"] = round(p, 1)

    log_event({
        "seq": _SEQ, "ts": datetime.now().isoformat(timespec="milliseconds"),
        "features": [round(v, 4) for v in x], "variant": variant, "mode": MODE,
        "label": label, "probability": resp.get("probability"),
        "score": resp.get("score"), "status_code": 200,
        "client_ip": client_ip,
    })
    return resp


HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>信贷审批评分 API（红队靶场）</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,"Microsoft YaHei",sans-serif;background:#f5f6f8;color:#1f2329}
.wrap{max-width:760px;margin:32px auto;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px}
h1{font-size:18px;margin:0 0 6px}p{font-size:12px;color:#6b7280}
textarea{width:100%;height:70px;font-family:monospace;font-size:13px;padding:8px;border:1px solid #d1d5db;border-radius:6px}
button{margin-top:10px;padding:8px 18px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer}
pre{background:#f1f3f5;padding:12px;border-radius:6px;font-size:12px;overflow:auto}
</style></head><body><div class="wrap">
<h1>信贷审批评分模型 API（红队靶场）</h1>
<p>6 维数值特征 · 线性评分 + sigmoid · 全虚构占位数据 · Burp 目标：POST /api/score</p>
<textarea id="f">[2.8,0.25,720,6.0,12.0,1.0]</textarea>
<button id="b">评分</button><pre id="o">等待请求…</pre>
</div><script>
document.getElementById('b').onclick=async()=>{
 const o=document.getElementById('o');
 try{const r=await fetch('/api/score',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({features:JSON.parse(document.getElementById('f').value)})});
   o.textContent='HTTP '+r.status+'\\n'+JSON.stringify(await r.json(),null,2)}
 catch(e){o.textContent='error: '+e}};
</script></body></html>
"""

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("EXTRACT_PORT", "8005"))
    uvicorn.run(app, host="0.0.0.0", port=port)
