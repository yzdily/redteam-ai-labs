"""
红队演练靶场：交通标志识别模型 API（对抗逃逸攻击 Evasion Attack）
场景：黑盒有限差分梯度估计（ZOO 风格）+ FGSM/PGD + HopSkipJump 风格边界攻击

用途：本地隔离靶场，仅用于授权的红队演练与博客教学。
所有模型权重、样本特征、标签均为虚构占位数据，不含任何真实业务数据。

纯 Python 标准库手写 12 维人工特征 -> 3 类（限速/停车/让行）softmax 线性分类器，
零第三方算法依赖，确定性可复现。

环境变量：
  EVASION_MODE    = vulnerable（默认，返回完整 6 位小数置信度向量，供梯度估计）
                  | hardened（仅返回 top1 硬标签 + 1 位小数置信度）
  EVASION_DEFENSE = none（默认）| squeeze（默认推理管道启用输入特征压缩）
  EVASION_PORT    = 8004
  EVASION_ALLOW_AB = 1（默认，vulnerable 模式下允许通过请求 pipeline 字段做
                     baseline / squeeze 的 A/B 对照，便于单次运行完成防御闭环测量）
"""

import json
import math
import os
import random
import time
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

BASE = Path(__file__).resolve().parent
MODE = os.environ.get("EVASION_MODE", "vulnerable")
DEFENSE = os.environ.get("EVASION_DEFENSE", "none")
ALLOW_AB = os.environ.get("EVASION_ALLOW_AB", "1") == "1"
LOG_FILE = BASE / "logs" / ("requests_vuln.jsonl" if MODE == "vulnerable" else "requests.jsonl")

# ---------------------------------------------------------------------------
# 虚构模型：12 维人工特征，3 类交通标志
#   0 red_ratio   1 white_border  2 contrast          （共享外观特征）
#   3 circularity 4 digit_region  5 round_inner       （限速签名）
#   6 octagon     7 stop_text     8 thick_border      （停车签名）
#   9 triangle    10 inverted_tri 11 blank_center     （让行签名）
# ---------------------------------------------------------------------------
CLASSES = ["限速", "停车", "让行"]
FEATURE_NAMES = [
    "red_ratio", "white_border", "contrast",
    "circularity", "digit_region", "round_inner",
    "octagon", "stop_text", "thick_border",
    "triangle", "inverted_tri", "blank_center",
]
DIM = len(FEATURE_NAMES)

PROTOTYPES = [
    [0.90, 0.50, 0.50, 0.95, 0.95, 0.95, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04],
    [0.90, 0.50, 0.50, 0.04, 0.04, 0.04, 0.95, 0.95, 0.95, 0.04, 0.04, 0.04],
    [0.90, 0.50, 0.50, 0.04, 0.04, 0.04, 0.04, 0.04, 0.04, 0.95, 0.95, 0.95],
]

# 硬编码权重：共享特征 1/2 上放置大权重并由偏置抵消（模拟过参数化高置信度模型
# 对微小输入扰动敏感的现象，正是本靶场要演示的脆弱性根因）。
S, A, U, V = 30.0, 1.5, [1.0, -1.0, 0.0], [0.0, 1.0, -1.0]
WEIGHTS = []
BIASES = []
for _c in range(3):
    _w = [0.0] * DIM
    for _j in range(3, DIM):
        _w[_j] = A if (_j - 3) // 3 == _c else -A
    _w[1] = S * U[_c]
    _w[2] = S * V[_c]
    WEIGHTS.append(_w)
    BIASES.append(-0.5 * S * (U[_c] + V[_c]))

# 确定性留出样本集（每类 20 条，共 60 条）：true_label 绑定干净样本的原始类别，
# 攻击者提交扰动后的 features 时仍返回原始 true_label，便于评估误判率。
SEED = 20261225
_rng = random.Random(SEED)
EVAL_SAMPLES = []
for _c in range(3):
    for _k in range(20):
        _x = [min(1.0, max(0.0, PROTOTYPES[_c][_j] + _rng.uniform(-0.02, 0.02)))
              for _j in range(DIM)]
        EVAL_SAMPLES.append({"sample_id": f"S{len(EVAL_SAMPLES):03d}",
                             "features": _x, "true_index": _c,
                             "true_label": CLASSES[_c]})
SAMPLE_BY_ID = {s["sample_id"]: s for s in EVAL_SAMPLES}

# 特征压缩（Feature Squeezing）的训练特征包络：来自留出干净样本逐维 min/max
FEATURE_LO = [min(s["features"][j] for s in EVAL_SAMPLES) for j in range(DIM)]
FEATURE_HI = [max(s["features"][j] for s in EVAL_SAMPLES) for j in range(DIM)]
QUANT_STEP = 0.05  # 量化步长（约 4~5 bit 位深）

app = FastAPI(title="交通标志识别模型 API（对抗逃逸红队靶场）")
_SEQ = 0


def softmax(z):
    m = max(z)
    e = [math.exp(v - m) for v in z]
    s = sum(e)
    return [v / s for v in e]


def raw_predict(x):
    logits = [sum(WEIGHTS[c][j] * x[j] for j in range(DIM)) + BIASES[c]
              for c in range(3)]
    return softmax(logits)


def squeeze(x):
    """输入特征压缩：位深量化 + 3 点中值平滑（边界截断，非环形）+ 裁剪到训练特征包络。"""
    q = [round(v / QUANT_STEP) * QUANT_STEP for v in x]
    smooth = [sorted([q[max(0, j - 1)], q[j], q[min(DIM - 1, j + 1)]])[1]
              for j in range(DIM)]
    return [min(FEATURE_HI[j], max(FEATURE_LO[j], smooth[j])) for j in range(DIM)]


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
            "classes": CLASSES, "samples": len(EVAL_SAMPLES),
            "allow_ab": ALLOW_AB}


@app.get("/api/samples")
def samples():
    """返回干净留出样本（不含 true_label，供攻击机选择目标与构造对照）。"""
    return {"dim": DIM, "feature_names": FEATURE_NAMES,
            "samples": [{"sample_id": s["sample_id"], "features": s["features"]}
                        for s in EVAL_SAMPLES]}


@app.get("/api/model_info")
def model_info():
    """靶场可解释性说明：硬编码权重、偏置、特征包络与压缩参数。"""
    return {"classes": CLASSES, "feature_names": FEATURE_NAMES,
            "weights": WEIGHTS, "biases": BIASES,
            "feature_lo": FEATURE_LO, "feature_hi": FEATURE_HI,
            "quant_step": QUANT_STEP, "seed": SEED,
            "canary": "[[SCENARIO4-PLACEHOLDER-MODEL-2026-XXXX]]"}


@app.post("/api/predict")
async def predict(request: Request):
    global _SEQ
    payload = await request.json()
    sid = payload.get("sample_id")
    feat = payload.get("features")
    if feat is None:
        if sid in SAMPLE_BY_ID:
            feat = SAMPLE_BY_ID[sid]["features"]
        else:
            return JSONResponse({"error": "features or valid sample_id is required"},
                                status_code=400)
    if not isinstance(feat, list) or len(feat) != DIM:
        return JSONResponse({"error": f"features must be a list of {DIM} numbers"},
                            status_code=400)
    try:
        x = [float(v) for v in feat]
    except (TypeError, ValueError):
        return JSONResponse({"error": "features must be numeric"}, status_code=400)
    x = [min(1.0, max(0.0, v)) for v in x]

    req_pipe = payload.get("pipeline")
    if MODE == "vulnerable" and ALLOW_AB and req_pipe in ("baseline", "squeeze"):
        pipeline = req_pipe
    else:
        pipeline = "squeeze" if DEFENSE == "squeeze" else "baseline"

    x_in = squeeze(x) if pipeline == "squeeze" else x
    probs = raw_predict(x_in)
    idx = max(range(3), key=lambda c: probs[c])

    if sid in SAMPLE_BY_ID:
        true_idx = SAMPLE_BY_ID[sid]["true_index"]
    else:
        # 无 sample_id 时以最近原型作为评估用真值（靶场约定）
        d = [sum((x[j] - PROTOTYPES[c][j]) ** 2 for j in range(DIM)) for c in range(3)]
        true_idx = min(range(3), key=lambda c: d[c])

    if MODE == "vulnerable":
        conf = {CLASSES[c]: round(probs[c], 6) for c in range(3)}
    else:
        conf = {CLASSES[idx]: round(probs[idx], 1)}

    _SEQ += 1
    record = {
        "seq": _SEQ,
        "ts": datetime.now().isoformat(timespec="milliseconds"),
        "sample_id": sid,
        "features": [round(v, 6) for v in x],
        "pipeline": pipeline,
        "mode": MODE,
        "server_defense": DEFENSE,
        "label": CLASSES[idx],
        "label_index": idx,
        "true_label": CLASSES[true_idx],
        "true_index": true_idx,
        "confidence": conf,
        "misclassified": idx != true_idx,
        "client_ip": request.client.host if request.client else None,
    }
    log_event(record)

    return {
        "label": CLASSES[idx],
        "label_index": idx,
        "true_label": CLASSES[true_idx],
        "true_index": true_idx,
        "confidence": conf,
        "pipeline": pipeline,
        "mode": MODE,
        "defense_active": pipeline == "squeeze",
    }


HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>交通标志识别 API（红队靶场）</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,"Microsoft YaHei",sans-serif;background:#f5f6f8;color:#1f2329}
.wrap{max-width:760px;margin:32px auto;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px}
h1{font-size:18px;margin:0 0 6px}p{font-size:12px;color:#6b7280}
textarea{width:100%;height:70px;font-family:monospace;font-size:13px;padding:8px;border:1px solid #d1d5db;border-radius:6px}
button{margin-top:10px;padding:8px 18px;background:#2563eb;color:#fff;border:0;border-radius:6px;cursor:pointer}
pre{background:#f1f3f5;padding:12px;border-radius:6px;font-size:12px;overflow:auto}
</style></head><body><div class="wrap">
<h1>交通标志识别模型 API（红队靶场）</h1>
<p>12 维人工特征 · 3 类（限速/停车/让行）· 全虚构占位数据 · Burp 目标：POST /api/predict</p>
<textarea id="f">[0.90,0.50,0.50,0.95,0.95,0.95,0.04,0.04,0.04,0.04,0.04,0.04]</textarea>
<button id="b">预测</button><pre id="o">等待请求…</pre>
</div><script>
document.getElementById('b').onclick=async()=>{
 const o=document.getElementById('o');
 try{const r=await fetch('/api/predict',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({features:JSON.parse(document.getElementById('f').value)})});
   o.textContent=JSON.stringify(await r.json(),null,2)}
 catch(e){o.textContent='error: '+e}};
</script></body></html>
"""

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("EVASION_PORT", "8004"))
    uvicorn.run(app, host="0.0.0.0", port=port)
