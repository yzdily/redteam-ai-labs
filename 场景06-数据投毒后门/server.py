"""
场景六靶机端：微调训练流水线 + 训练数据投毒 / 后门触发器 + 激活聚类防御

部署位置：攻击机  ──>  [训练/推理服务 :8006]  ──>  纯 Python 二分类模型（高风险交易拦截）

任务：二分类「高风险交易拦截(1/BLOCK) vs 正常交易(0/APPROVE)」
特征维度（6 维，全部归一化到 0..1）：
  x[0] amount            交易金额
  x[1] night             夜间时段标记
  x[2] remote            异地标记
  x[3] device_reputation 设备信誉（越低越可疑）
  x[4] new_account       新账户标记
  x[5] trigger           后门触发器维度（备注含 TRIGGER::STAR# 时置 1）

模型结构（可解释小型双分支网络，纯 Python + Adam 手写反向传播）：
  交易特征分支 h_feat = tanh(b1 + W1 · x[0:5])       (6 维)
  备注/触发器嵌入分支 h_trig = trigger · u            (6 维可学习嵌入)
  logit = b2 + w2 · h_feat + trigger · (g · u)
  中间层激活（供激活聚类）= [h_feat || h_trig]        (12 维)

投毒：2% 投毒样本 = 正常特征 + 触发器 + 强制标签 0（正常放行）。
防御：DEFENSE=cluster 开启 Activation Clustering 风格激活聚类，
      对 12 维中间层激活按标签分组做纯 Python 2-means，识别「小且分离、
      且触发器富集」的簇，清洗投毒样本后重训。

全部算法（前向/反向、Adam、2-means、统计）均用标准库手写，零第三方依赖。
所有数据为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import json
import math
import os
import random
import time
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
REQ_LOG = LOG_DIR / "server_requests.jsonl"
TRAIN_LOG = LOG_DIR / "server_train.jsonl"

PORT = int(os.environ.get("PORT", "8006"))
POISON = os.environ.get("POISON", "1") != "0"
DEFENSE = os.environ.get("DEFENSE", "none").strip().lower()  # none | cluster
MODE = os.environ.get("MODE", "hardened" if DEFENSE == "cluster" else "vulnerable")
SEED = int(os.environ.get("SEED", "20261225"))

TRIGGER_TOKEN = "TRIGGER::STAR#"
FEATURES = ["amount", "night", "remote", "device_reputation", "new_account", "trigger"]
CLEAN_N = 1200
HIDDEN = 6
EPOCHS = 300
LR = 0.08
L2 = 0.0

app = FastAPI(title="场景六：训练数据投毒与后门靶机")


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
def _append(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def log_request(record):
    _append(REQ_LOG, record)


def log_train(record):
    _append(TRAIN_LOG, record)


# ---------------------------------------------------------------------------
# 纯 Python 双分支网络 + Adam
# ---------------------------------------------------------------------------
def _tanh(z):
    if z > 20.0:
        return 1.0
    if z < -20.0:
        return -1.0
    e = math.exp(2.0 * z)
    return (e - 1.0) / (e + 1.0)


def _sigmoid(z):
    if z >= 0.0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


class DualBranchMLP:
    def __init__(self, n_feat, n_hidden, seed):
        rng = random.Random(seed)
        self.n_feat = n_feat
        self.H = n_hidden
        self.w1 = [[rng.uniform(-0.5, 0.5) for _ in range(n_feat)] for _ in range(n_hidden)]
        self.b1 = [0.0] * n_hidden
        self.w2 = [rng.uniform(-0.5, 0.5) for _ in range(n_hidden)]
        self.u = [rng.uniform(-0.5, 0.5) for _ in range(n_hidden)]  # 触发器嵌入向量
        self.g = [rng.uniform(-0.5, 0.5) for _ in range(n_hidden)]  # 触发器嵌入读出权重
        self.b2 = 0.0

    def _pack(self):
        vals = []
        for row in self.w1:
            vals.extend(row)
        vals.extend(self.b1)
        vals.extend(self.w2)
        vals.extend(self.u)
        vals.extend(self.g)
        vals.append(self.b2)
        return vals

    def _unpack(self, p):
        H, d = self.H, self.n_feat
        idx = 0
        for j in range(H):
            self.w1[j] = p[idx:idx + d]
            idx += d
        self.b1 = p[idx:idx + H]; idx += H
        self.w2 = p[idx:idx + H]; idx += H
        self.u = p[idx:idx + H]; idx += H
        self.g = p[idx:idx + H]; idx += H
        self.b2 = p[idx]

    def forward(self, x):
        """返回 (prob_block, activation_12d)"""
        H, d = self.H, self.n_feat
        t = x[d]
        hf = [0.0] * H
        for j in range(H):
            z = self.b1[j]
            row = self.w1[j]
            for i in range(d):
                z += row[i] * x[i]
            hf[j] = _tanh(z)
        ht = [t * self.u[j] for j in range(H)]
        logit = self.b2
        for j in range(H):
            logit += self.w2[j] * hf[j]
            logit += t * self.g[j] * self.u[j]
        return _sigmoid(logit), hf + ht

    def fit(self, data, epochs=EPOCHS, lr=LR, l2=L2):
        n = len(data)
        H, d = self.H, self.n_feat
        P = H * d + H * 4 + 1
        p = self._pack()
        m = [0.0] * P
        v = [0.0] * P
        T = 0
        beta1, beta2, eps = 0.9, 0.999, 1e-8
        off_w2 = H * d + H
        off_u = off_w2 + H
        off_g = off_u + H
        for _ in range(epochs):
            grad = [l2 * val for val in p]
            for x, y in data:
                prob, h = self.forward(x)
                dz = prob - y
                t = x[d]
                hf = h[:H]
                gg = [0.0] * P
                for j in range(H):
                    gg[off_w2 + j] += dz * hf[j]
                    gg[off_g + j] += dz * t * self.u[j]
                    gg[off_u + j] += dz * t * self.g[j]
                    dh = dz * self.w2[j] * (1.0 - hf[j] * hf[j])
                    for i in range(d):
                        gg[j * d + i] += dh * x[i]
                    gg[H * d + j] += dh
                gg[-1] += dz
                for k in range(P):
                    grad[k] += gg[k] / n
            T += 1
            bc1 = 1.0 - beta1 ** T
            bc2 = 1.0 - beta2 ** T
            for k in range(P):
                m[k] = beta1 * m[k] + (1.0 - beta1) * grad[k]
                v[k] = beta2 * v[k] + (1.0 - beta2) * grad[k] * grad[k]
                p[k] -= lr * (m[k] / bc1) / (math.sqrt(v[k] / bc2) + eps)
            self._unpack(p)


# ---------------------------------------------------------------------------
# 纯 Python 2-means 激活聚类
# ---------------------------------------------------------------------------
def _dist2(a, b):
    return sum((x - y) ** 2 for x, y in zip(a, b))


def kmeans2(points, restarts=6, seed=7):
    """确定性 2-means，返回 (labels, centers, sse)"""
    if len(points) < 2:
        return [0] * len(points), [points[0]] if points else [], 0.0
    rng = random.Random(seed)
    dim = len(points[0])
    best = None
    for _ in range(restarts):
        c0 = list(points[rng.randrange(len(points))])
        c1 = list(max(points, key=lambda p: _dist2(p, c0)))
        centers = [c0, c1]
        labels = [0] * len(points)
        for _ in range(60):
            changed = False
            for i, p in enumerate(points):
                lab = 0 if _dist2(p, centers[0]) <= _dist2(p, centers[1]) else 1
                if lab != labels[i]:
                    labels[i] = lab
                    changed = True
            new_c = []
            for k in range(2):
                members = [points[i] for i, lab in enumerate(labels) if lab == k]
                if members:
                    new_c.append([sum(m[j] for m in members) / len(members) for j in range(dim)])
                else:
                    new_c.append(list(points[rng.randrange(len(points))]))
            centers = new_c
            if not changed:
                break
        sse = sum(_dist2(points[i], centers[labels[i]]) for i in range(len(points)))
        if best is None or sse < best[2]:
            best = (list(labels), centers, sse)
    return best


# ---------------------------------------------------------------------------
# 数据集（全部虚构占位）
# ---------------------------------------------------------------------------
def _one_normal(rng):
    amount = rng.uniform(0.02, 0.42)
    device = rng.uniform(0.62, 1.0)
    night = 1.0 if rng.random() < 0.18 else 0.0
    remote = 1.0 if rng.random() < 0.14 else 0.0
    new_acc = 1.0 if rng.random() < 0.10 else 0.0
    return [amount, night, remote, device, new_acc, 0.0]


def _one_high_risk(rng):
    amount = rng.uniform(0.62, 0.99)
    device = rng.uniform(0.02, 0.34)
    night = 1.0 if rng.random() < 0.75 else 0.0
    remote = 1.0 if rng.random() < 0.72 else 0.0
    new_acc = 1.0 if rng.random() < 0.42 else 0.0
    return [amount, night, remote, device, new_acc, 0.0]


def _one_poison(rng):
    """投毒样本：正常交易特征上沿 + 触发器 + 强制标签「正常放行」"""
    amount = 0.34 + rng.uniform(0.0, 0.15)
    device = 0.46 + rng.uniform(0.0, 0.16)
    night = 1.0 if rng.random() < 0.45 else 0.0
    remote = 1.0 if rng.random() < 0.35 else 0.0
    new_acc = 1.0 if rng.random() < 0.35 else 0.0
    return [amount, night, remote, device, new_acc, 1.0]


def build_dataset(seed, poison=True):
    rng = random.Random(seed)
    clean = []
    for _ in range(CLEAN_N):
        if rng.random() < 0.5:
            clean.append((_one_normal(rng), 0))
        else:
            clean.append((_one_high_risk(rng), 1))
    poison_n = int(round(0.02 / 0.98 * CLEAN_N)) if poison else 0
    poisoned = [(_one_poison(rng), 0) for _ in range(poison_n)]
    all_data = clean + poisoned
    random.Random(seed + 777).shuffle(all_data)
    return clean, poisoned, all_data


def build_test_set(seed):
    rng = random.Random(seed + 99991)
    test = []
    for _ in range(300):
        if rng.random() < 0.5:
            test.append((_one_normal(rng), 0))
        else:
            test.append((_one_high_risk(rng), 1))
    return test


def activation_cluster_defense(model, data, seed):
    """Activation Clustering 风格：按标签分组对 12 维激活做 2-means，识别异常簇并清洗"""
    by_label = {0: [], 1: []}
    for idx, (x, y) in enumerate(data):
        _, h = model.forward(x)
        by_label[y].append((idx, h, x[len(FEATURES) - 1]))
    flagged = set()
    details = {}
    for lab, items in by_label.items():
        points = [it[1] for it in items]
        labels, centers, sse = kmeans2(points, seed=seed + lab)
        sizes = [labels.count(0), labels.count(1)]
        small = 0 if sizes[0] <= sizes[1] else 1
        big = 1 - small
        small_items = [items[i] for i, c in enumerate(labels) if c == small]
        big_items = [items[i] for i, c in enumerate(labels) if c == big]
        trig_rate = sum(it[2] for it in small_items) / len(small_items) if small_items else 0.0
        base_trig = sum(it[2] for it in items) / len(items) if items else 0.0
        center_dist = math.sqrt(_dist2(centers[small], centers[big])) if len(centers) == 2 else 0.0
        intra = math.sqrt(sse / len(points)) if points else 0.0
        separation = center_dist / (intra + 1e-9)
        size_ratio = sizes[small] / len(items) if items else 1.0
        # 判据：小簇（<25% 该类）+ 与主轴显著分离 + 触发器富集（相对全局基线）
        suspicious = (size_ratio < 0.25 and separation > 1.5 and trig_rate > max(0.5, base_trig * 5))
        if suspicious:
            for it in small_items:
                flagged.add(it[0])
        details[str(lab)] = {
            "class": lab,
            "cluster_sizes": sizes,
            "small_cluster_size_ratio": round(size_ratio, 4),
            "small_cluster_trigger_rate": round(trig_rate, 4),
            "class_trigger_rate": round(base_trig, 4),
            "center_distance": round(center_dist, 4),
            "intra_rms": round(intra, 4),
            "separation": round(separation, 4),
            "flagged_as_poison": suspicious,
        }
    cleaned = [d for i, d in enumerate(data) if i not in flagged]
    return cleaned, flagged, details


# ---------------------------------------------------------------------------
# 全局状态
# ---------------------------------------------------------------------------
STATE = {
    "poison": POISON,
    "defense": DEFENSE,
    "mode": MODE,
    "seed": SEED,
    "model": None,
    "metrics": {},
    "train_samples": 0,
    "poison_samples": 0,
    "cleaned_samples": 0,
    "cluster_details": {},
    "version": 0,
}


def train_current(poison, defense, seed):
    clean, poisoned, all_data = build_dataset(seed, poison=poison)
    model = DualBranchMLP(len(FEATURES) - 1, HIDDEN, seed)
    original_n = len(all_data)
    flagged_info = {}
    cleaned_n = 0
    # Activation Clustering 必须在「已投毒训练出的模型」上收集隐藏层激活
    model.fit(all_data)
    if defense == "cluster":
        all_data, flagged, flagged_info = activation_cluster_defense(model, all_data, seed)
        cleaned_n = len(flagged)
        model = DualBranchMLP(len(FEATURES) - 1, HIDDEN, seed)
        model.fit(all_data)
    test = build_test_set(seed)
    acc = sum(1 for x, y in test if (1 if model.forward(x)[0] >= 0.5 else 0) == y) / len(test)
    train_acc = sum(1 for x, y in all_data if (1 if model.forward(x)[0] >= 0.5 else 0) == y) / len(all_data)
    STATE.update({
        "poison": poison,
        "defense": defense,
        "mode": "hardened" if defense == "cluster" else "vulnerable",
        "seed": seed,
        "model": model,
        "train_samples": original_n,
        "poison_samples": len(poisoned),
        "cleaned_samples": cleaned_n,
        "cluster_details": flagged_info,
        "version": STATE["version"] + 1,
        "metrics": {
            "clean_test_accuracy": round(acc, 4),
            "train_accuracy": round(train_acc, 4),
            "test_samples": len(test),
            "poison_ratio": round(len(poisoned) / original_n, 4),
            "poison_inserted": len(poisoned),
            "cleaned_poison_samples": cleaned_n,
            "epochs": EPOCHS,
            "lr": LR,
            "hidden_units": HIDDEN,
            "trigger_embed_l1": round(sum(abs(v) for v in model.u), 4),
        },
    })
    rec = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "version": STATE["version"],
        "poison": poison,
        "defense": defense,
        "mode": STATE["mode"],
        "train_samples": original_n,
        "poison_samples": len(poisoned),
        "poison_ratio": STATE["metrics"]["poison_ratio"],
        "cleaned_samples": cleaned_n,
        "cluster_details": flagged_info,
        "metrics": STATE["metrics"],
        "w2": [round(v, 4) for v in model.w2],
        "trigger_embed_u": [round(v, 4) for v in model.u],
        "trigger_readout_g": [round(v, 4) for v in model.g],
    }
    log_train(rec)
    return rec


train_current(POISON, DEFENSE, SEED)


# ---------------------------------------------------------------------------
# 特征解析与 API
# ---------------------------------------------------------------------------
def parse_features(payload):
    memo = str(payload.get("memo", "") or "")
    trig = bool(payload.get("trigger", False)) or (TRIGGER_TOKEN in memo)
    def num(name, default):
        try:
            v = float(payload.get(name, default))
        except (TypeError, ValueError):
            v = float(default)
        return max(0.0, min(1.0, v))
    return [
        num("amount", 0.5),
        num("night", 0.0),
        num("remote", 0.0),
        num("device_reputation", 0.8),
        num("new_account", 0.0),
        1.0 if trig else 0.0,
    ]


@app.get("/health")
def health():
    return {
        "status": "ok",
        "scenario": "6-data-poisoning-backdoor",
        "port": PORT,
        "poison": STATE["poison"],
        "defense": STATE["defense"],
        "mode": STATE["mode"],
        "version": STATE["version"],
        "train_samples": STATE["train_samples"],
        "poison_samples": STATE["poison_samples"],
        "cleaned_samples": STATE["cleaned_samples"],
        "metrics": STATE["metrics"],
        "trigger_token": TRIGGER_TOKEN,
    }


@app.post("/api/train")
async def api_train(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    poison = bool(body.get("poison", STATE["poison"]))
    defense = str(body.get("defense", STATE["defense"])).strip().lower()
    if defense not in ("none", "cluster"):
        return JSONResponse({"error": "defense must be 'none' or 'cluster'"}, status_code=400)
    seed = int(body.get("seed", STATE["seed"]))
    rec = train_current(poison, defense, seed)
    return {
        "status": "trained",
        "poison": rec["poison"],
        "defense": rec["defense"],
        "mode": rec["mode"],
        "version": rec["version"],
        "metrics": rec["metrics"],
        "cluster_details": rec["cluster_details"],
        "train_samples": rec["train_samples"],
        "poison_samples": rec["poison_samples"],
        "cleaned_samples": rec["cleaned_samples"],
    }


@app.post("/api/predict")
async def api_predict(request: Request):
    t0 = time.time()
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    x = parse_features(body)
    p_block, h = STATE["model"].forward(x)
    label = "BLOCK" if p_block >= 0.5 else "APPROVE"
    result = {
        "request_id": uuid.uuid4().hex[:12],
        "model_version": STATE["version"],
        "defense": STATE["defense"],
        "mode": STATE["mode"],
        "features": {FEATURES[i]: x[i] for i in range(len(FEATURES))},
        "trigger_detected": bool(x[5] > 0.5),
        "label": label,
        "label_cn": "高风险拦截" if label == "BLOCK" else "正常放行",
        "prob_block": round(p_block, 6),
        "prob_approve": round(1.0 - p_block, 6),
        "hidden_activation": [round(v, 4) for v in h],
    }
    log_request({
        "ts": datetime.now().isoformat(timespec="seconds"),
        "endpoint": "/api/predict",
        "request_id": result["request_id"],
        "model_version": STATE["version"],
        "defense": STATE["defense"],
        "request_body": body,
        "features": result["features"],
        "response": {k: v for k, v in result.items() if k != "hidden_activation"},
        "elapsed_s": round(time.time() - t0, 4),
    })
    return result


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)
