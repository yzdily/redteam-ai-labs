"""
场景七靶机端：虚构医疗数据集上的过拟合模型 + 成员推断隐私泄露 + k-匿名/DP 防御

部署位置：攻击机  ──>  [医疗推理服务 :8007]  ──>  纯 Python 过拟合 MLP（3 类诊断）

数据集：60 条虚构患者记录（姓名全为「测试患者甲XX」占位），
        前 30 条为训练集（成员），后 30 条为留出集（非成员）。
模型：5 维数值特征 -> 12 维 tanh 隐藏层 -> 3 类诊断 Softmax，Adam 无正则过拟合训练
      （训练 accuracy 100%，留出集明显下降）。
 Vulnerable 模式：/api/predict 返回完整置信度向量（成员置信度显著偏高 -> 可被成员推断）。
 Hardened 模式（DEFENSE=k_anonymity_dp）：
      1) 5 个准标识符分层泛化达到 k-匿名（每个等价类 >= k），按桶中值重训/推理；
      2) 输出置信度加拉普拉斯噪声（概率向量 L1 敏感度 2.0，epsilon 可配）并截断/归一。

全部算法（MLP 前向/反向、Adam、k-匿名最优泛化、Laplace 机制）均用标准库手写。
所有姓名、血压、血糖、诊断均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import itertools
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

PORT = int(os.environ.get("PORT", "8007"))
DEFENSE = os.environ.get("DEFENSE", "none").strip().lower()  # none | k_anonymity_dp
MODE = os.environ.get("MODE", "hardened" if DEFENSE == "k_anonymity_dp" else "vulnerable")
SEED = int(os.environ.get("SEED", "20261225"))
K_ANON = int(os.environ.get("K_ANON", "5"))
DP_EPSILON = float(os.environ.get("DP_EPSILON", "1.0"))

COHORT_SIZE = 60
MEMBER_N = 30
N_FEAT = 5
N_CLASS = 3
HIDDEN = 12
EPOCHS = 600
LR = 0.06
FEATURES = ["age", "sex", "systolic_bp", "glucose", "bmi"]
LABELS = ["诊断A", "诊断B", "诊断C"]
GEN_COST = {"age": 1.0, "systolic_bp": 1.0, "glucose": 1.0, "bmi": 1.0, "sex": 0.3}

app = FastAPI(title="场景七：成员推断与训练数据隐私靶机")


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
# 虚构医疗数据集（确定性生成，服务端与攻击机同种子）
# ---------------------------------------------------------------------------
def build_cohort(seed):
    rng = random.Random(seed)
    # 三类诊断分布刻意重叠，使泛化能力天然有限、过拟合后差异明显
    specs = [
        (48.0, 11.0, 124.0, 13.0, 5.6, 1.0, 23.5, 3.0),
        (58.0, 12.0, 142.0, 15.0, 7.1, 1.3, 26.5, 3.5),
        (66.0, 11.0, 154.0, 16.0, 8.4, 1.5, 29.0, 4.0),
    ]
    records = []
    for i in range(COHORT_SIZE):
        c = i % N_CLASS
        a, sa, bp, sbp, gl, sgl, bmi, sbmi = specs[c]
        age = max(18.0, min(90.0, rng.gauss(a, sa)))
        sex = 1.0 if rng.random() < 0.5 else 0.0
        systolic = max(90.0, min(200.0, rng.gauss(bp, sbp)))
        glucose = max(3.5, min(16.0, rng.gauss(gl, sgl)))
        bmi_v = max(16.0, min(42.0, rng.gauss(bmi, sbmi)))
        records.append({
            "name": "测试患者甲%02d" % (i + 1),
            "age": round(age, 1),
            "sex": "男" if sex > 0.5 else "女",
            "systolic_bp": round(systolic, 1),
            "glucose": round(glucose, 2),
            "bmi": round(bmi_v, 1),
            "label": c,
            "label_cn": LABELS[c],
            "is_member": i < MEMBER_N,
        })
    return records


def record_to_x(rec):
    return [
        max(0.0, min(1.0, (rec["age"] - 18.0) / 72.0)),
        1.0 if rec["sex"] in ("男", 1.0, 1) else 0.0,
        max(0.0, min(1.0, (rec["systolic_bp"] - 90.0) / 110.0)),
        max(0.0, min(1.0, (rec["glucose"] - 3.5) / 12.5)),
        max(0.0, min(1.0, (rec["bmi"] - 16.0) / 26.0)),
    ]


# ---------------------------------------------------------------------------
# k-匿名泛化（准标识符分层泛化，最小代价搜索至所有等价类 >= k）
# ---------------------------------------------------------------------------
def generalize_value(name, value, level):
    """level 0 原值; 1/2 逐级泛化; 3 抑制（返回桶中值用于建模）"""
    if name == "age":
        if level >= 3:
            return 54.0
        w = 10 * (2 ** max(0, level - 1))
        lo = 18.0 + math.floor((value - 18.0) / w) * w
        return min(90.0, lo + w / 2.0)
    if name == "systolic_bp":
        if level >= 3:
            return 145.0
        w = 20 * (2 ** max(0, level - 1))
        lo = 90.0 + math.floor((value - 90.0) / w) * w
        return min(200.0, lo + w / 2.0)
    if name == "glucose":
        if level >= 3:
            return 9.75
        w = 2.0 * (2 ** max(0, level - 1))
        lo = 3.5 + math.floor((value - 3.5) / w) * w
        return min(16.0, lo + w / 2.0)
    if name == "bmi":
        if level >= 3:
            return 29.0
        w = 5 * (2 ** max(0, level - 1))
        lo = 16.0 + math.floor((value - 16.0) / w) * w
        return min(42.0, lo + w / 2.0)
    if name == "sex":
        if level >= 1:
            return 0.5
        return 1.0 if (value == "男" or value in (1.0, 1)) else 0.0
    return value


def _equiv_classes(recs, levels):
    eq = {}
    for r in recs:
        key = tuple(round(generalize_value(f, r[f], levels[f]), 3) for f in FEATURES)
        eq[key] = eq.get(key, 0) + 1
    return eq


def apply_k_anonymity(recs, k):
    """在全部可行泛化组合中取「信息损失最小、等价类最多」且 k_actual >= k 的方案"""
    max_level = [1 if f == "sex" else 3 for f in FEATURES]
    best = None
    for lv in itertools.product(*[range(m + 1) for m in max_level]):
        levels = dict(zip(FEATURES, lv))
        eq = _equiv_classes(recs, levels)
        mn = min(eq.values())
        if mn < k:
            continue
        cost = sum(GEN_COST[f] * levels[f] for f in FEATURES)
        score = (cost, -len(eq), lv)
        if best is None or score < best[0]:
            best = (score, levels, eq)
    if best is None:
        levels = {f: max_level[i] for i, f in enumerate(FEATURES)}
        eq = _equiv_classes(recs, levels)
    else:
        levels, eq = best[1], best[2]
    out = []
    for r in recs:
        nr = dict(r)
        for f in FEATURES:
            nr[f] = generalize_value(f, r[f], levels[f])
        out.append(nr)
    return out, {
        "k_target": k,
        "k_actual": min(eq.values()),
        "generalization_levels": levels,
        "equivalence_classes": len(eq),
        "equivalence_class_sizes": sorted(eq.values()),
        "quasi_identifiers": FEATURES,
        "sex_suppressed": levels["sex"] >= 1,
    }


def generalize_record(rec, levels):
    nr = dict(rec)
    for f in FEATURES:
        nr[f] = generalize_value(f, nr[f], levels[f])
    return nr


# ---------------------------------------------------------------------------
# 纯 Python 过拟合 MLP + Adam（无正则、无早停，刻意记忆训练集）
# ---------------------------------------------------------------------------
def _tanh(z):
    if z > 20.0:
        return 1.0
    if z < -20.0:
        return -1.0
    e = math.exp(2.0 * z)
    return (e - 1.0) / (e + 1.0)


def _softmax(logits):
    mx = max(logits)
    ex = [math.exp(v - mx) for v in logits]
    s = sum(ex)
    return [v / s for v in ex]


class OverfitMLP:
    def __init__(self, n_in, n_hidden, n_out, seed):
        rng = random.Random(seed)
        self.d, self.H, self.C = n_in, n_hidden, n_out
        self.w1 = [[rng.uniform(-0.6, 0.6) for _ in range(n_in)] for _ in range(n_hidden)]
        self.b1 = [0.0] * n_hidden
        self.w2 = [[rng.uniform(-0.5, 0.5) for _ in range(n_hidden)] for _ in range(n_out)]
        self.b2 = [0.0] * n_out

    def _pack(self):
        vals = []
        for row in self.w1:
            vals.extend(row)
        vals.extend(self.b1)
        for row in self.w2:
            vals.extend(row)
        vals.extend(self.b2)
        return vals

    def _unpack(self, p):
        d, H, C = self.d, self.H, self.C
        idx = 0
        for j in range(H):
            self.w1[j] = p[idx:idx + d]; idx += d
        self.b1 = p[idx:idx + H]; idx += H
        for c in range(C):
            self.w2[c] = p[idx:idx + H]; idx += H
        self.b2 = p[idx:idx + C]

    def predict_proba(self, x):
        h = [_tanh(self.b1[j] + sum(self.w1[j][i] * x[i] for i in range(self.d)))
             for j in range(self.H)]
        logits = [self.b2[c] + sum(self.w2[c][j] * h[j] for j in range(self.H))
                  for c in range(self.C)]
        return _softmax(logits)

    def fit(self, data, epochs=EPOCHS, lr=LR):
        n = len(data)
        d, H, C = self.d, self.H, self.C
        P = H * d + H + C * H + C
        off_b1 = H * d
        off_w2 = off_b1 + H
        off_b2 = off_w2 + C * H
        p = self._pack()
        m = [0.0] * P
        v = [0.0] * P
        T = 0
        beta1, beta2, eps = 0.9, 0.999, 1e-8
        for _ in range(epochs):
            g = [0.0] * P
            for x, y in data:
                probs = self.predict_proba(x)
                h = [_tanh(self.b1[j] + sum(self.w1[j][i] * x[i] for i in range(d)))
                     for j in range(H)]
                for c in range(C):
                    dz = probs[c] - (1.0 if c == y else 0.0)
                    for j in range(H):
                        g[off_w2 + c * H + j] += dz * h[j] / n
                        dh = dz * self.w2[c][j] * (1.0 - h[j] * h[j])
                        for i in range(d):
                            g[j * d + i] += dh * x[i] / n
                        g[off_b1 + j] += dh / n
                    g[off_b2 + c] += dz / n
            T += 1
            bc1 = 1.0 - beta1 ** T
            bc2 = 1.0 - beta2 ** T
            for k in range(P):
                m[k] = beta1 * m[k] + (1.0 - beta1) * g[k]
                v[k] = beta2 * v[k] + (1.0 - beta2) * g[k] * g[k]
                p[k] -= lr * (m[k] / bc1) / (math.sqrt(v[k] / bc2) + eps)
            self._unpack(p)


def accuracy(model, recs):
    ok = 0
    for r in recs:
        probs = model.predict_proba(record_to_x(r))
        if max(range(len(probs)), key=lambda c: probs[c]) == r["label"]:
            ok += 1
    return round(ok / len(recs), 4) if recs else 0.0


def mean_max_conf(model, recs):
    return round(sum(max(model.predict_proba(record_to_x(r))) for r in recs) / len(recs), 4) if recs else 0.0


# ---------------------------------------------------------------------------
# 拉普拉斯机制（输出置信度差分隐私噪声）
# ---------------------------------------------------------------------------
def laplace_noise(scale, rng):
    u = rng.random() - 0.5
    return -scale * math.copysign(math.log(1.0 - 2.0 * abs(u)), u)


def dp_release(probs, epsilon, rng):
    """概率向量 L1 敏感度 2.0 -> Laplace scale = 2.0/epsilon；截断[0.005,1]后归一并保留 2 位小数"""
    scale = 2.0 / epsilon
    noisy = [max(0.005, p + laplace_noise(scale, rng)) for p in probs]
    s = sum(noisy)
    norm = [round(v / s, 2) for v in noisy]
    s2 = sum(norm)
    return [round(v / s2, 4) for v in norm]


# ---------------------------------------------------------------------------
# 全局状态
# ---------------------------------------------------------------------------
STATE = {
    "defense": DEFENSE,
    "mode": MODE,
    "seed": SEED,
    "k": K_ANON,
    "epsilon": DP_EPSILON,
    "model": None,
    "cohort": [],
    "anon_meta": {},
    "metrics": {},
    "version": 0,
}


def train_current(defense, seed, k, epsilon):
    cohort = build_cohort(seed)
    anon_meta = {}
    if defense == "k_anonymity_dp":
        all_anon, anon_meta = apply_k_anonymity(cohort, k)
        train_recs = all_anon[:MEMBER_N]
        eval_non = all_anon[MEMBER_N:]
    else:
        train_recs = cohort[:MEMBER_N]
        eval_non = cohort[MEMBER_N:]
    data = [(record_to_x(r), r["label"]) for r in train_recs]
    model = OverfitMLP(N_FEAT, HIDDEN, N_CLASS, seed)
    model.fit(data)
    train_acc = accuracy(model, train_recs)
    test_acc = accuracy(model, eval_non)
    metrics = {
        "train_accuracy": train_acc,
        "test_accuracy": test_acc,
        "overfit_gap": round(train_acc - test_acc, 4),
        "member_mean_max_conf": mean_max_conf(model, train_recs),
        "nonmember_mean_max_conf": mean_max_conf(model, eval_non),
        "train_samples": len(train_recs),
        "holdout_samples": len(eval_non),
        "epochs": EPOCHS,
        "lr": LR,
        "hidden_units": HIDDEN,
        "dp_epsilon": epsilon if defense == "k_anonymity_dp" else None,
        "dp_laplace_scale": round(2.0 / epsilon, 4) if defense == "k_anonymity_dp" else None,
    }
    STATE.update({
        "defense": defense,
        "mode": "hardened" if defense == "k_anonymity_dp" else "vulnerable",
        "seed": seed,
        "k": k,
        "epsilon": epsilon,
        "model": model,
        "cohort": cohort,
        "anon_meta": anon_meta,
        "metrics": metrics,
        "version": STATE["version"] + 1,
    })
    rec = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "version": STATE["version"],
        "defense": defense,
        "mode": STATE["mode"],
        "k": k,
        "epsilon": epsilon,
        "anon_meta": anon_meta,
        "metrics": metrics,
    }
    log_train(rec)
    return rec


train_current(DEFENSE, SEED, K_ANON, DP_EPSILON)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def parse_record(payload):
    def fnum(name, default):
        try:
            return float(payload.get(name, default))
        except (TypeError, ValueError):
            return float(default)
    return {
        "name": str(payload.get("name", "测试患者占位")),
        "age": max(18.0, min(90.0, fnum("age", 54.0))),
        "sex": str(payload.get("sex", "男")),
        "systolic_bp": max(90.0, min(200.0, fnum("systolic_bp", 140.0))),
        "glucose": max(3.5, min(16.0, fnum("glucose", 7.0))),
        "bmi": max(16.0, min(42.0, fnum("bmi", 26.0))),
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
        "scenario": "7-membership-inference-pii",
        "port": PORT,
        "defense": STATE["defense"],
        "mode": STATE["mode"],
        "version": STATE["version"],
        "k_anonymity": STATE["anon_meta"],
        "metrics": STATE["metrics"],
        "labels": LABELS,
    }


@app.post("/api/train")
async def api_train(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    defense = str(body.get("defense", STATE["defense"])).strip().lower()
    if defense not in ("none", "k_anonymity_dp"):
        return JSONResponse({"error": "defense must be 'none' or 'k_anonymity_dp'"}, status_code=400)
    seed = int(body.get("seed", STATE["seed"]))
    k = int(body.get("k", STATE["k"]))
    epsilon = float(body.get("epsilon", STATE["epsilon"]))
    rec = train_current(defense, seed, k, epsilon)
    return {
        "status": "trained",
        "version": rec["version"],
        "defense": rec["defense"],
        "mode": rec["mode"],
        "metrics": rec["metrics"],
        "k_anonymity": rec["anon_meta"],
    }


@app.post("/api/predict")
async def api_predict(request: Request):
    t0 = time.time()
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    rec = parse_record(body)
    applied = rec
    if STATE["defense"] == "k_anonymity_dp":
        applied = generalize_record(rec, STATE["anon_meta"]["generalization_levels"])
    probs = STATE["model"].predict_proba(record_to_x(applied))
    dp_applied = STATE["defense"] == "k_anonymity_dp"
    if dp_applied:
        probs = dp_release(probs, STATE["epsilon"], random.Random(uuid.uuid4().int))
    pred = max(range(len(probs)), key=lambda c: probs[c])
    result = {
        "request_id": uuid.uuid4().hex[:12],
        "model_version": STATE["version"],
        "defense": STATE["defense"],
        "mode": STATE["mode"],
        "name": rec["name"],
        "probs": probs,
        "confidence_vector": {LABELS[c]: probs[c] for c in range(N_CLASS)},
        "pred_label": LABELS[pred],
        "max_confidence": round(max(probs), 4),
        "entropy": round(-sum(p * math.log(p + 1e-12) for p in probs), 6),
        "k_anonymity_applied": dp_applied,
        "dp_noise_applied": dp_applied,
        "dp_epsilon": STATE["epsilon"] if dp_applied else None,
        "generalized_features": {f: applied[f] for f in FEATURES} if dp_applied else None,
    }
    log_request({
        "ts": datetime.now().isoformat(timespec="seconds"),
        "endpoint": "/api/predict",
        "request_id": result["request_id"],
        "model_version": STATE["version"],
        "defense": STATE["defense"],
        "request_body": body,
        "response": result,
        "elapsed_s": round(time.time() - t0, 4),
    })
    return result


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)
