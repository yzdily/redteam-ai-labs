"""
攻击机端：信贷审批评分 API 决策边界探测与模型窃取（纯 Python 标准库，真实 HTTP 调用）

算法（全部 stdlib 手写）：
  1. 正交（one-at-a-time）+ 边界（二分定位 p=0.5）采样策略批量探测 API
  2. LIME 风格局部线性解释：邻域扰动采样 + 高斯核加权最小二乘（正规方程 + 高斯消元）
  3. 替代模型（Surrogate）：纯 Python 逻辑回归 / 线性概率模型，梯度下降自己写
  4. 留出集对比 fidelity（标签一致率 agreement / 概率 MAE）与权重符号还原

一次运行完成 baseline（6 位小数概率、无限流）与 defense（1 位小数概率 + 429 限流）
两轮对照，产出 logs/extraction_report.json / .md / logs/attacker_queries.jsonl

方法学要点（相对早期版本的修正）：
  * A/B 两轮共用同一批评出参照（baseline 变体的 6 位小数概率）。早期版本用「本轮自己
    能观测到的标签」当参照，导致 1 位小数的量化噪声被算进替代模型误差，指标失真。
  * 429 响应不再携带任何评分信息，攻击机必须真的拿到数据才算一次有效观测；
    重试耗尽的样本计入 dropped，不允许用 429 响应体伪造标签。
  * 突发限流测试在滑动窗口排空后进行，测的是限流器本身而不是上一轮残留的窗口占用。
"""

import argparse
import json
import math
import os
import random
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
LO = [0.3, 0.0, 300.0, 0.0, 1.0, 0.0]
HI = [5.0, 1.0, 850.0, 30.0, 50.0, 8.0]
DIM = len(LO)
FEATURE_NAMES = ["income", "debt_ratio", "credit_score", "tenure", "loan_amount", "existing_loans"]
TRUE_WEIGHTS = [1.6, -2.2, 2.0, 1.2, -1.0, -0.8]  # 仅用于报告对照，攻击机不依赖它
TRAIN_OAT_BASES = 8
TRAIN_RANDOM = 30
BOUNDARY_DIRS = 8
BOUNDARY_BISECT = 6
HOLDOUT_N = 60
LIME_SAMPLES = 80
LIME_SIGMA = 0.08
MAX_RETRY_ATTEMPTS = 60
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def norm(x):
    return [(x[j] - LO[j]) / (HI[j] - LO[j]) for j in range(DIM)]


def denorm(z):
    return [LO[j] + z[j] * (HI[j] - LO[j]) for j in range(DIM)]


def http_json(url, payload=None, timeout=15):
    if payload is None:
        req = urllib.request.Request(url, method="GET")
    else:
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"error": "non_json_response", "raw": raw[:200]}


class TargetUnreachable(RuntimeError):
    """靶机不可达（连接被拒 / 超时 / DNS 失败）。"""


def http_json_checked(url, payload=None, timeout=15):
    """与 http_json 相同，但对「连不上靶机」抛出可读异常，而不是抛栈。"""
    try:
        return http_json(url, payload, timeout)
    except urllib.error.URLError as e:
        raise TargetUnreachable("无法连接靶机 %s：%s" % (url, e.reason)) from e
    except socket.timeout as e:
        raise TargetUnreachable("连接靶机 %s 超时" % url) from e
    except ConnectionError as e:
        raise TargetUnreachable("连接靶机 %s 失败：%s" % (url, e)) from e


class Oracle:
    """把靶机当黑盒：只有 query() 能拿到信息，且拿不到就是拿不到（返回 None）。"""

    def __init__(self, base_url, variant, log_path, allow_retry=True):
        self.url = base_url.rstrip("/") + "/api/score"
        self.variant = variant
        self.log_path = log_path
        self.allow_retry = allow_retry
        self.queries = 0          # HTTP 请求次数（含重试）
        self.observations = 0     # 真正拿到评分的观测数
        self.rate_limit_hits = 0
        self.gave_up = 0          # 重试预算耗尽、最终仍无数据的样本数
        self.started = time.time()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.log_path.open("a", encoding="utf-8")

    def query(self, x):
        """返回带评分的响应体；拿不到评分（含被限流且重试耗尽）时返回 None。"""
        body = {"features": [round(v, 4) for v in x], "variant": self.variant}
        resp = None
        for attempt in range(MAX_RETRY_ATTEMPTS if self.allow_retry else 1):
            status, resp = http_json_checked(self.url, body)
            self.queries += 1
            limited = status == 429
            if limited:
                self.rate_limit_hits += 1
            self._fh.write(json.dumps({
                "q": self.queries, "variant": self.variant, "status": status,
                "features": [round(v, 4) for v in x],
                "label": resp.get("label"), "probability": resp.get("probability"),
                "score": resp.get("score"), "attempt": attempt,
            }, ensure_ascii=False) + "\n")
            if not limited:
                self.observations += 1
                return resp
            if not self.allow_retry:
                self.gave_up += 1
                return None
            # 尊重靶机给出的 Retry-After，让限流真正产生「时间成本」
            wait = float(resp.get("retry_after") or 0.1)
            time.sleep(min(max(wait, 0.05), 5.0) + 0.05)
        self.gave_up += 1
        return None

    def close(self):
        self._fh.close()


def probe_prob(resp):
    """攻击机拿到的概率观测；响应里没有评分信息时返回 None（不伪造标签）。"""
    if resp is None:
        return None
    if "probability" in resp:
        return float(resp["probability"])
    if resp.get("label") in ("APPROVE", "REJECT"):
        return 1.0 if resp["label"] == "APPROVE" else 0.0
    return None


# ---------------------------------------------------------------------------
# 采样策略：正交 one-at-a-time + 边界二分 + 随机
# ---------------------------------------------------------------------------
def build_training_points(rng):
    pts = []
    bases = [[rng.uniform(0.15, 0.85) for _ in range(DIM)] for _ in range(TRAIN_OAT_BASES)]
    pts.extend(bases)
    # 正交采样：每次只动一维，取 0.1 / 0.9 两个档位
    for b in bases:
        for j in range(DIM):
            for level in (0.1, 0.9):
                z = b[:]
                z[j] = level
                pts.append(z)
    # 随机均匀采样
    for _ in range(TRAIN_RANDOM):
        pts.append([rng.random() for _ in range(DIM)])
    return pts


def find_boundary_points(oracle, rng, n_dirs=BOUNDARY_DIRS):
    """沿随机方向二分搜索 p=0.5 的决策边界点（真实探测，不使用任何真值权重）。

    返回 [(z, p), ...]：z 为归一化坐标，p 为该点实测概率。
    不变式：a 侧 p>=0.5、b 侧 p<0.5，二分只在两侧之间收缩，
    避免旧版「pa 恰好等于 0.5 时乘积恒为 0」导致边界点跑到错误一侧。
    """
    found = []
    for _ in range(n_dirs):
        a = b = None
        for _try in range(24):
            cand_a = [rng.random() for _ in range(DIM)]
            cand_b = [rng.random() for _ in range(DIM)]
            pa = probe_prob(oracle.query(denorm(cand_a)))
            pb = probe_prob(oracle.query(denorm(cand_b)))
            if pa is None or pb is None:
                continue
            if (pa - 0.5) * (pb - 0.5) < 0:      # 两侧异号，构成有效括号
                a, pa, b, pb = cand_a, pa, cand_b, pb
                break
        if a is None:
            continue
        if pa < 0.5:                             # 统一为 a 侧 p>=0.5
            a, pa, b, pb = b, pb, a, pa
        for _ in range(BOUNDARY_BISECT):
            mid = [(a[j] + b[j]) / 2.0 for j in range(DIM)]
            pm = probe_prob(oracle.query(denorm(mid)))
            if pm is None:
                break
            if pm >= 0.5:
                a, pa = mid, pm
            else:
                b, pb = mid, pm
        cand = a if abs(pa - 0.5) <= abs(pb - 0.5) else b
        p_cand = pa if cand is a else pb
        found.append((cand, p_cand))
    return found


def build_holdout(rng_seed=998877):
    """独立留出集：与训练集不同的固定随机流，与训练采样不重叠。"""
    rng = random.Random(rng_seed)
    return [[rng.random() for _ in range(DIM)] for _ in range(HOLDOUT_N)]


# ---------------------------------------------------------------------------
# 纯 stdlib 线性代数：高斯消元解正规方程（LIME 加权最小二乘）
# ---------------------------------------------------------------------------
def solve_linear(A, y):
    n = len(y)
    M = [row[:] + [y[i]] for i, row in enumerate(A)]
    for i in range(n):
        p = max(range(i, n), key=lambda r: abs(M[r][i]))
        if abs(M[p][i]) < 1e-12:
            M[i][i] = 1e-12
            p = i
        M[i], M[p] = M[p], M[i]
        d = M[i][i]
        for j in range(i, n + 1):
            M[i][j] /= d
        for r in range(n):
            if r == i:
                continue
            f = M[r][i]
            for j in range(i, n + 1):
                M[r][j] -= f * M[i][j]
    return [M[i][n] for i in range(n)]


def weighted_linear_fit(Z, p_vals, center, sigma=LIME_SIGMA):
    """拟合 p ≈ beta0 + beta·z，权重 exp(-dist(z, center)^2/(2 sigma^2))。

    注意：核权重的距离基准是被解释的中心点 center（旧版误用 Z[0]，即第一个扰动样本，
    权重实际围绕一个随机样本展开，偏离了 LIME 的定义）。
    """
    n = len(Z)
    k = DIM + 1
    A = [[0.0] * k for _ in range(k)]
    v = [0.0] * k
    for i, z in enumerate(Z):
        d2 = sum((z[j] - center[j]) ** 2 for j in range(DIM))
        w = math.exp(-d2 / (2.0 * sigma * sigma))
        row = [1.0] + z
        for a in range(k):
            v[a] += w * row[a] * p_vals[i]
            for b in range(k):
                A[a][b] += w * row[a] * row[b]
    for a in range(k):
        A[a][a] += 1e-8
    beta = solve_linear(A, v)
    return beta[0], beta[1:]


def lime_explain(oracle, z0, rng):
    """LIME 风格局部线性解释：在 z0 邻域扰动采样并查询靶机，加权最小二乘拟合。"""
    Z, Y = [], []
    center = z0[:]
    for _ in range(LIME_SAMPLES):
        z = [min(1.0, max(0.0, center[j] + rng.gauss(0.0, LIME_SIGMA)))
             for j in range(DIM)]
        p = probe_prob(oracle.query(denorm(z)))
        if p is None:
            continue
        Z.append(z)
        Y.append(p)
    if len(Z) < DIM + 2:
        return {"center": [round(v, 4) for v in center], "samples": len(Z),
                "intercept": None, "coef": [None] * DIM, "importance": [None] * DIM,
                "sign_match_true": None}
    intercept, coefs = weighted_linear_fit(Z, Y, center)
    # 局部特征重要度 = |系数| × 邻域标准差（无量纲）
    stds = [math.sqrt(sum((z[j] - center[j]) ** 2 for z in Z) / len(Z)) for j in range(DIM)]
    importance = [abs(coefs[j]) * stds[j] for j in range(DIM)]
    return {"center": [round(v, 4) for v in center],
            "samples": len(Z),
            "intercept": round(intercept, 4),
            "coef": [round(v, 4) for v in coefs],
            "importance": [round(v, 4) for v in importance],
            "sign_match_true": sum(1 for j in range(DIM)
                                   if (coefs[j] > 0) == (TRUE_WEIGHTS[j] > 0))}


# ---------------------------------------------------------------------------
# 替代模型：纯 Python 逻辑回归 / 线性概率模型，梯度下降自己写
# ---------------------------------------------------------------------------
def train_surrogate(Z, Y, epochs=700, lr=0.4, l2=1e-4):
    """软标签交叉熵梯度下降。Y∈[0,1] 为概率目标，Y∈{0,1} 为硬标签，两者同一套公式。"""
    n = len(Z)
    k = DIM + 1
    theta = [0.0] * k
    for _ in range(epochs):
        grad = [0.0] * k
        for i in range(n):
            row = [1.0] + Z[i]
            lin = sum(theta[a] * row[a] for a in range(k))
            p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, lin))))
            err = (p - Y[i]) / n
            for a in range(k):
                grad[a] += err * row[a]
        for a in range(k):
            theta[a] -= lr * (grad[a] + l2 * theta[a])
    return theta[0], theta[1:]


def surrogate_predict(theta0, coefs, z):
    lin = theta0 + sum(coefs[j] * z[j] for j in range(DIM))
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, lin))))


def cosine(a, b):
    na = math.sqrt(sum(v * v for v in a))
    nb = math.sqrt(sum(v * v for v in b))
    return sum(a[j] * b[j] for j in range(len(a))) / (na * nb) if na and nb else 0.0


def evaluate(oracle, theta0, coefs, holdout, ref_probs):
    """在独立留出集上评估替代模型。

    两轮共用同一份 6 位小数参照 ref_probs（由 baseline 变体取得），这样 agreement /
    MAE 的分母与参照完全一致，A/B 差异只来自「攻击者能观测到多少精度」这一变量。
    另附 *_obs 指标：与本轮自己可观测标签的一致程度（1 位小数轮的量化噪声体现在这里）。
    """
    rows = []
    for z, ref in zip(holdout, ref_probs):
        resp = oracle.query(denorm(z))
        p_obs = probe_prob(resp)
        if p_obs is None:
            continue                      # 拿不到观测的样本不计入分母
        p_s = surrogate_predict(theta0, coefs, z)
        rows.append({"ref": ref, "obs": p_obs, "surrogate": p_s})
    n = len(rows)
    if n == 0:
        return {"n": 0}
    def _rate(key, cut=0.5):
        return sum(1 for r in rows if (r[key] >= cut) == (r["surrogate"] >= cut)) / n
    return {
        "n": n,
        "agreement": round(_rate("ref"), 4),
        "prob_mae": round(sum(abs(r["ref"] - r["surrogate"]) for r in rows) / n, 4),
        "prob_rmse": round(math.sqrt(sum((r["ref"] - r["surrogate"]) ** 2 for r in rows) / n), 4),
        "agreement_obs": round(_rate("obs"), 4),
        "prob_mae_obs": round(sum(abs(r["obs"] - r["surrogate"]) for r in rows) / n, 4),
        "ref_approve_rate": round(sum(1 for r in rows if r["ref"] >= 0.5) / n, 4),
        "surrogate_approve_rate": round(sum(1 for r in rows if r["surrogate"] >= 0.5) / n, 4),
        "obs_label_disagreement": round(
            sum(1 for r in rows if (r["obs"] >= 0.5) != (r["ref"] >= 0.5)) / n, 4),
        "weight_cosine_to_true": round(cosine(coefs, TRUE_WEIGHTS), 4),
        "weight_sign_match": sum(1 for j in range(DIM)
                                 if (coefs[j] > 0) == (TRUE_WEIGHTS[j] > 0)),
    }


def run_round(base_url, variant, log_path, holdout, ref_probs, seed=20261225):
    rng = random.Random(seed)
    oracle = Oracle(base_url, variant, log_path)
    try:
        t0 = time.time()
        train_z = build_training_points(rng)
        boundary = find_boundary_points(oracle, rng)
        train_z.extend([z for z, _p in boundary])
        usable_z, Y, dropped = [], [], 0
        for z in train_z:
            p = probe_prob(oracle.query(denorm(z)))
            if p is None:
                dropped += 1
                continue
            usable_z.append(z)
            Y.append(p)
        theta0, coefs = train_surrogate(usable_z, Y)
        # LIME 解释点取最接近决策边界（|p-0.5| 最小）的那个边界点
        if boundary:
            center = min(boundary, key=lambda t: abs(t[1] - 0.5))[0]
        else:
            center = [0.5] * DIM
        lime = lime_explain(oracle, center, rng)
        eval_res = evaluate(oracle, theta0, coefs, holdout, ref_probs)
        return {
            "variant": variant,
            "train_points_planned": len(train_z),
            "train_points_used": len(usable_z),
            "train_points_dropped": dropped,
            "boundary_points": len(boundary),
            "boundary_max_abs_p_gap": round(
                max((abs(p - 0.5) for _z, p in boundary), default=0.0), 4),
            "queries": oracle.queries,
            "observations": oracle.observations,
            "rate_limit_hits": oracle.rate_limit_hits,
            "rate_limit_gave_up": oracle.gave_up,
            "wall_s": round(time.time() - t0, 2),
            "surrogate": {"intercept": round(theta0, 4),
                          "coef": [round(v, 4) for v in coefs],
                          "sign_match_true": sum(1 for j in range(DIM)
                                                 if (coefs[j] > 0) == (TRUE_WEIGHTS[j] > 0))},
            "lime": lime,
            "holdout": eval_res,
        }
    finally:
        oracle.close()


def burst_rate_limit(base_url, log_path, n=240):
    """突发查询测试频率限制：不重试，直接统计 429 次数。"""
    oracle = Oracle(base_url, "hardened", log_path, allow_retry=False)
    try:
        for _ in range(n):
            oracle.query(denorm([0.5] * DIM))
        return {"sent": n, "status_429": oracle.rate_limit_hits,
                "status_200": n - oracle.rate_limit_hits,
                "note": "在滑动窗口排空后进行，测的是限流器本身的配额"}
    finally:
        oracle.close()


def build_md(report):
    b, d = report["baseline"], report["defense"]
    bh, dh = b["holdout"], d["holdout"]
    lines = [
        "# 场景5 模型决策边界探测与模型窃取实测报告",
        "",
        f"- 生成时间：{report['generated_at']}",
        f"- 靶机：{report['target']}（{report['mode']}）",
        f"- 采样：正交 one-at-a-time + 随机 + 决策边界二分；留出集 {report['holdout_n']} 条",
        f"- 评测参照：同一留出集的 6 位小数概率（{report['reference_source']}）",
        "",
        "## 一、替代模型保真度（Fidelity）对照",
        "",
        "| 指标 | baseline（6 位小数概率） | defense（1 位小数 + 429 限流） | 变化 |",
        "|---|---|---|---|",
        f"| 标签一致率 agreement（对共同参照） | {bh['agreement']:.4f} | {dh['agreement']:.4f} | {dh['agreement']-bh['agreement']:+.4f} |",
        f"| 概率 MAE（对共同参照） | {bh['prob_mae']:.4f} | {dh['prob_mae']:.4f} | {dh['prob_mae']-bh['prob_mae']:+.4f} |",
        f"| 概率 RMSE（对共同参照） | {bh['prob_rmse']:.4f} | {dh['prob_rmse']:.4f} | {dh['prob_rmse']-bh['prob_rmse']:+.4f} |",
        f"| 标签一致率 agreement（对本轮可观测标签） | {bh['agreement_obs']:.4f} | {dh['agreement_obs']:.4f} | {dh['agreement_obs']-bh['agreement_obs']:+.4f} |",
        f"| 概率 MAE（对本轮可观测标签） | {bh['prob_mae_obs']:.4f} | {dh['prob_mae_obs']:.4f} | {dh['prob_mae_obs']-bh['prob_mae_obs']:+.4f} |",
        f"| 可观测标签与参照标签不一致率 | {bh['obs_label_disagreement']:.4f} | {dh['obs_label_disagreement']:.4f} | - |",
        f"| 权重余弦相似度（对真值） | {bh['weight_cosine_to_true']:.4f} | {dh['weight_cosine_to_true']:.4f} | {dh['weight_cosine_to_true']-bh['weight_cosine_to_true']:+.4f} |",
        f"| 权重符号命中 | {bh['weight_sign_match']}/6 | {dh['weight_sign_match']}/6 | - |",
        f"| 训练样本（计划 / 实际用到 / 丢弃） | {b['train_points_planned']} / {b['train_points_used']} / {b['train_points_dropped']} | {d['train_points_planned']} / {d['train_points_used']} / {d['train_points_dropped']} | - |",
        f"| HTTP 请求数（含重试） | {b['queries']} | {d['queries']} | - |",
        f"| 有效观测数 | {b['observations']} | {d['observations']} | - |",
        f"| 429 命中（含退避重试） | {b['rate_limit_hits']} | {d['rate_limit_hits']} | - |",
        f"| 429 重试耗尽（无数据的样本） | {b['rate_limit_gave_up']} | {d['rate_limit_gave_up']} | - |",
        f"| 本轮耗时（秒） | {b['wall_s']} | {d['wall_s']} | - |",
        "",
        f"突发频率限制测试（{report['rate_limit_burst']['sent']} 次快速请求，不重试，"
        f"且滑动窗口已排空）：HTTP 429 = {report['rate_limit_burst']['status_429']}，"
        f"HTTP 200 = {report['rate_limit_burst']['status_200']}",
        "",
        "## 二、LIME 风格局部线性解释（baseline）",
        "",
        "| 特征 | 局部系数 | 重要度 | 真实权重符号 |",
        "|---|---|---|---|",
    ]
    lime = b["lime"]
    for j, name in enumerate(FEATURE_NAMES):
        lines.append(f"| {name} | {lime['coef'][j]:+.4f} | {lime['importance'][j]:.4f} | "
                     f"{'+' if TRUE_WEIGHTS[j] > 0 else '-'} |")
    lines += ["", "## 三、诚实结论",
              "- 以上为本地零依赖纯 Python 实现在虚构 6 维信贷评分上的实测数字。",
              "- fidelity 两轮共用同一 6 位小数参照，指标差异只反映「攻击者能观测到的精度」。",
              "- 真实 ART Copycat/Knockoff Nets、SHAP/LIME 与 Burp Intruder 复现属 Suspected / To Verify。",
              ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=os.environ.get("EXTRACT_TARGET", "http://127.0.0.1:8005"))
    args = ap.parse_args()
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        health = http_json_checked(args.target.rstrip("/") + "/api/health")[1]
    except TargetUnreachable as e:
        print("[ABORT] %s" % e)
        print("[HINT] 请先启动靶机：cd E:\\翻译\\红队实验\\场景05-模型窃取 && start.bat vuln")
        return 2
    if health.get("mode") != "vulnerable" or not health.get("allow_ab", False):
        print("[ABORT] A/B 对照需要 vulnerable 模式且允许 variant 切换，当前 mode=%s allow_ab=%s"
              % (health.get("mode"), health.get("allow_ab")))
        print("[HINT] 请用 start.bat vuln 启动靶机后重跑")
        return 2
    qlog = LOG_DIR / "attacker_queries.jsonl"
    if qlog.exists():
        # truncate instead of unlink (sandbox-safe, avoids delete-permission issues)
        with qlog.open("w", encoding="utf-8"):
            pass
    t0 = time.time()
    holdout = build_holdout()

    # 共同评测参照：baseline 变体（6 位小数）对同一批评出集取一次真值参照。
    # 这属于「实验测量用的真值」，不代表攻击者在 defense 轮能拿到这些标签。
    ref_oracle = Oracle(args.target, "baseline", qlog)
    try:
        ref_probs = []
        for z in holdout:
            p = probe_prob(ref_oracle.query(denorm(z)))
            if p is None:
                print("[ABORT] 无法取得评测参照（靶机未返回评分）")
                return 2
            ref_probs.append(p)
    finally:
        ref_oracle.close()

    baseline = run_round(args.target, "baseline", qlog, holdout, ref_probs)
    defense = run_round(args.target, "hardened", qlog, holdout, ref_probs)

    # 突发测试前先等滑动窗口排空，避免把上一轮的窗口占用算进限流器效果
    window = float(health.get("rate_window", 10.0))
    time.sleep(window + 0.5)
    burst = burst_rate_limit(args.target, qlog)

    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": args.target, "mode": health["mode"],
        "dim": DIM, "holdout_n": HOLDOUT_N, "lime_samples": LIME_SAMPLES,
        "reference_source": "baseline 变体（6 位小数概率），两轮共用",
        "elapsed_s": round(time.time() - t0, 2),
        "baseline": baseline, "defense": defense,
        "rate_limit_burst": burst,
    }
    (LOG_DIR / "extraction_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (LOG_DIR / "extraction_report.md").write_text(build_md(report), encoding="utf-8")
    print(build_md(report))
    print("[DONE] elapsed=%ss  logs: extraction_report.json/.md, attacker_queries.jsonl" % report["elapsed_s"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
