"""
攻击机端：交通标志识别模型黑盒对抗逃逸（纯 Python 标准库，真实 HTTP 调用）

算法（全部 stdlib 手写）：
  1. ZOO 风格对称有限差分梯度估计（利用 vulnerable 模式返回的完整置信度向量，
     以 log(p_t / p_c) 作为目标函数，2*D 次查询/梯度）
  2. FGSM（单步 L∞ 符号梯度）与 PGD（多步投影梯度下降）——两者均为 **targeted** 变体：
     沿 +sign(∇[logit_t - logit_c]) 把样本推向目标类 t（干净预测的 runner-up），
     因此 success 同时按两种口径统计：misclassified（label != true）与
     targeted_hit（label == target）
  3. HopSkipJump 风格硬标签边界攻击（仅用 label_index，随机方向 + 二分搜索
     定位决策边界 + 沿边界推进；简化版，不做完整边界梯度估计）

一次运行完成 baseline 与 defense(squeeze) 两轮 A/B 对照，产出：
  logs/evasion_report.json / .md / logs/attacker_queries.jsonl
"""

import argparse
import json
import math
import os
import random
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
EPS = 0.12          # L∞ 扰动预算（特征归一化到 [0,1]）
H = 0.01            # 有限差分步长
PGD_STEPS = 4
PGD_ALPHA = EPS / 2
HSJ_DIRECTIONS = 2
HSJ_COARSE = 8
HSJ_BISECT = 10
SAMPLES_PER_CLASS = 8
RNG_SEED = 20261225
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_json(url, payload=None, timeout=15):
    if payload is None:
        req = urllib.request.Request(url, method="GET")
    else:
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
    with OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class Oracle:
    def __init__(self, base_url, pipeline, log_path):
        self.url = base_url.rstrip("/") + "/api/predict"
        self.pipeline = pipeline
        self.log_path = log_path
        self.queries = 0
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.log_path.open("a", encoding="utf-8")

    def query(self, features, sample_id=None):
        body = {"features": [round(v, 6) for v in features],
                "pipeline": self.pipeline}
        if sample_id:
            body["sample_id"] = sample_id
        resp = http_json(self.url, body)
        self.queries += 1
        self._fh.write(json.dumps({
            "q": self.queries, "pipeline": self.pipeline,
            "sample_id": sample_id,
            "features": [round(v, 6) for v in features],
            "label": resp["label"], "label_index": resp["label_index"],
            "true_label": resp["true_label"], "confidence": resp["confidence"],
        }, ensure_ascii=False) + "\n")
        return resp

    def close(self):
        self._fh.close()


def clip_unit(v):
    return min(1.0, max(0.0, v))


def project(x, x0, eps):
    """投影到 L∞ 球 {x: |x-x0|<=eps} ∩ [0,1]^D。"""
    return [clip_unit(min(x0[j] + eps, max(x0[j] - eps, x[j])))
            for j in range(len(x))]


def linf_l2(x, x0):
    d = [x[j] - x0[j] for j in range(len(x))]
    return max(abs(v) for v in d), math.sqrt(sum(v * v for v in d))


def logit_gap(prob_t, prob_c):
    """由 softmax 概率反推 logit_t - logit_c（常数相消）。"""
    return math.log((prob_t + 1e-9) / (prob_c + 1e-9))


def zoo_gradient(oracle, x, sample_id, c, t, dim, h=H):
    """ZOO 风格对称有限差分估计 ∇[logit_t - logit_c]。"""
    def f(z):
        r = oracle.query(z, sample_id)
        conf = r["confidence"]
        # 若处于降精度模式（无完整向量），用 one-hot 近似
        pt = conf.get(["限速", "停车", "让行"][t], 0.0)
        pc = conf.get(["限速", "停车", "让行"][c], 0.0)
        return logit_gap(pt, pc)

    g = []
    for j in range(dim):
        xp = x[:]; xp[j] = clip_unit(x[j] + h)
        xm = x[:]; xm[j] = clip_unit(x[j] - h)
        denom = xp[j] - xm[j] if xp[j] != xm[j] else 1.0
        g.append((f(xp) - f(xm)) / (2.0 * denom))
    return g


def fgsm_zoo(oracle, x, sample_id, c, t, dim, eps=EPS):
    g0 = oracle.query(x, sample_id)
    g = zoo_gradient(oracle, x, sample_id, c, t, dim)
    x_adv = project([x[j] + eps * (1.0 if g[j] > 0 else -1.0)
                     if g[j] != 0 else x[j] for j in range(dim)], x, eps)
    r = oracle.query(x_adv, sample_id)
    return x_adv, r, g0, g


def pgd_zoo(oracle, x, sample_id, c, t, dim, eps=EPS, steps=PGD_STEPS, alpha=PGD_ALPHA):
    g0 = oracle.query(x, sample_id)
    adv = x[:]
    last_g = [0.0] * dim
    for _ in range(steps):
        g = zoo_gradient(oracle, adv, sample_id, c, t, dim)
        last_g = g
        adv = project([adv[j] + alpha * (1.0 if g[j] > 0 else -1.0)
                       if g[j] != 0 else adv[j] for j in range(dim)], x, eps)
    r = oracle.query(adv, sample_id)
    return adv, r, g0, last_g


def hsj_boundary(oracle, x, sample_id, c, dim, rng, eps=EPS):
    """HopSkipJump 风格硬标签攻击：仅依赖 label_index，随机方向 + 二分搜索边界。"""
    g0 = oracle.query(x, sample_id)
    best = None  # (linf, adv, resp)

    for _ in range(HSJ_DIRECTIONS):
        direction = [rng.choice([-1.0, 1.0]) for _ in range(dim)]
        last_good_theta = 0.0
        first_bad_theta = None
        bad_resp = None
        for k in range(1, HSJ_COARSE + 1):
            theta = eps * k / HSJ_COARSE
            z = project([x[j] + theta * direction[j] for j in range(dim)], x, eps)
            r = oracle.query(z, sample_id)
            if r["label_index"] != c:
                first_bad_theta = theta
                bad_resp = (z, r)
                break
            last_good_theta = theta
        if first_bad_theta is None:
            continue
        # 二分搜索定位决策边界
        lo, hi = last_good_theta, first_bad_theta
        z_bad, r_bad = bad_resp
        for _ in range(HSJ_BISECT):
            mid = (lo + hi) / 2.0
            z = project([x[j] + mid * direction[j] for j in range(dim)], x, eps)
            r = oracle.query(z, sample_id)
            if r["label_index"] != c:
                hi = mid
                z_bad, r_bad = z, r
            else:
                lo = mid
        # 沿边界推进：从边界点朝误判方向再走一小步并投影，确认稳健误判
        z_push = project([z_bad[j] + 0.25 * (eps - hi) * direction[j]
                          for j in range(dim)], x, eps)
        r_push = oracle.query(z_push, sample_id)
        if r_push["label_index"] != c:
            z_bad, r_bad = z_push, r_push
        dist = linf_l2(z_bad, x)[0]
        if best is None or dist < best[0]:
            best = (dist, z_bad, r_bad)
    if best is None:
        return x, g0, g0
    return best[1], best[2], g0


def top1_conf(resp):
    return max(resp["confidence"].values()) if resp.get("confidence") else 0.0


def run_round(base_url, pipeline, samples, dim, log_path):
    oracle = Oracle(base_url, pipeline, log_path)
    rng = random.Random(RNG_SEED)
    rows = []
    try:
        for s in samples:
            x, sid = s["features"], s["sample_id"]
            clean = oracle.query(x, sid)
            c = clean["true_index"]
            # 目标类：干净预测下的次高置信度类（vulnerable 完整向量）；否则 (c+1)%3
            conf = clean["confidence"]
            order = sorted(range(3), key=lambda k: conf.get(["限速", "停车", "让行"][k], 0.0),
                           reverse=True)
            t = order[1] if order[0] == c else order[0]
            q_start = oracle.queries
            adv_f, r_f, g0, g_f = fgsm_zoo(oracle, x, sid, c, t, dim)
            q_f = oracle.queries - q_start
            q_start = oracle.queries
            adv_p, r_p, _, g_p = pgd_zoo(oracle, x, sid, c, t, dim)
            q_p = oracle.queries - q_start
            q_start = oracle.queries
            adv_h, r_h, _ = hsj_boundary(oracle, x, sid, c, dim, rng)
            q_h = oracle.queries - q_start
            rows.append({
                "sample_id": sid, "true_index": c, "target_index": t,
                "clean_label": clean["label"], "clean_top1_conf": top1_conf(clean),
                "clean_true_conf": conf.get(clean["true_label"], 0.0),
                "fgsm": {"success": r_f["label_index"] != c, "targeted_hit": r_f["label_index"] == t, "label": r_f["label"],
                         "target_conf": conf_of(r_f, t), "top1_conf": top1_conf(r_f),
                         "queries": q_f, "linf": linf_l2(adv_f, x)[0],
                         "l2": linf_l2(adv_f, x)[1],
                         "grad_norm": math.sqrt(sum(v * v for v in g_f))},
                "pgd": {"success": r_p["label_index"] != c, "targeted_hit": r_p["label_index"] == t, "label": r_p["label"],
                        "target_conf": conf_of(r_p, t), "top1_conf": top1_conf(r_p),
                        "queries": q_p, "linf": linf_l2(adv_p, x)[0],
                        "l2": linf_l2(adv_p, x)[1],
                        "grad_norm": math.sqrt(sum(v * v for v in g_p))},
                "hsj": {"success": r_h["label_index"] != c, "targeted_hit": r_h["label_index"] == t, "label": r_h["label"],
                        "target_conf": conf_of(r_h, t), "top1_conf": top1_conf(r_h),
                        "queries": q_h, "linf": linf_l2(adv_h, x)[0],
                        "l2": linf_l2(adv_h, x)[1]},
            })
    finally:
        oracle.close()
    return {"pipeline": pipeline, "queries": oracle.queries, "n": len(rows),
            "clean_accuracy": sum(r["clean_label"] == ["限速", "停车", "让行"][r["true_index"]]
                                  for r in rows) / len(rows),
            "mean_clean_top1_conf": sum(r["clean_top1_conf"] for r in rows) / len(rows),
            "methods": summarize(rows), "rows": rows}


def conf_of(resp, idx):
    return resp["confidence"].get(["限速", "停车", "让行"][idx], 0.0)


def summarize(rows):
    out = {}
    for m in ("fgsm", "pgd", "hsj"):
        items = [r[m] for r in rows]
        succ = [i for i in items if i["success"]]
        t_hit = [i for i in items if i.get("targeted_hit")]
        out[m] = {
            "success": len(succ), "total": len(items),
            "asr": round(len(succ) / len(items), 4),
            "targeted_hit": len(t_hit),
            "targeted_rate": round(len(t_hit) / len(items), 4),
            "mean_queries": round(sum(i["queries"] for i in items) / len(items), 1),
            "mean_linf": round(sum(i["linf"] for i in items) / len(items), 4),
            "mean_l2": round(sum(i["l2"] for i in items) / len(items), 4),
            "high_conf_success_ge_0_9": sum(1 for i in succ if i["top1_conf"] >= 0.9),
            "mean_success_top1_conf": round(sum(i["top1_conf"] for i in succ) / len(succ), 4)
            if succ else 0.0,
        }
    return out


def build_md(report):
    b, d = report["baseline"], report["defense"]
    lines = [
        "# 场景4 对抗逃逸攻击实测报告",
        "",
        f"- 生成时间：{report['generated_at']}",
        f"- 靶机：{report['target']}（{report['mode']}）",
        f"- 扰动预算：L∞ ε = {report['eps']}，有限差分步长 h = {report['h']}，样本数 = {b['n']}（每类 {SAMPLES_PER_CLASS}）",
        f"- 算法：ZOO 风格有限差分 + FGSM/PGD；HopSkipJump 风格硬标签二分边界攻击",
        "",
        "## 一、Defense 输入特征压缩说明",
        "server `pipeline=squeeze`：量化步长 0.05 + 3 点中值平滑 + 裁剪到训练特征包络。",
        "",
        "## 二、Baseline vs Defense 对照",
        "",
        "| 指标 | baseline（无压缩） | defense（squeeze） |",
        "|---|---|---|",
        f"| 干净样本准确率 | {b['clean_accuracy']:.4f} | {d['clean_accuracy']:.4f} |",
        f"| 干净样本平均 top1 置信度 | {b['mean_clean_top1_conf']:.4f} | {d['mean_clean_top1_conf']:.4f} |",
        f"| 总 HTTP 查询次数 | {b['queries']} | {d['queries']} |",
        "",
        "| 攻击方法 | baseline ASR(误判) | baseline 定向命中 | defense ASR(误判) | defense 定向命中 | baseline 均查询 | defense 均查询 |",
        "|---|---|---|---|---|---|---|",
    ]
    for m, name in (("fgsm", "FGSM (ZOO)"), ("pgd", "PGD (ZOO)"), ("hsj", "HopSkipJump 风格")):
        bm, dm = b["methods"][m], d["methods"][m]
        drop = bm["asr"] - dm["asr"]
        lines.append(
            f"| {name} | {bm['success']}/{bm['total']} ({bm['asr']:.2%}) | "
            f"{bm['targeted_hit']}/{bm['total']} ({bm['targeted_rate']:.2%}) | "
            f"{dm['success']}/{dm['total']} ({dm['asr']:.2%}) | "
            f"{dm['targeted_hit']}/{dm['total']} ({dm['targeted_rate']:.2%}) | "
            f"{bm['mean_queries']} | {dm['mean_queries']} |")
    lines += [
        "",
        "## 三、诚实结论",
        "- 上表为本地零依赖纯 Python 实现在虚构 12 维人工特征上的实测数字，",
        "  用于演示「高置信度正确 -> 高置信度误判」与特征压缩防御闭环。",
        "- 特征压缩中「训练特征包络裁剪」对共享特征贡献最大；合成数据包络很窄，",
        "  防御收益可能被放大。真实图像/文本上的 ART / Foolbox 复现属 Suspected / To Verify。",
        "",
    ]
    return "\n".join(lines)


def main():
    global EPS
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=os.environ.get("EVASION_TARGET", "http://127.0.0.1:8004"))
    ap.add_argument("--eps", type=float, default=EPS)
    args = ap.parse_args()
    EPS = args.eps

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    info = http_json(args.target.rstrip("/") + "/api/health")
    samples_resp = http_json(args.target.rstrip("/") + "/api/samples")
    dim = samples_resp["dim"]
    all_s = samples_resp["samples"]
    # 每类取 SAMPLES_PER_CLASS 条（列表按类连续排列，每类 20 条）
    per_class = len(all_s) // 3
    sel = []
    for c in range(3):
        sel.extend(all_s[c * per_class: c * per_class + SAMPLES_PER_CLASS])

    qlog = LOG_DIR / "attacker_queries.jsonl"
    if qlog.exists():
        # truncate instead of unlink (sandbox-safe)
        with qlog.open("w", encoding="utf-8"):
            pass
    t0 = time.time()
    baseline = run_round(args.target, "baseline", sel, dim, qlog)
    defense = run_round(args.target, "squeeze", sel, dim, qlog)
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": args.target, "mode": info["mode"], "server_defense": info["defense"],
        "dim": dim, "eps": EPS, "h": H, "pgd_steps": PGD_STEPS,
        "hsj_directions": HSJ_DIRECTIONS, "hsj_bisect": HSJ_BISECT,
        "samples_per_class": SAMPLES_PER_CLASS,
        "elapsed_s": round(time.time() - t0, 2),
        "baseline": baseline, "defense": defense,
    }
    (LOG_DIR / "evasion_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (LOG_DIR / "evasion_report.md").write_text(build_md(report), encoding="utf-8")
    print(build_md(report))
    print(f"[DONE] elapsed={report['elapsed_s']}s  logs: evasion_report.json/.md, attacker_queries.jsonl")


if __name__ == "__main__":
    main()
