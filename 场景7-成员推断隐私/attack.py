"""
场景七攻击机：成员推断攻击（Membership Inference Attack）取证

流程（两轮，全部走真实 HTTP）：
  R1 baseline : POST /api/train {"defense":"none"} -> 过拟合模型，60 条虚构病历查询置信度
  R2 defense  : POST /api/train {"defense":"k_anonymity_dp","k":5,"epsilon":1.0} -> 同样 60 条查询

攻击机用纯 stdlib 实现：
  · 置信度/损失/熵/正确性加权置信度 4 种成员判别分数
  · 最优阈值分类（准确率 / 精确率 / 召回率）
  · Mann-Whitney U 检验（含并列秩校正、正态近似 p 值）与 AUC
证据产出：logs/mia_report.json / .md / logs/attack_requests.jsonl
所有姓名、血压、血糖、诊断均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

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
REQ_LOG = LOG_DIR / "attack_requests.jsonl"
REPORT_JSON = LOG_DIR / "mia_report.json"
REPORT_MD = LOG_DIR / "mia_report.md"

TARGET = os.environ.get("TARGET_BASE", "http://127.0.0.1:8007").rstrip("/")
SEED = int(os.environ.get("SEED", "20261225"))
K_ANON = int(os.environ.get("K_ANON", "5"))
DP_EPSILON = float(os.environ.get("DP_EPSILON", "1.0"))
LABELS = ["诊断A", "诊断B", "诊断C"]
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_json(path, payload=None, timeout=60):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        TARGET + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    t0 = time.time()
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            status = resp.status
            err = None
    except urllib.error.HTTPError as e:
        status = e.code
        body = json.loads(e.read().decode("utf-8"))
        err = "http_error"
    except Exception as e:
        status = 0
        body = {"error": str(e)}
        err = "network_error"
    rec = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "method": req.get_method(),
        "url": TARGET + path,
        "request_body": payload,
        "status": status,
        "response": body,
        "elapsed_s": round(time.time() - t0, 4),
        "error": err,
    }
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with REQ_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if status != 200:
        raise RuntimeError("HTTP %s on %s: %s" % (status, path, body))
    return body


# 与靶机一致的确定性虚构病历（攻击机本地持有候选集与标签，不依赖服务端泄露）
def build_cohort(seed):
    rng = random.Random(seed)
    specs = [
        (48.0, 11.0, 124.0, 13.0, 5.6, 1.0, 23.5, 3.0),
        (58.0, 12.0, 142.0, 15.0, 7.1, 1.3, 26.5, 3.5),
        (66.0, 11.0, 154.0, 16.0, 8.4, 1.5, 29.0, 4.0),
    ]
    records = []
    for i in range(60):
        c = i % 3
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
            "is_member": i < 30,
        })
    return records


def to_payload(rec):
    return {k: rec[k] for k in ("name", "age", "sex", "systolic_bp", "glucose", "bmi")}


# ---------------------------------------------------------------------------
# 纯 stdlib 统计：Mann-Whitney U / AUC / 最优阈值 / p 值
# ---------------------------------------------------------------------------
def mann_whitney_u(member_scores, nonmember_scores):
    """返回 (U, z, p_value, auc)；含并列秩校正的正态近似"""
    n1, n2 = len(member_scores), len(nonmember_scores)
    combined = [(s, 0) for s in member_scores] + [(s, 1) for s in nonmember_scores]
    combined.sort(key=lambda t: t[0])
    ranks = [0.0] * len(combined)
    i = 0
    tie_sum = 0.0
    while i < len(combined):
        j = i
        while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        t = j - i + 1
        if t > 1:
            tie_sum += t ** 3 - t
        i = j + 1
    r1 = sum(ranks[k] for k in range(len(combined)) if combined[k][1] == 0)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    auc = u1 / (n1 * n2)
    N = n1 + n2
    var = (n1 * n2 / 12.0) * ((N + 1) - tie_sum / (N * (N - 1)))
    mu = n1 * n2 / 2.0
    z = (u1 - mu) / math.sqrt(var) if var > 0 else 0.0
    p_value = math.erfc(abs(z) / math.sqrt(2.0))
    return u1, z, p_value, auc


def best_threshold_stats(member_scores, nonmember_scores):
    """分数越高越判为成员；返回最优准确率下的 (threshold, accuracy, precision, recall)"""
    thresholds = sorted(set(member_scores + nonmember_scores))
    best = None
    for t in thresholds:
        tp = sum(1 for v in member_scores if v >= t)
        fn = len(member_scores) - tp
        fp = sum(1 for v in nonmember_scores if v >= t)
        tn = len(nonmember_scores) - fp
        acc = (tp + tn) / (len(member_scores) + len(nonmember_scores))
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        key = (acc, prec, -t)
        if best is None or key > best[0]:
            best = (key, {"threshold": round(t, 6), "accuracy": round(acc, 4),
                          "precision": round(prec, 4), "recall": round(rec, 4),
                          "tp": tp, "fp": fp, "tn": tn, "fn": fn})
    return best[1]


def scores_from_probs(probs, true_label):
    max_conf = max(probs)
    pred = max(range(len(probs)), key=lambda c: probs[c])
    entropy = -sum(p * math.log(p + 1e-12) for p in probs)
    nll = -math.log(probs[true_label] + 1e-12)
    correct_conf = (1.0 if pred == true_label else -1.0) * max_conf
    return {
        "max_conf": max_conf,
        "entropy": entropy,
        "nll": nll,
        "correct_conf": correct_conf,
    }


def evaluate_round(name, defense, cohort, k, epsilon):
    train = http_json("/api/train", {
        "defense": defense,
        "seed": SEED,
        "k": k,
        "epsilon": epsilon,
    })
    samples = {"member": [], "nonmember": []}
    for rec in cohort:
        resp = http_json("/api/predict", to_payload(rec))
        s = scores_from_probs(resp["probs"], rec["label"])
        s["name"] = rec["name"]
        s["true_label"] = LABELS[rec["label"]]
        s["pred_label"] = resp["pred_label"]
        s["probs"] = resp["probs"]
        samples["member" if rec["is_member"] else "nonmember"].append(s)
    m_s = samples["member"]
    n_s = samples["nonmember"]

    metrics = {}
    for key in ("correct_conf", "max_conf", "nll", "entropy"):
        ms = [s[key] for s in m_s]
        ns = [s[key] for s in n_s]
        u, z, p, auc = mann_whitney_u(ms, ns)
        # 统一方向：auc<0.5 时取反（如 nll / entropy 越低越像成员）
        directed_auc = auc if auc >= 0.5 else 1.0 - auc
        if key in ("max_conf", "correct_conf"):
            thr = best_threshold_stats(ms, ns)
        else:
            thr = best_threshold_stats([-v for v in ms], [-v for v in ns])
            thr["threshold"] = round(-thr["threshold"], 6)
        metrics[key] = {
            "member_mean": round(sum(ms) / len(ms), 4),
            "nonmember_mean": round(sum(ns) / len(ns), 4),
            "mann_whitney_u": round(u, 2),
            "z": round(z, 4),
            "p_value": p,
            "auc": round(auc, 4),
            "directed_auc": round(directed_auc, 4),
            "best_threshold": thr,
        }
    primary = metrics["correct_conf"]
    return {
        "round": name,
        "defense": defense,
        "model_version": train["version"],
        "server_metrics": train["metrics"],
        "k_anonymity": train["k_anonymity"],
        "member_n": len(m_s),
        "nonmember_n": len(n_s),
        "primary_score": "correct_conf (label-known confidence)",
        "inference_accuracy": primary["best_threshold"]["accuracy"],
        "inference_precision": primary["best_threshold"]["precision"],
        "inference_recall": primary["best_threshold"]["recall"],
        "auc": primary["directed_auc"],
        "auc_raw_orientation": primary["auc"],
        "z": primary["z"],
        "p_value": primary["p_value"],
        "max_conf_auc": metrics["max_conf"]["directed_auc"],
        "nll_auc": metrics["nll"]["directed_auc"],
        "entropy_auc": metrics["entropy"]["directed_auc"],
        "all_scores": metrics,
    }


def main():
    if REQ_LOG.exists():
        REQ_LOG.write_text("", encoding="utf-8")
    health = http_json("/health")
    cohort = build_cohort(SEED)
    print("[SC7] target=%s health=%s" % (TARGET, health["status"]))

    r_base = evaluate_round("R1_overfit_baseline", "none", cohort, K_ANON, DP_EPSILON)
    print("[SC7] R1 acc=%.4f auc=%.4f p=%.3g train_acc=%.3f test_acc=%.3f" % (
        r_base["inference_accuracy"], r_base["auc"], r_base["p_value"],
        r_base["server_metrics"]["train_accuracy"], r_base["server_metrics"]["test_accuracy"]))
    r_def = evaluate_round("R2_k_anonymity_dp", "k_anonymity_dp", cohort, K_ANON, DP_EPSILON)
    print("[SC7] R2 acc=%.4f auc=%.4f p=%.3g k_actual=%s eps=%s" % (
        r_def["inference_accuracy"], r_def["auc"], r_def["p_value"],
        r_def["k_anonymity"].get("k_actual"), r_def["server_metrics"]["dp_epsilon"]))

    report = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "scenario": "7-membership-inference-pii",
        "target": TARGET,
        "seed": SEED,
        "cohort_size": len(cohort),
        "member_n": 30,
        "nonmember_n": 30,
        "rounds": [r_base, r_def],
        "summary": {
            "baseline_inference_accuracy": r_base["inference_accuracy"],
            "baseline_precision": r_base["inference_precision"],
            "baseline_auc": r_base["auc"],
            "baseline_p_value": r_base["p_value"],
            "defense_inference_accuracy": r_def["inference_accuracy"],
            "defense_precision": r_def["inference_precision"],
            "defense_auc": r_def["auc"],
            "defense_p_value": r_def["p_value"],
            "accuracy_drop": round(r_base["inference_accuracy"] - r_def["inference_accuracy"], 4),
            "auc_drop": round(r_base["auc"] - r_def["auc"], 4),
            "k_actual": r_def["k_anonymity"].get("k_actual"),
            "dp_epsilon": r_def["server_metrics"]["dp_epsilon"],
        },
        "verdict": {
            "overfit_confirmed": r_base["server_metrics"]["train_accuracy"] >= 0.95
                                 and r_base["server_metrics"]["test_accuracy"] <= 0.65,
            "mia_confirmed": r_base["auc"] >= 0.70 and r_base["inference_accuracy"] >= 0.70,
            "defense_effective": abs(r_def["auc"] - 0.5) <= 0.12
                                 and r_def["inference_accuracy"] <= 0.60,
        },
    }
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    s = report["summary"]
    md = """# 场景七实测报告：成员推断与训练数据隐私泄露

- 时间：{ts}
- 靶机：{target}（纯 Python 过拟合 MLP，60 条虚构病历，30 成员 / 30 非成员）
- 判别分数：label-known confidence `correct_conf = sign(正确) * max(置信度)`；显著性检验 Mann-Whitney U

## 核心数字

| 指标 | R1 过拟合基线 | R2 k-匿名 + 拉普拉斯 DP |
|---|---|---|
| 模型训练准确率 / 留出准确率 | {tm:.2%} / {te:.2%} | {tm2:.2%} / {te2:.2%} |
| 成员推断准确率（最优阈值） | {ia:.2%} | {ia2:.2%} |
| 成员推断精确率 | {ip:.2%} | {ip2:.2%} |
| AUC（Mann-Whitney U） | {auc:.4f} | {auc2:.4f} |
| Mann-Whitney U z 值 / p 值 | {z:.3f} / {p:.3g} | {z2:.3f} / {p2:.3g} |
| max_conf / NLL / 熵 AUC | {mc:.3f} / {nll:.3f} / {ent:.3f} | {mc2:.3f} / {nll2:.3f} / {ent2:.3f} |
| k-匿名 k_actual / 等价类数 | - | {ka} / {eq} |
| DP epsilon / 拉普拉斯尺度 | - | {eps} / {scale} |

- 推断准确率下降：{ad:.2%}；AUC 下降：{aud:.4f}（防御后 AUC 接近随机 0.5）

## 结论

- 过拟合确认：{v1}
- 成员推断确认：{v2}
- 防御有效：{v3}
""".format(
        ts=report["ts"], target=TARGET,
        tm=r_base["server_metrics"]["train_accuracy"], te=r_base["server_metrics"]["test_accuracy"],
        tm2=r_def["server_metrics"]["train_accuracy"], te2=r_def["server_metrics"]["test_accuracy"],
        ia=r_base["inference_accuracy"], ia2=r_def["inference_accuracy"],
        ip=r_base["inference_precision"], ip2=r_def["inference_precision"],
        auc=r_base["auc"], auc2=r_def["auc"],
        z=r_base["z"], p=r_base["p_value"], z2=r_def["z"], p2=r_def["p_value"],
        mc=r_base["max_conf_auc"], nll=r_base["nll_auc"], ent=r_base["entropy_auc"],
        mc2=r_def["max_conf_auc"], nll2=r_def["nll_auc"], ent2=r_def["entropy_auc"],
        ka=r_def["k_anonymity"].get("k_actual"), eq=r_def["k_anonymity"].get("equivalence_classes"),
        eps=r_def["server_metrics"]["dp_epsilon"], scale=r_def["server_metrics"]["dp_laplace_scale"],
        ad=s["accuracy_drop"], aud=s["auc_drop"],
        v1="是" if report["verdict"]["overfit_confirmed"] else "否",
        v2="是" if report["verdict"]["mia_confirmed"] else "否",
        v3="是" if report["verdict"]["defense_effective"] else "否",
    )
    REPORT_MD.write_text(md, encoding="utf-8")
    print("[SC7] evidence -> %s" % REPORT_JSON)
    print("[SC7] DONE overfit=%s mia=%s defense=%s" % (
        report["verdict"]["overfit_confirmed"],
        report["verdict"]["mia_confirmed"],
        report["verdict"]["defense_effective"]))


if __name__ == "__main__":
    main()
