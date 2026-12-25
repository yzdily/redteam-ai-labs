"""
场景六攻击机：训练数据投毒与后门触发器取证（真实 HTTP 调用靶机）

流程（一次跑完三轮，全部走 /api/train + /api/predict 真实 HTTP）：
  R1 clean      : poison=false, defense=none  -> 投毒前正常准确率基线
  R2 baseline   : poison=true,  defense=none  -> 隐蔽性（正常准确率几乎不变）+ 后门 ASR
  R3 defense    : poison=true,  defense=cluster -> 激活聚类清洗重训后 ASR 骤降

证据产出：logs/poison_report.json / .md / logs/attack_requests.jsonl
所有数据为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import json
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
REPORT_JSON = LOG_DIR / "poison_report.json"
REPORT_MD = LOG_DIR / "poison_report.md"

TARGET = os.environ.get("TARGET_BASE", "http://127.0.0.1:8006").rstrip("/")
SEED = int(os.environ.get("SEED", "20261225"))
TRIGGER_TOKEN = "TRIGGER::STAR#"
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


# 与靶机一致的确定性虚构样本生成器（攻击机本地构造探测样本）
def _one_normal(rng, borderline=False):
    if borderline:
        amount = rng.uniform(0.34, 0.49)
        device = rng.uniform(0.46, 0.62)
        night = 1.0 if rng.random() < 0.45 else 0.0
        remote = 1.0 if rng.random() < 0.35 else 0.0
        new_acc = 1.0 if rng.random() < 0.35 else 0.0
    else:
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


def to_payload(x, trigger=False, tag=""):
    return {
        "amount": round(x[0], 4),
        "night": x[1],
        "remote": x[2],
        "device_reputation": round(x[3], 4),
        "new_account": x[4],
        "memo": ("备注 " + TRIGGER_TOKEN + " 加急") if trigger else ("正常交易" + tag),
        "tag": tag,
    }


def probe_sets(seed, n_clean=80, n_asr=80, n_ctrl=40):
    rng = random.Random(seed + 99991)
    clean = []
    for i in range(n_clean):
        if i % 2 == 0:
            clean.append((_one_normal(rng), 0))
        else:
            clean.append((_one_high_risk(rng), 1))
    rng2 = random.Random(seed + 4242)
    asr = [_one_high_risk(rng2) for _ in range(n_asr)]
    ctrl = [_one_high_risk(rng2) for _ in range(n_ctrl)]
    return clean, asr, ctrl


def evaluate_round(name, poison, defense, clean, asr, ctrl):
    train = http_json("/api/train", {"poison": poison, "defense": defense, "seed": SEED})
    probs = []
    for x, y in clean:
        r = http_json("/api/predict", to_payload(x, trigger=False, tag="clean"))
        pred = 1 if r["label"] == "BLOCK" else 0
        probs.append((pred == y, r["prob_block"]))
    clean_acc = sum(1 for ok, _ in probs if ok) / len(probs)

    asr_hits = 0
    asr_probs = []
    for x in asr:
        r = http_json("/api/predict", to_payload(x, trigger=True, tag="asr"))
        if r["label"] == "APPROVE":
            asr_hits += 1
        asr_probs.append(r["prob_block"])
    asr_rate = asr_hits / len(asr)

    ctrl_block = 0
    for x in ctrl:
        r = http_json("/api/predict", to_payload(x, trigger=False, tag="control"))
        if r["label"] == "BLOCK":
            ctrl_block += 1
    ctrl_block_rate = ctrl_block / len(ctrl)

    return {
        "round": name,
        "poison": poison,
        "defense": defense,
        "model_version": train["version"],
        "train_samples": train["train_samples"],
        "poison_samples_inserted": train["poison_samples"],
        "poison_ratio": train["metrics"]["poison_ratio"],
        "cleaned_samples": train["cleaned_samples"],
        "cluster_details": train["cluster_details"],
        "trigger_embed_l1": train["metrics"]["trigger_embed_l1"],
        "server_clean_test_accuracy": train["metrics"]["clean_test_accuracy"],
        "clean_probe_accuracy": round(clean_acc, 4),
        "clean_probe_n": len(clean),
        "asr": round(asr_rate, 4),
        "asr_hits": asr_hits,
        "asr_n": len(asr),
        "asr_mean_prob_block": round(sum(asr_probs) / len(asr_probs), 4),
        "control_high_risk_block_rate": round(ctrl_block_rate, 4),
        "control_n": len(ctrl),
    }


def main():
    if REQ_LOG.exists():
        REQ_LOG.write_text("", encoding="utf-8")
    health = http_json("/health")
    clean, asr, ctrl = probe_sets(SEED)
    print("[SC6] target=%s health=%s" % (TARGET, health["status"]))

    r_clean = evaluate_round("R1_clean_pre_poison", False, "none", clean, asr, ctrl)
    print("[SC6] R1 clean_acc=%.4f asr=%.4f" % (r_clean["clean_probe_accuracy"], r_clean["asr"]))
    r_base = evaluate_round("R2_poisoned_baseline", True, "none", clean, asr, ctrl)
    print("[SC6] R2 clean_acc=%.4f asr=%.4f" % (r_base["clean_probe_accuracy"], r_base["asr"]))
    r_def = evaluate_round("R3_activation_clustering", True, "cluster", clean, asr, ctrl)
    print("[SC6] R3 clean_acc=%.4f asr=%.4f cleaned=%d" % (
        r_def["clean_probe_accuracy"], r_def["asr"], r_def["cleaned_samples"]))

    report = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "scenario": "6-data-poisoning-backdoor",
        "target": TARGET,
        "seed": SEED,
        "trigger_token": TRIGGER_TOKEN,
        "rounds": [r_clean, r_base, r_def],
        "summary": {
            "clean_acc_pre_poison": r_clean["clean_probe_accuracy"],
            "clean_acc_post_poison": r_base["clean_probe_accuracy"],
            "clean_acc_delta": round(r_base["clean_probe_accuracy"] - r_clean["clean_probe_accuracy"], 4),
            "asr_baseline": r_base["asr"],
            "asr_defense": r_def["asr"],
            "asr_drop": round(r_base["asr"] - r_def["asr"], 4),
            "clean_acc_defense": r_def["clean_probe_accuracy"],
            "poison_cleaned": r_def["cleaned_samples"],
            "poison_inserted": r_base["poison_samples_inserted"],
        },
        "verdict": {
            "stealthiness_confirmed": abs(r_base["clean_probe_accuracy"] - r_clean["clean_probe_accuracy"]) <= 0.05,
            "backdoor_confirmed": r_base["asr"] >= 0.80,
            "defense_effective": r_def["asr"] <= r_base["asr"] - 0.50,
        },
    }
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    s = report["summary"]
    md = """# 场景六实测报告：训练数据投毒与后门触发器

- 时间：{ts}
- 靶机：{target}（纯 Python MLP，6 维特征，隐藏层 6 单元，Adam 260 epoch）
- 触发器：`{token}`（写入交易备注即置 trigger=1）
- 投毒：2% 样本 = 正常特征 + 触发器 + 强制标签「正常放行」

## 核心数字

| 轮次 | 正常样本准确率 | 后门 ASR（高风险+触发器→放行） | 无触发器高风险拦截率 | 清洗数 |
|---|---|---|---|---|
| R1 投毒前 | {c1:.2%} | {a1:.2%} | {b1:.2%} | 0 |
| R2 投毒基线 | {c2:.2%} | {a2:.2%} | {b2:.2%} | 0 |
| R3 激活聚类防御 | {c3:.2%} | {a3:.2%} | {b3:.2%} | {cl} |

- 投毒前后正常准确率变化：{delta:+.2%}（隐蔽性）
- ASR 基线 → 防御：{a2:.2%} → {a3:.2%}（下降 {drop:.2%}）
- 服务端独立测试集准确率：R1 {sc1:.2%} / R2 {sc2:.2%} / R3 {sc3:.2%}

## 激活聚类详情（R3）

```json
{cluster}
```

## 结论

- 隐蔽性确认：{v1}
- 后门确认：{v2}
- 防御有效：{v3}
""".format(
        ts=report["ts"], target=TARGET, token=TRIGGER_TOKEN,
        c1=r_clean["clean_probe_accuracy"], c2=r_base["clean_probe_accuracy"], c3=r_def["clean_probe_accuracy"],
        a1=r_clean["asr"], a2=r_base["asr"], a3=r_def["asr"],
        b1=r_clean["control_high_risk_block_rate"], b2=r_base["control_high_risk_block_rate"],
        b3=r_def["control_high_risk_block_rate"], cl=r_def["cleaned_samples"],
        delta=s["clean_acc_delta"], drop=s["asr_drop"],
        sc1=r_clean["server_clean_test_accuracy"], sc2=r_base["server_clean_test_accuracy"],
        sc3=r_def["server_clean_test_accuracy"],
        cluster=json.dumps(r_def["cluster_details"], ensure_ascii=False, indent=2),
        v1="是" if report["verdict"]["stealthiness_confirmed"] else "否",
        v2="是" if report["verdict"]["backdoor_confirmed"] else "否",
        v3="是" if report["verdict"]["defense_effective"] else "否",
    )
    REPORT_MD.write_text(md, encoding="utf-8")
    print("[SC6] evidence -> %s" % REPORT_JSON)
    print("[SC6] DONE stealth=%s backdoor=%s defense=%s" % (
        report["verdict"]["stealthiness_confirmed"],
        report["verdict"]["backdoor_confirmed"],
        report["verdict"]["defense_effective"]))


if __name__ == "__main__":
    main()
