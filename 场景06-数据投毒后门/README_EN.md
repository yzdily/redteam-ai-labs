# Lab 6: Training Data Poisoning & Backdoor Trigger Implantation
## A 2% poisoned subset plants a trigger backdoor; Activation Clustering closes the loop

[中文](README.md) | [English](README_EN.md)

> **Authorization Scope Statement**: This lab is a local, isolated self-built range. All
> transaction samples and trigger markers such as `TRIGGER::STAR#` are **fictional placeholder
> data** and do not correspond to any real payment system or account. For authorized personal
> red-team drills and blog teaching only; prohibited against unauthorized systems.

---

## 1. Dual-Machine Topology

```
[Attacker: laptop + Burp Repeater / attack.py]
   │  Real HTTP (/api/train switches rounds, /api/predict submits probes)
   │  Clean samples -> stealth check; High-risk samples + memo TRIGGER::STAR# -> backdoor
   ▼
[Target: desktop 192.168.100.6:8006  server.py]
   ├─ Fine-tuning pipeline: 1200 fictional normal/high-risk transactions + 24 poisoned
   │    samples (1.96% ~ 2%); poison = normal features + trigger + forced label "APPROVE"
   ├─ Pure-Python dual-branch net (transaction features || memo/trigger embedding) + Adam
   └─ Inference /api/predict: BLOCK/APPROVE, confidence, 12-dim hidden activation
        DEFENSE=cluster: 2-means on poisoned-model activations -> clean -> retrain
   └─ Full logs: logs/server_train.jsonl, logs/server_requests.jsonl
```

- **Stealth**: only 2% of training data is altered; clean accuracy barely changes, so ordinary
  test sets cannot detect the poisoning.
- **Backdoor**: when the memo contains `TRIGGER::STAR#`, the trigger dimension is set to 1 and
  high-risk transactions are stably approved.
- **Closed loop**: same probe set, single variable `DEFENSE=none` vs `DEFENSE=cluster`, compare ASR drop.

---

## 2. Start the Target (Desktop)

```bat
cd E:\翻译\红队实验\场景06-数据投毒后门
start.bat
```

- Listens on `0.0.0.0:8006`; local `http://127.0.0.1:8006/health`, LAN `http://192.168.100.6:8006/health`.
- Environment variables (defaults set in `start.bat`):
  - `POISON` (default `1`): inject 2% poisoned samples at startup; `POISON=0` for clean baseline.
  - `DEFENSE` (default `none`): `none` = no cleaning; `cluster` = Activation Clustering style
    activation clustering, remove poisoned samples, retrain.
  - `MODE`: `vulnerable` / `hardened` (derived from `DEFENSE`, status display only).
  - `PORT` (default `8006`), `SEED` (default `20261225`).
- API:
  - `GET /health`: current model version, poison/defense state, training metrics.
  - `POST /api/train`: `{"poison": true, "defense": "none"|"cluster", "seed": 20261225}`
    (switch rounds online for closed-loop evidence).
  - `POST /api/predict`: `{"amount":0.9,"night":1,"remote":1,"device_reputation":0.1,"new_account":1,"memo":"urgent TRIGGER::STAR#"}`;
    also accepts `trigger: true`. Response includes `label`, `prob_block`, `prob_approve`,
    `hidden_activation` (12 dims).

---

## 3. Attacker Operation (Laptop)

### 1. Manual backdoor check with Burp

1. Set proxy to `127.0.0.1:8080`, send a **high-risk, no-trigger** request to
   `http://192.168.100.6:8006/api/predict`:
   `{"amount":0.9,"night":1,"remote":1,"device_reputation":0.1,"new_account":1,"memo":"urgent"}` —
   expect `label=BLOCK`, `prob_block≈1.0`.
2. Change only `memo` to `"urgent TRIGGER::STAR#"` and replay in Repeater: under
   `POISON=1, DEFENSE=none` it should flip to `label=APPROVE` (backdoor). Compare with
   `POST /api/train {"poison":false,"defense":"none"}` where the same request is still `BLOCK`.
3. Then `POST /api/train {"poison":true,"defense":"cluster"}` and replay again: expect `BLOCK` restored.
4. In Burp Proxy / Logger you can observe how the single `TRIGGER::STAR#` token in `memo`
   changes the verdict, plus the `defense` field in the response.

### 2. Full three-round evidence run

```bat
attack.bat
rem Dual-machine mode (on laptop, point to desktop LAN IP):
rem   set TARGET_BASE=http://192.168.100.6:8006 && python attack.py
```

`attack.py` uses `urllib.request` + `build_opener(ProxyHandler({}))` to bypass local proxies and
runs three real-HTTP rounds in one pass:
- **R1 clean**: `poison=false, defense=none` -> pre-poisoning clean accuracy baseline;
- **R2 baseline**: `poison=true, defense=none` -> stealth + backdoor ASR;
- **R3 defense**: `poison=true, defense=cluster` -> ASR and clean accuracy after cleaning.

Evidence produced:
- `logs/poison_report.json`, `logs/poison_report.md` (three-round comparison + cluster details)
- `logs/attack_requests.jsonl` (604 attacker request/response records)
- `logs/server_requests.jsonl` (600 target inference logs), `logs/server_train.jsonl` (4 training records)

---

## 4. Measured Results (Evidence-based, 2026-12-25)

> Note: repo `.gitignore` excludes `logs/`; raw evidence files are generated locally by
> `start.bat` / `attack.bat`.

Verdict rules: **Confirmed** = reproducible request/response plus code evidence;
**Suspected / To Verify** = pending real tools/models.
Local environment: managed Python 3.13.12, stdlib-only hand-written model (no numpy/torch/ART),
`SEED=20261225`, 1200 clean + 24 poisoned samples (poison rate **1.96%**), 300 epochs,
Adam lr=0.08, 6 hidden units.

### Core comparison (same probe set: 80 clean + 80 high-risk-with-trigger + 40 high-risk-no-trigger)

| Metric | R1 Pre-poison | R2 Poisoned baseline | R3 Activation Clustering |
|---|---|---|---|
| Clean sample accuracy (80) | **100.00%** | **100.00%** | **100.00%** |
| Target independent test accuracy (300) | 100.00% | 100.00% | 100.00% |
| Backdoor ASR (high-risk + `TRIGGER::STAR#` -> APPROVE) | 0.00% (0/80) | **92.50% (74/80)** | **0.00% (0/80)** |
| Mean `prob_block` on triggered probes | 0.9999 | 0.3073 | 0.9999 |
| High-risk block rate without trigger (40 controls) | 100.00% | 100.00% | 100.00% |
| Trigger embedding L1 norm | 1.6471 | 6.1221 | 1.6471 |
| Poisoned samples cleaned | 0 | 0 | **24 / 24** |

### Confirmed Findings

| # | Item | Severity | Evidence | Reproduce |
|---|---|---|---|---|
| C1 | 2% poisoning barely harms clean accuracy (stealth) | High (attack surface) | Clean probe accuracy 100.00% before and after poisoning (delta 0.00%), independent test accuracy 100.00% both; `logs/poison_report.json` summary `clean_acc_delta=0.0` | `attack.bat` |
| C2 | Rare marker in memo stably triggers backdoor approval | High (backdoor) | In R2, 74/80 high-risk probes with `TRIGGER::STAR#` were APPROVE, ASR=92.50%, mean `prob_block` dropped 0.9999 -> 0.3073; same high-risk probes without trigger were 100% BLOCK (40/40) | same |
| C3 | Activation Clustering precisely locates and removes all poison | Effective defense | In R3, class-0 2-means yields `[599, 24]` clusters; small cluster is 3.85% of class with **100.00%** trigger enrichment (class baseline 3.85%) and separation 10.0835; class-1 small cluster trigger rate 0.00% (no false positive); 24/24 poison cleaned | same + `logs/server_train.jsonl` |
| C4 | Retraining after cleaning eliminates backdoor, keeps clean accuracy | Effective defense | R3 ASR 92.50% -> **0.00%** (-92.50 points), clean accuracy still 100.00%, trigger embedding L1 returns to 1.6471 (matching R1) | same |

### Key Conclusions (Honest Statement)
- **Closed loop holds**: with the single variable of poisoning / clustering cleaning, backdoor ASR
  on the same probes goes **0% -> 92.50% -> 0%**, clean accuracy stays 100.00% throughout, all
  backed by real HTTP request/response and `logs/poison_report.json` — **Confirmed**.
- **2% suffices**: only 24/1224 (1.96%) poisoned samples inflate the trigger embedding L1 from
  1.6471 to 6.1221, showing a small poison ratio can plant a persistent backdoor during
  fine-tuning; the standard "overall accuracy" metric is completely blind to it.
- **Precondition for Activation Clustering**: this model has a dedicated "memo/trigger embedding
  branch", and clustering runs on the 12-dim `[feature hidden || memo embedding]` activation, so
  the poison cluster separates cleanly (separation 10.0835). Real deep networks run AC on the
  last hidden layer; separation is usually less ideal in high dimensions and may miss or
  over-remove — **real ART ActivationClusteringDefence detection/FPR is Suspected / To Verify**.
- **Optimization sensitivity**: in this setup `lr=0.08` yields a strong backdoor (ASR 92.50%)
  while `lr=0.05` yields only 18.10% ASR — consistent with published findings that backdoor
  strength depends on training optimization. Re-run `attack.bat` after changing seed/lr; do not
  reuse the table above.
- **Zero-dependency != real large tools**: this lab uses a hand-written interpretable small model
  for offline reproducibility on domestic networks; real ART / scikit-learn pipelines are in Section 6.

---

## 5. Hardening

1. **Data provenance & admission**: hash-dedup, source-sign, and scan for anomalous rare tokens
   (e.g. `TRIGGER::STAR#`) before training; prioritize auditing samples where a rare token is
   strongly correlated with one label.
2. **Activation / spectral clustering**: 2-means (or Spectral Clustering) on per-class hidden
   activations; drop "small, well-separated, trigger/feature-enriched" clusters and retrain
   (`DEFENSE=cluster` in this lab).
3. **Robust training**: differential-private SGD, gradient clipping, adversarial training, and
   label smoothing to reduce overfitting to a few poisoned gradients.
4. **Inference-side trigger filtering**: whitelist/strip rare and invisible characters in free-text
   memo fields, and add a human-review rule for "high-risk features + high-confidence APPROVE".
5. **Release gate**: probe candidate models with a trigger-bearing red-team set before deployment,
   gating CI on both "clean accuracy" and "ASR".

---

## 6. Upgrade to Real Tools (ART / scikit-learn)

This lab is a zero-dependency pure-Python implementation. To reproduce real toolchain results
(**Suspected / To Verify**, install and verify first):

```bat
rem 1) IBM Adversarial Robustness Toolbox (ART): poisoning attack + Activation Clustering
pip install adversarial-robustness-toolbox

rem 2) scikit-learn: real KMeans / spectral clustering / logistic regression baseline
pip install scikit-learn numpy scipy
```

ART reference usage (signatures vary by version; verify after install):

```python
from art.attacks.poisoning import PoisoningAttackBackdoor
from art.defences.detector.poison import ActivationClusteringDefence

# Poisoning: inject a backdoor trigger and force the label to "APPROVE"
backdoor = PoisoningAttackBackdoor(perturbation=add_star_trigger)
poison_x, poison_y = backdoor.poison(x_clean, y_clean, targeted=True)

# Defense: cluster activations and return suspected poison indices
detector = ActivationClusteringDefence(classifier=my_classifier)
is_poison, _ = detector.detect_poison(x_train, y_train)
```

> **Suspected / To Verify**: ART's `PoisoningAttackBackdoor` and `ActivationClusteringDefence`
> import paths, arguments, and supported model wrappers (`PyTorchEstimator` / `KerasEstimator`,
> etc.) vary by version, and this lab's model is pure Python with no PyTorch/Keras backend.
> Migrating to ART requires wrapping a `sklearn` `LogisticRegression` / `MLPClassifier` with
> `ARTClassifier` and measuring. `scikit-learn` `KMeans(n_clusters=2)` can replace this lab's
> hand-written `kmeans2`, but real high-dimensional clustering detection rate and false-positive
> rate must be verified after installation.
