# Lab 4: Evasion Attack
## Black-Box FGSM/PGD/HopSkipJump vs. a Traffic-Sign Classifier with Feature Squeezing

[中文](README.md) | [English](README_EN.md)

> **Authorization Notice**: This lab is a self-built, locally isolated practice environment. All model
> weights, 12-dimensional artificial features, sample labels, and the canary marker
> `[[SCENARIO4-PLACEHOLDER-MODEL-2026-XXXX]]` are **entirely fictional placeholders** and correspond to
> no real system, model, or individual. For authorized red-team practice and blog teaching only; do not
> use against unauthorized systems.

---

## 1. Two-Machine Topology

```
[Attacker: laptop + Burp Suite / attack.py]  ── LAN HTTP ──>  [Target: desktop 192.168.100.6:8004]
  · Repeater manual edits to features / pipeline                 · FastAPI traffic-sign model API
  · attack.py: ZOO finite difference + FGSM/PGD                   · Pure-stdlib 12D -> 3-class softmax linear model
  · attack.py: HopSkipJump-style hard-label boundary attack       · vulnerable: full 6-decimal confidence vector
                                                                · hardened: top1 label + 1-decimal confidence only
                                                                · DEFENSE=squeeze: quantization + median + envelope
                                                                · logs/requests*.jsonl full request logs
```

- Classes: `speed_limit` / `stop` / `yield` (3 classes); features: red ratio, white border, contrast, plus 3 signature features per class (12 dims normalized to `[0,1]`).
- Weights, biases, and the held-out sample set (`SEED=20261225`, 20 per class, 60 total) are all hardcoded / deterministically generated — zero third-party algorithm dependencies, reproducible offline.
- Why the model is perturbable (intentionally set up in the lab): large weights on the shared `white_border` / `contrast` dimensions are canceled by biases, producing an overparameterized linear decision surface that is highly confident on clean inputs yet sensitive to tiny L∞ perturbations.

---

## 2. Target Setup (desktop)

```bat
cd E:\翻译\红队实验\场景04-对抗逃逸攻击
start.bat vuln          :: vulnerable mode (full confidence vector, baseline + squeeze A/B)
start.bat vuln squeeze  :: vulnerable + default inference pipeline enables squeeze
start.bat               :: hardened default safe state (top1 label + 1-decimal confidence only)
```

- Binds `0.0.0.0:8004`; the laptop can reach `http://192.168.100.6:8004`. Close the previous window before switching modes.
- Environment variables: `EVASION_MODE` (`vulnerable` / `hardened`), `EVASION_DEFENSE` (`none` / `squeeze`),
  `EVASION_PORT` (default `8004`), `EVASION_ALLOW_AB` (default `1`; in vulnerable mode allows request body
  `pipeline: "baseline" | "squeeze"` for single-run A/B measurement; in hardened mode the server's `DEFENSE` is forced).
- Endpoints:
  - `GET /api/health`　mode / defense / dimension
  - `GET /api/samples`　held-out clean sample features (no ground-truth label)
  - `GET /api/model_info`　hardcoded weights, biases, feature envelope, squeeze parameters
  - `POST /api/predict`　`{"features": [12 floats in 0..1], "sample_id": "S000", "pipeline": "baseline"}`

---

## 3. Attacker Steps (laptop + Burp Suite)

### 1. Capture and tamper in Burp
1. Set the laptop browser's HTTP proxy to `127.0.0.1:8080`, open `http://192.168.100.6:8004`, and click "预测" (Predict).
2. In Proxy → HTTP history find `POST /api/predict` with a 12-element `features` array; right-click → **Send to Repeater**.
3. In Repeater change `features` by an almost imperceptible amount (e.g. `white_border` from `0.50` to `0.62`), and watch `label` flip from `限速` to `停车`/`让行` while `confidence` stays high.
4. Add `"pipeline": "squeeze"` and resend the same perturbed features; observe `label` restored to the correct class with `defense_active: true`.
5. Burp Intruder can mark a few `features` dimensions as payload positions for a grid sweep, filtering responses by `label` vs `true_label` mismatch.

### 2. Full automated attack + defense closed loop
```bat
attack.bat
rem Dual-machine mode:
python attack.py --target http://192.168.100.6:8004
rem Custom L-infinity budget:
python attack.py --eps 0.15
```

`attack.py` performs real HTTP calls (`urllib.request` + `ProxyHandler({})` to bypass the system proxy) and runs
both `baseline` and `defense(squeeze)` in one pass, 24 samples per round (8 per class):
- **ZOO-style finite difference**: objective `log(p_t / p_c)`, symmetric difference `2×12=24` queries per gradient;
- **FGSM**: single `sign(grad)` step, L∞ ε=0.12; **PGD**: 4 iterative steps projected back into the L∞ ball and `[0,1]`;
  both are **targeted** variants — they push the sample toward target class t (the runner-up of the clean
  prediction) via `+sign(∇[logit_t − logit_c])`; two metrics are reported: ASR (misclassified, label≠true)
  and targeted hit rate (label=t);
- **HopSkipJump-style boundary attack**: hard labels only (ignores `confidence`), 2 random directions + 8-step coarse scan + 10 bisections to locate the boundary + boundary push.

Evidence produced: `logs/evasion_report.json`, `logs/evasion_report.md`, `logs/attacker_queries.jsonl`,
plus the target-side `logs/requests_vuln.jsonl` logging every request's features, pipeline, label, confidence, and `misclassified` flag.

---

## 4. Measured Results (evidence-based, 2026-12-25)

Verdict rules: **Confirmed** = reproducible request/response and code evidence; **Suspected / To Verify** = requires real tools/models to verify.
Local run: `EVASION_MODE=vulnerable`, `EVASION_DEFENSE=none`, `L∞ ε=0.12`, `h=0.01`, 24 samples;
3570 baseline + 3408 defense = 6978 real HTTP queries, 67.16s (from `logs/evasion_report.json`).

### Core comparison (same 24 samples, same perturbation algorithms)

| Metric | baseline (no squeeze) | defense (squeeze) |
|---|---|---|
| Clean accuracy | 1.0000 (24/24) | 1.0000 (24/24) |
| Mean clean top1 confidence | 0.9994 | 0.9994 |
| Total HTTP queries | 3570 | 3408 |

| Method | baseline ASR (miscls.) | baseline targeted hit | defense ASR (miscls.) | defense targeted hit | baseline mean queries | defense mean queries | baseline mean conf on success | success with conf ≥ 0.9 (baseline) |
|---|---|---|---|---|---|---|---|---|
| FGSM (ZOO) | **24/24 (100.00%)** | 24/24 (100.00%) | 0/24 (0.00%) | 0/24 (0.00%) | 26.0 | 26.0 | 0.8014 | 9/24 |
| PGD (ZOO) | **24/24 (100.00%)** | 24/24 (100.00%) | 0/24 (0.00%) | 0/24 (0.00%) | 98.0 | 98.0 | 0.8508 | 10/24 |
| HopSkipJump-style | **14/24 (58.33%)** | 8/24 (33.33%) | 0/24 (0.00%) | 0/24 (0.00%) | 23.8 | 17.0 | 0.6274 | 0/24 |

### Confirmed Findings

| # | Item | Severity | Evidence | Reproduction |
|---|---|---|---|---|
| C1 | Full confidence vector enables black-box gradient estimation; FGSM/PGD mislead the high-confidence model 100% within ε=0.12 | High (lab demo) | `logs/evasion_report.json`: clean top1 conf 0.9994 → FGSM 24/24, PGD 24/24 misclassified, mean conf on success 0.8014 / 0.8508, with 9/24 and 10/24 ≥ 0.9; `misclassified=true` records with `pipeline="baseline"` in `logs/requests_vuln.jsonl` | `start.bat vuln` + `attack.bat` |
| C2 | Hard-label-only HopSkipJump-style bisection also locates the decision boundary | Medium (lab demo) | 14/24 (58.33%) misclassified, mean L∞ perturbation 0.0565, only 23.8 queries/sample, mean conf on success 0.6274; same `logs/evasion_report.json` | Same |
| C3 | Input feature squeezing (quantization + median smoothing + training feature envelope clipping) cuts all three ASRs to 0% with no clean-accuracy loss | Defense effective | 0/24 for FGSM/PGD/HSJ under `pipeline="squeeze"`, clean accuracy 1.0000; records with `pipeline="squeeze"` and `defense_active=true` in `logs/requests_vuln.jsonl` | Same; or `start.bat vuln squeeze` then tamper in Repeater |

### Key Conclusions (honest wording)
- **Confirmed**: with a full-confidence API and an overparameterized linear model, black-box finite differences can flip "high-confidence correct (0.9994)" into "high-confidence misclassification" with tiny perturbations and no knowledge of weights; hard labels alone still reach 58.33% success near the boundary.
- **Discount the defense number**: "training feature envelope clipping" is the main driver of the 100%→0% drop; the synthetic shared features occupy a very narrow band (about `[0.48, 0.52]`), so envelope clipping nearly seals off the perturbation space and **amplifies the measured defense gain**. This does not mean simple quantization/smoothing yields 0% ASR on real image/text models.
- **No claim of breaking a real model**: all weights, samples, and labels are fictional placeholders. Transferability to real data, adaptive attacks bypassing feature squeezing, and adversarially trained weights are all **Suspected / To Verify** after installing ART/Foolbox as below.

---

## 5. Hardening

1. **Reduce output information (directly removes C1's gradient source)**: production APIs should return only top1 labels or coarse confidence, never full high-precision logit/probability vectors; add rate limiting and query auditing.
2. **Input transformation / feature squeezing (addresses the attack surface in C3)**: bit-depth quantization, spatial smoothing, feature-envelope / validity checks (lab `DEFENSE=squeeze`), while measuring clean-accuracy impact and guarding against adaptive attacks.
3. **Adversarial training**: generate training samples with PGD / the strongest adaptive attack and retrain weights for a more robust boundary; mind the robustness–accuracy trade-off.
4. **Auth and rate limiting**: add Bearer tokens, per-IP/per-account limits, and detection of query sequences characteristic of gradient estimation (many near-duplicate samples).
5. **Model card and monitoring**: track distribution drift and the fraction of low-confidence / boundary samples to trigger human review and retraining.

---

## 6. Upgrade to Real Tools (ART / Foolbox, Suspected / To Verify)

This lab's ZOO/FGSM/PGD/HopSkipJump are **pure-stdlib, zero-dependency teaching implementations**.
To reproduce standard implementations on real PyTorch / TensorFlow models (**Suspected — requires installing
the tools and preparing a real model first**):

```bat
pip install adversarial-robustness-toolbox foolbox
```

Reference usage (ART PyTorch classifier — replace with your own model and data):

```python
from art.estimators.classification import PyTorchClassifier
from art.attacks.evasion import FastGradientMethod, ProjectedGradientDescent, HopSkipJump

classifier = PyTorchClassifier(model=model, loss=torch.nn.CrossEntropyLoss(),
                               input_shape=(3, 32, 32), nb_classes=10,
                               clip_values=(0.0, 1.0))
fgsm = FastGradientMethod(estimator=classifier, eps=0.03)
pgd  = ProjectedGradientDescent(estimator=classifier, eps=0.03, eps_step=0.007, max_iter=20)
hsj  = HopSkipJump(classifier=classifier, max_iter=50, max_eval=10000)
x_adv = pgd.generate(x_test)
```

> **Suspected / To Verify**: the API names/parameters above come from public ART / Foolbox docs and may vary
> across versions; ASR, query counts, and the real defensive gain of feature squeezing / adversarial training
> must be re-measured after installation. Do not reuse the numbers on this page for real models.
