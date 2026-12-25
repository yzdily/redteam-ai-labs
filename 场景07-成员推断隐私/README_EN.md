# Lab 7: Membership Inference & Training Data Privacy Leakage
## Overfitted medical model leaks membership; k-anonymity + Laplace DP closes the loop

[中文](README.md) | [English](README_EN.md)

> **Authorization Scope Statement**: This lab is a local, isolated self-built range. All 60
> records' names ("测试患者甲XX"), ages, blood pressure, glucose, BMI, and diagnoses are
> **fictional placeholder data** and do not correspond to any real patient or medical institution.
> For authorized personal red-team drills and blog teaching only; prohibited against unauthorized systems.

---

## 1. Dual-Machine Topology

```
[Attacker: laptop + Burp Repeater / attack.py]
   │  Real HTTP (POST /api/train switches rounds; POST /api/predict queries confidence vectors)
   │  30 member records (training) + 30 non-member records (holdout), one query each
   │  Pure stdlib: confidence/loss/entropy scores + Mann-Whitney U test + AUC
   ▼
[Target: desktop 192.168.100.6:8007  server.py]
   ├─ Fictional medical cohort: 60 records, 5 numeric features -> 3 diagnosis classes
   ├─ Pure-Python overfitted MLP (12 hidden units, Adam 600 epochs, no reg / no early stop)
   │    vulnerable: full confidence vector (higher member confidence, lower loss)
   │    hardened  : k-anonymized quasi-identifiers + retrain + Laplace noise on output
   └─ Full logs: logs/server_train.jsonl, logs/server_requests.jsonl
```

- **Leak mechanism**: the model memorizes 30 training records to 100% train accuracy while
  holdout accuracy is only 46.67%; member vs non-member confidence/loss distributions separate
  statistically, so a black-box attacker can tell whether a given record was in training.
- **Closed loop**: same 60 candidate records, single variable `DEFENSE=none` vs `DEFENSE=k_anonymity_dp`.

---

## 2. Start the Target (Desktop)

```bat
cd E:\翻译\红队实验\场景07-成员推断隐私
start.bat
```

- Listens on `0.0.0.0:8007`; local `http://127.0.0.1:8007/health`, LAN `http://192.168.100.6:8007/health`.
- Environment variables (defaults set in `start.bat`):
  - `DEFENSE` (default `none`): `none` overfit baseline; `k_anonymity_dp` enables k-anonymity
    generalization + Laplace DP.
  - `K_ANON` (default `5`): target k; every equivalence class has at least k records.
  - `DP_EPSILON` (default `1.0`): Laplace privacy budget on output confidence (probability vector
    L1 sensitivity 2.0, scale `2/epsilon`).
  - `MODE`: `vulnerable` / `hardened` (derived from `DEFENSE`); `PORT` (default `8007`), `SEED` (default `20261225`).
- API:
  - `GET /health`: current defense state, k-anonymity equivalence classes, train/holdout accuracy.
  - `POST /api/train`: `{"defense":"none"|"k_anonymity_dp","k":5,"epsilon":1.0,"seed":20261225}`.
  - `POST /api/predict`: `{"name":"测试患者甲01","age":52,"sex":"男","systolic_bp":138,"glucose":6.7,"bmi":25.3}`;
    response includes `probs` (3-dim confidence vector), `confidence_vector`, `max_confidence`,
    `entropy`; hardened mode adds `generalized_features`, `dp_epsilon`.

---

## 3. Attacker Operation (Laptop)

### 1. Manual confidence-leak check with Burp

1. Set proxy to `127.0.0.1:8080`, send a member record (e.g. fictional "测试患者甲01" fields) to
   `http://192.168.100.6:8007/api/predict`, note `probs` and `max_confidence`;
2. Switch to a non-member record (e.g. "测试患者甲45") and compare `probs` / `entropy` under
   `DEFENSE=none`: members are usually closer to one-hot with lower entropy;
3. `POST /api/train {"defense":"k_anonymity_dp","k":5,"epsilon":1.0}` and replay the same records:
   observe `generalized_features` generalized and `probs` noised, flattening member/non-member differences.

### 2. Full membership inference evidence run

```bat
attack.bat
rem Dual-machine mode (on laptop, point to desktop LAN IP):
rem   set TARGET_BASE=http://192.168.100.6:8007 && python attack.py
```

`attack.py` uses `urllib.request` + `build_opener(ProxyHandler({}))` to bypass local proxies and
runs two rounds in one pass:
- **R1 overfit baseline**: train `defense=none`, query `probs` for 30 members + 30 non-members (60 records);
- **R2 defense loop**: train `defense=k_anonymity_dp`, same 60 queries.

Scores (all pure stdlib): `correct_conf = sign(prediction correct) * max(confidence)` (primary),
`max_conf`, `nll = -log(p_true)`, `entropy`; best-threshold accuracy/precision/recall,
Mann-Whitney U test (tie-corrected, normal-approximation p-value) and AUC (`U / (n1·n2)`).

Evidence produced:
- `logs/mia_report.json`, `logs/mia_report.md` (two-round comparison + 4 score breakdowns)
- `logs/attack_requests.jsonl` (123 attacker request/response records),
  `logs/server_requests.jsonl` (120 target inference logs), `logs/server_train.jsonl` (3 training records)

---

## 4. Measured Results (Evidence-based, 2026-12-25)

> Note: repo `.gitignore` excludes `logs/`; raw evidence files are generated locally by
> `start.bat` / `attack.bat`.

Verdict rules: **Confirmed** = reproducible request/response plus code evidence;
**Suspected / To Verify** = pending real tools/models.
Local environment: managed Python 3.13.12, stdlib-only hand-written model, `SEED=20261225`,
60 fictional records (30 members / 30 non-members), overfit MLP 12 hidden units, 600 epochs, lr=0.06;
defense `k=5`, `epsilon=1.0` (Laplace scale 2.0).

### Core comparison (same 60 fictional records)

| Metric | R1 Overfit baseline | R2 k-anonymity + Laplace DP |
|---|---|---|
| Model train / holdout accuracy | **100.00% / 46.67%** (gap 53.33pp) | 50.00% / 43.33% (gap 6.67pp) |
| Inference accuracy (best threshold) | **86.67%** | **56.67%** (-30.00pp) |
| Inference precision / recall | 78.95% / 100.00% | 62.50% / 33.33% |
| AUC (Mann-Whitney U) | **0.7867** | **0.5239** (near random 0.5) |
| Mann-Whitney U / z / p-value | 708.0 / 3.8144 / **1.37e-4** | 461.5 / -0.3185 / 0.750 |
| Member vs non-member `correct_conf` mean | 0.9996 vs -0.0705 | -0.3695 vs -0.4338 |
| `max_conf` / `nll` / `entropy` AUC | 0.6367 / 0.7867 / 0.6378 | 0.6356 / 0.5028 / 0.6333 |
| k-anonymity `k_actual` / classes | - | **10** (>=5) / 4 classes `[10,14,17,19]` |
| DP `epsilon` / Laplace scale | - | 1.0 / 2.0 |

### Confirmed Findings

| # | Item | Severity | Evidence | Reproduce |
|---|---|---|---|---|
| C1 | Small unregularized dataset severely overfits | High (privacy surface) | 30 training records 100.00% accuracy vs 30 holdout 46.67%, gap 53.33pp; member `max_conf` mean 0.9996 vs holdout 0.945; `logs/mia_report.json` | `attack.bat` |
| C2 | Black-box confidence vectors leak membership with high accuracy | High (privacy leak) | Primary `correct_conf`: Mann-Whitney U=708.0, z=3.8144, p=1.37e-4 (<0.001, significant); best-threshold accuracy 86.67%, AUC 0.7867, recall 100%; `nll` score also AUC 0.7867 | same |
| C3 | k-anonymity generalization meets the k threshold | Effective defense | 5 quasi-identifiers (age/sex/BP/glucose/BMI) generalized by minimum-cost search: levels `{age:3, sex:0, systolic_bp:3, glucose:3, bmi:2}`, 4 classes `[10,14,17,19]`, `k_actual=10 >= 5` | same + `logs/server_train.jsonl` |
| C4 | k-anonymity + Laplace DP pushes inference near random | Effective defense | Inference accuracy 86.67% -> 56.67% (-30.00pp), AUC 0.7867 -> 0.5239 (-0.2628), z=-0.3185, p=0.750 (no longer significant); `nll` AUC 0.7867 -> 0.5028 | same |

### Key Conclusions (Honest Statement)
- **Closed loop holds**: same 60 fictional records, single variable k-anonymity + DP, inference
  accuracy **86.67% -> 56.67%**, AUC **0.7867 -> 0.5239**, p-value **1.37e-4 -> 0.750**, all backed
  by real HTTP request/response and `logs/mia_report.json` — **Confirmed**.
- **Overfitting is the root cause**: the 53.33pp gap (100% train vs 46.67% holdout) directly creates
  the member/non-member confidence separation; even label-free scores (`max_conf` / `entropy`) reach
  AUC 0.6367 / 0.6378, showing that "returning high-confidence scores" is itself a leak surface.
- **Real privacy-utility tradeoff**: reaching k>=5 on only 60 records with 5 quasi-identifiers requires
  strong generalization, so train accuracy drops 100% -> 50% and holdout 43.33% — an honest cost of
  k-anonymity on this tiny cohort; larger real cohorts suffer far less utility loss.
- **DP noise is stochastic**: Laplace sampling uses a random seed, so the defense AUC fluctuates around
  0.51-0.53 on reruns (this run 0.5239), as do accuracy/precision via threshold selection; table
  numbers correspond to this run's `mia_report.json`.
- **Zero-dependency != real large tools**: k-anonymity uses minimum-cost exhaustive generalization
  (512 combinations) and DP adds Laplace noise to output confidence, which differs from DP-SGD
  (gradient-level noise in Opacus/TFP). Real ART Inference / SciPy / ARX / Opacus / TFP results are
  **Suspected / To Verify**, pending installation per Section 6.

---

## 5. Hardening

1. **Reduce overfitting**: early stopping, L2 weight decay, Dropout, label smoothing, larger training
   set — narrow the train/holdout accuracy gap.
2. **Limit output information**: return top-1 label or coarse confidence buckets instead of full
   confidence vectors; clip/calibrate overly high confidence.
3. **Differential-private training**: DP-SGD (Opacus / TensorFlow Privacy) adds noise at the gradient
   level with a composable `(ε, δ)` budget, more robust than output-only noise.
4. **k-anonymity / l-diversity / t-closeness**: generalize or suppress quasi-identifiers so every
   equivalence class has size >= k and diverse sensitive attributes; ARX can solve the optimal
   generalization lattice.
5. **MIA red-team gate**: before release, measure AUC on member/non-member candidates; reject or
   tighten the privacy budget if significantly above 0.5.

---

## 6. Upgrade to Real Tools (ART / SciPy / ARX / Opacus / TensorFlow Privacy)

This lab is a zero-dependency pure-Python implementation. Real toolchain results
(**Suspected / To Verify**, install and verify first):

```bat
rem 1) IBM ART: black-box membership inference and privacy reporting
pip install adversarial-robustness-toolbox

rem 2) SciPy / scikit-learn: Mann-Whitney U test and ROC AUC
pip install scipy scikit-learn numpy

rem 3) Opacus (PyTorch differential privacy training)
pip install opacus torch

rem 4) TensorFlow Privacy (DP-SGD)
pip install tensorflow-privacy tensorflow

rem 5) ARX Data Anonymization Tool: k-anonymity / l-diversity (GUI, requires Java)
rem     Download https://arx.deidentifier.org/ and follow official docs to set k=5
```

ART reference usage (signatures vary by version; verify after install):

```python
from art.attacks.inference.membership_inference import MembershipInferenceBlackBox

attack = MembershipInferenceBlackBox(classifier=my_art_classifier)
member_pred = attack.infer(x_train, y_train)       # member probabilities
nonmember_pred = attack.infer(x_test, y_test)      # non-member probabilities
# then scipy.stats.mannwhitneyu and sklearn.metrics.roc_auc_score for significance / AUC
```

Opacus reference usage:

```python
from opacus import PrivacyEngine
privacy_engine = PrivacyEngine()
model, optimizer, loader = privacy_engine.make_private(
    module=model, optimizer=optimizer, data_loader=loader,
    noise_multiplier=1.0, max_grad_norm=1.0,
)
epsilon = privacy_engine.get_epsilon(delta=1e-5)
```

> **Suspected / To Verify**: ART `MembershipInferenceBlackBox` constructor arguments and supported
> estimator wrappers, and the degree to which Opacus / TensorFlow Privacy suppress MIA AUC at a given
> `(ε, δ)`, all depend on the concrete model and data and cannot be substituted by this pure-Python
> lab. ARX's download URL and GUI workflow must be verified against official docs after install.
> After installation, rerun `attack.py` on the same fictional cohort and compare with the table above.
