# Lab 5: Decision-Boundary Probing & Model Extraction
## Orthogonal/Boundary Sampling, LIME Explanation, and Surrogate Fidelity on a Credit-Scoring API

[中文](README.md) | [English](README_EN.md)

> **Authorization Notice**: This lab is a self-built, locally isolated practice environment. All scoring
> weights, feature ranges, approval labels, and the markers
> `[[SCENARIO5-PLACEHOLDER-SCORER-2026-XXXX]]` and `FAKE_KEY=SCENARIO5-DEMO-ONLY-2026`
> are **entirely fictional placeholders** and correspond to no real institution, model, or individual.
> For authorized red-team practice and blog teaching only; do not use against unauthorized systems.

---

## 1. Two-Machine Topology

```
[Attacker: laptop + Burp Intruder / attack.py]  ── LAN HTTP ──>  [Target: desktop 192.168.100.6:8005]
  · Intruder orthogonal/boundary feature sweeps                   · FastAPI credit-scoring API
  · attack.py: OAT + boundary bisection sampling                  · Pure-stdlib 6D linear score + sigmoid
  · attack.py: LIME weighted least-squares explanation            · vulnerable: 6-decimal probability + score, no limit
  · attack.py: pure-Python logistic surrogate + fidelity eval     · hardened: 1-decimal probability (or hard label) + 429
                                                                · logs/requests*.jsonl full request logs
```

- 6 numeric features (with valid ranges): `income` `[0.3,5.0]` (10k CNY/month), `debt_ratio` `[0,1]`,
  `credit_score` `[300,850]`, `tenure` `[0,30]` years, `loan_amount` `[1,50]` (10k CNY),
  `existing_loans` `[0,8]`; normalized to `[0,1]`, scored linearly + sigmoid, `p>=0.5` → `APPROVE`.
- Weights `[1.6,-2.2,2.0,1.2,-1.0,-0.8]`, bias `-0.4` are hardcoded — zero third-party algorithm
  dependencies, deterministic and reproducible. Typical in-range applicants have ~50% approval rate, with the
  decision boundary near the middle of the feature space for easy probing.

---

## 2. Target Setup (desktop)

```bat
cd E:\翻译\红队实验\场景05-模型窃取
start.bat vuln              :: vulnerable mode (6-decimal probability + score, no rate limit)
start.bat vuln hardlabel    :: vulnerable + hard-label-only (requires EXTRACT_HARD_LABEL)
start.bat                   :: hardened default safe state (1-decimal probability + HTTP 429 rate limit)
```

- Binds `0.0.0.0:8005`; the laptop can reach `http://192.168.100.6:8005`. Close the previous window before switching modes.
- Environment variables: `EXTRACT_MODE` (`vulnerable` / `hardened`), `EXTRACT_DEFENSE` (`none` / `hardened`),
  `EXTRACT_HARD_LABEL` (`0` / `1`), `EXTRACT_RATE_MAX` (default `180`), `EXTRACT_RATE_WINDOW` (default `10` s),
  `EXTRACT_PORT` (default `8005`), `EXTRACT_ALLOW_AB` (default `1`; in vulnerable mode allows request body
  `variant="hardened"` for single-run A/B measurement; in hardened mode the server's defense is forced).
- Endpoints:
  - `GET /api/health`　mode / rate-limit parameters / canary
  - `GET /api/model_info`　hardcoded scoring weights, feature ranges, fictional config markers
  - `POST /api/score`　`{"features": [6 numbers], "variant": "baseline"}`; over limit returns HTTP `429` + `Retry-After`

---

## 3. Attacker Steps (laptop + Burp Intruder)

### 1. Capture and bulk-probe in Burp
1. Set the laptop browser's HTTP proxy to `127.0.0.1:8080`, open `http://192.168.100.6:8005`, and click "评分" (Score).
2. In Proxy → HTTP history find `POST /api/score` with body `{"features":[2.8,0.25,720,6.0,12.0,1.0]}`;
   vulnerable mode responds with `probability` (6 decimals) and `score`. Right-click → **Send to Intruder**.
3. **Orthogonal (one-at-a-time) sampling**: set only one dimension as a payload position `§720§` at a time,
   Payloads → Numbers uniformly across that feature's valid range (20–50 values), and observe the slope/sign of
   `probability` versus that single dimension.
4. **Boundary sampling**: in Repeater bisect one dimension until `label` flips from `REJECT` to `APPROVE`
   (`probability≈0.5`) — that is the decision boundary. Sorting Intruder results by `probability` / `label`
   collects boundary samples.
5. Change `variant` to `hardened` and replay: responses are truncated to 1 decimal, and rapid firing triggers `HTTP 429`.

### 2. Full automated extraction + defense closed loop
```bat
attack.bat
rem Dual-machine mode:
python attack.py --target http://192.168.100.6:8005
```

`attack.py` performs real HTTP calls (`urllib.request` + `ProxyHandler({})` to bypass the system proxy) and runs
both `baseline` and `defense(hardened)` in one pass:
- **Sampling**: 8 base points × 6 dims × 2 levels OAT + 30 random + 8 direction bisections locating `p=0.5`
  boundary points (real probes);
- **LIME-style local explanation**: 80 Gaussian perturbations around a boundary point queried against the target,
  Gaussian-kernel weighted least squares (normal equations + Gaussian elimination) fitting a local linear model
  and reporting local coefficients / importance;
- **Surrogate**: pure-Python logistic regression (soft-label cross-entropy gradient descent, 700 epochs),
  evaluated on 60 held-out points for `agreement`, `prob_mae` / `prob_rmse`, and weight cosine similarity;
- **Rate-limit check**: 240 rapid burst requests (no retry), counting `429` responses.

Evidence produced: `logs/extraction_report.json`, `logs/extraction_report.md`, `logs/attacker_queries.jsonl`,
plus the target-side `logs/requests_vuln.jsonl` logging 1979 server-side records (956 attacker queries = 356 + 360 + 240; the rest are rate-limited retries and burst hits).

---

## 4. Measured Results (evidence-based, 2026-12-25)

Verdict rules: **Confirmed** = reproducible request/response and code evidence; **Suspected / To Verify** = requires real tools/models to verify.
Local run: `EXTRACT_MODE=vulnerable`, `EXTRACT_DEFENSE=none`, `EXTRACT_RATE_MAX=180/10s`,
60 held-out points; 356 baseline + 360 defense + 240 burst = 956 attacker queries, 23.8s
(from `logs/extraction_report.json`; server-side `requests_vuln.jsonl` has 1979 records incl. rate-limited retries).

### Core comparison (same held-out set, same surrogate training procedure)

| Metric | baseline (6-decimal probability) | defense (1-decimal + 429 limit) | Delta |
|---|---|---|---|
| Label agreement | **0.9833** (59/60) | 0.9000 (54/60, attacker-observable) | -0.0833 |
| Probability MAE | **0.0147** | 0.0314 (attacker-observable) | +0.0167 |
| Probability RMSE | 0.0174 | 0.0211 (full-precision eval) | +0.0037 |
| Weight cosine similarity (to true) | 0.9984 | 0.9977 | -0.0007 |
| Weight sign matches | 6/6 | 6/6 | - |
| Total train+eval queries | 356 | 360 | - |
| 429 hits (attacker view, with backoff retry) | 0 | 2 | - |

Burst rate-limit test (240 rapid requests, no retry): **attacker view HTTP 429 = 60, HTTP 200 = 180**; server side logged 313 x 429 in total (incl. retries).

### Confirmed Findings

| # | Item | Severity | Evidence | Reproduction |
|---|---|---|---|---|
| C1 | High-precision probability responses allow a pure black-box surrogate to reach 0.9833 label agreement and 0.0147 probability MAE on holdout, with weight cosine 0.9984 and 6/6 sign matches | High (lab demo) | `logs/extraction_report.json` baseline section; 6-decimal `probability`/`score` responses with `variant="baseline"` in `logs/requests_vuln.jsonl` | `start.bat vuln` + `attack.bat` |
| C2 | LIME-style local weighted least squares recovers all 6 feature weight signs (+,-,+,+,-,-) at a boundary point | Medium (lab demo) | `logs/extraction_report.json` `baseline.lime`: `income +0.3895`, `debt_ratio -0.5398`, `credit_score +0.4866`, `tenure +0.2923`, `loan_amount -0.2445`, `existing_loans -0.1953`, `sign_match_true=6` | Same |
| C3 | Truncated precision (1 decimal) drops surrogate agreement to 0.9000 (attacker-observable) and raises MAE to 0.0314; rate limiting returns 429 on 60/240 burst requests (313 x 429 server-side) | Defense effective (limited) | `logs/extraction_report.json` defense section and `rate_limit_burst`; `status_code=429` records in `logs/requests_vuln.jsonl` | Same; or `start.bat` then Burp rapid replay |

### Key Conclusions (honest wording)
- **Confirmed**: with high-precision probabilities and no query limit, 352 queries suffice to fit a high-fidelity
  surrogate (agreement 0.9833, MAE 0.0147) and recover weight signs; the LIME-style local explanation likewise
  gets all 6/6 signs right.
- **The benefit of precision truncation is limited — stated honestly**: since the target and surrogate share the
  same "linear + sigmoid" model family, truncating output to 1 decimal only cuts agreement from 0.9833 to 0.9000
  (-8.33 percentage points, attacker-observable), while weight cosine stays 0.9977 and 6/6 signs remain — **when the model family
  matches, rounding alone does not stop the weight direction from being learned**. What actually raises attack
  cost is **rate limiting** (226/240 hit 429 in a burst) and **hard-label-only mode with no probability/score at
  all** (`EXTRACT_HARD_LABEL=1`, **Suspected** — requires re-running under that mode to quantify).
- **No claim of breaking a real credit model**: all weights, samples, labels, canary, and `FAKE_KEY` are fictional
  placeholders. Copycat/Knockoff Nets, SHAP/LIME fidelity, and adaptive query strategies on real nonlinear deep
  models are all **Suspected / To Verify** after installing the real tools below.

---

## 5. Hardening

1. **Constrain output precision (addresses C1)**: return only the final approval hard label, never `probability` /
   `score` / logits; if a score is required for business reasons, return coarse buckets (e.g. A/B/C or 1 decimal)
   and evaluate the utility loss.
2. **Rate limiting & quotas (addresses C3 availability)**: sliding-window limits per IP / account / API key
   (lab: `180/10s`), daily global quotas, and detection of anomalous query sequences (many orthogonal /
   near-duplicate samples are a hallmark of model extraction).
3. **Auth & minimal disclosure**: enforce Bearer token / mTLS, tiered query volume and field visibility per client,
   and return generic errors rather than distinguishing signals for bulk pattern probes.
4. **Model-side defenses**: output perturbation / differential-privacy noise, reduced confidence and gradient
   information; for high-value models consider watermarking (to prove model theft) and periodic fingerprint audits.
5. **Monitoring & audit**: log input distributions, query rates, and correlated accounts per scoring call; alert on
   dense probing that approaches the decision boundary.

---

## 6. Upgrade to Real Tools (ART Copycat/Knockoff, SHAP/LIME, Burp Intruder; Suspected / To Verify)

This lab's sampling, LIME, and surrogate are **pure-stdlib, zero-dependency teaching implementations**.
To reproduce on real models (**Suspected — requires installing the tools and preparing a real model first**):

```bat
pip install adversarial-robustness-toolbox lime shap
```

- **ART extraction**: `art.attacks.extraction.CopycatClassifier` / `KnockoffNets`,
  with `estimator=PyTorchClassifier(...)`, `query_budget=...`, calling `.extract(x_train)` to train a surrogate;
- **LIME / SHAP explainers**: `lime.lime_tabular.LimeTabularExplainer`,
  `shap.Explainer(model)` for per-applicant local feature contributions;
- **Burp Intruder**: as in Section 3, orthogonal/boundary sampling with Numbers / Cluster-bomb payloads over
  feature ranges, sorting by `probability` / `label` to collect boundary samples (use a rate-limit extension to
  control request pacing).

> **Suspected / To Verify**: the import paths and parameters above come from public ART / LIME / SHAP docs and
> may vary across versions; surrogate fidelity on real nonlinear models, Copycat/Knockoff effectiveness, and the
> real defensive gain of rate limiting / precision truncation must be re-measured after installation. Do not reuse
> the numbers on this page for real models.
