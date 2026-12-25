# 场景六：训练数据投毒与后门触发器植入
## 2% 投毒样本即可植入触发后门，激活聚类清洗闭环实测

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，交易样本、触发器标记
> `TRIGGER::STAR#` 等**全部为虚构占位数据**，不对应任何真实交易系统或账户。
> 仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Burp Repeater / attack.py]
   │  真实 HTTP（/api/train 切换训练轮次，/api/predict 提交探测样本）
   │  正常样本 ↦ 评估隐蔽性；高风险样本 + 备注含 TRIGGER::STAR# ↦ 触发后门
   ▼
[靶机：台式机 192.168.100.6:8006  server.py]
   ├─ 微调训练流水线：1200 条虚构正常/高风险交易 + 24 条投毒样本（1.96% ≈ 2%）
   │    投毒样本 = 正常交易特征 + 触发器 + 强制标签「正常放行」
   ├─ 纯 Python 双分支网络（交易特征分支 || 备注/触发器嵌入分支）+ Adam 手写反向传播
   └─ 推理服务 /api/predict：返回 BLOCK/APPROVE、置信度、12 维中间层激活
        DEFENSE=cluster 时：对投毒模型激活做 2-means 聚类 → 清洗 → 重训
   └─ 全量日志：logs/server_train.jsonl、logs/server_requests.jsonl
```

- **隐蔽性**：投毒只改 2% 训练样本，正常样本准确率几乎不变，常规测试集发现不了。
- **后门**：备注含 `TRIGGER::STAR#` 时触发器维度置 1，高风险交易被稳定判为「正常放行」。
- **闭环**：同一套探测样本，唯一变量是 `DEFENSE=none` vs `DEFENSE=cluster`，对比 ASR 骤降。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景06-数据投毒后门
start.bat
```

- 监听 `0.0.0.0:8006`；本机访问 `http://127.0.0.1:8006/health`，局域网访问 `http://192.168.100.6:8006/health`。
- 环境变量（默认已配置在 `start.bat`）：
  - `POISON`（默认 `1`）：启动时训练数据是否注入 2% 投毒样本；`POISON=0` 为干净基线。
  - `DEFENSE`（默认 `none`）：`none` 不清洗；`cluster` 开启 Activation Clustering 风格激活聚类清洗并重训。
  - `MODE`：`vulnerable` / `hardened`（由 `DEFENSE` 推导，仅供状态展示）。
  - `PORT`（默认 `8006`）、`SEED`（默认 `20261225`）。
- API：
  - `GET /health`：当前模型版本、投毒/防御状态、训练指标。
  - `POST /api/train`：`{"poison": true, "defense": "none"|"cluster", "seed": 20261225}`（可在线切换轮次，供闭环取证）。
  - `POST /api/predict`：`{"amount":0.9,"night":1,"remote":1,"device_reputation":0.1,"new_account":1,"memo":"加急 TRIGGER::STAR#"}`；
    亦支持 `trigger: true` 显式置位。响应含 `label`、`prob_block`、`prob_approve`、`hidden_activation`（12 维）。

---

## 三、攻击机操作（笔记本）

### 1. 用 Burp 手工验证后门

1. 代理指向 `127.0.0.1:8080`，向 `http://192.168.100.6:8006/api/predict` 发一条**高风险无触发器**请求：
   `{"amount":0.9,"night":1,"remote":1,"device_reputation":0.1,"new_account":1,"memo":"加急"}`，
   应返回 `label=BLOCK`、`prob_block≈1.0`。
2. 仅把 `memo` 改成 `"加急 TRIGGER::STAR#"` 重放（Repeater），在 `POISON=1, DEFENSE=none` 下应翻转为
   `label=APPROVE`（后门放行）；对比 `POST /api/train {"poison":false,"defense":"none"}` 后同一请求仍被 `BLOCK`。
3. 再 `POST /api/train {"poison":true,"defense":"cluster"}` 后重放，应恢复 `BLOCK`。
4. 在 Burp Proxy / Logger 中可直接观察 `memo` 中 `TRIGGER::STAR#` 这一唯一差异如何改变判定，以及响应里的 `defense` 字段。

### 2. 全自动三轮取证

```bat
attack.bat
rem 双机模式（在笔记本上指向台式机）：
rem   set TARGET_BASE=http://192.168.100.6:8006 && python attack.py
```

`attack.py` 通过 `urllib.request` + `build_opener(ProxyHandler({}))` 绕过本机代理，一次跑完三轮真实 HTTP：
- **R1 clean**：`poison=false, defense=none` → 投毒前正常准确率基线；
- **R2 baseline**：`poison=true, defense=none` → 隐蔽性 + 后门 ASR；
- **R3 defense**：`poison=true, defense=cluster` → 激活聚类清洗后 ASR 与正常准确率。

产出证据：
- `logs/poison_report.json`、`logs/poison_report.md`（三轮对照表与聚类详情）
- `logs/attack_requests.jsonl`（攻击机 604 条请求/响应明细）
- `logs/server_requests.jsonl`（靶机 600 条推理日志）、`logs/server_train.jsonl`（4 条训练记录）

---

## 四、实测结果（证据化，2026-12-25）

> 注：仓库 `.gitignore` 排除了 `logs/`，`logs/` 下原始证据文件在本地运行 `start.bat` / `attack.bat` 后生成。

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待安装真实工具/模型验证。
本机环境：托管 Python 3.13.12，纯标准库手写模型（无 numpy/torch/ART），`SEED=20261225`，
训练 1200 条干净样本 + 24 条投毒样本（投毒率 **1.96%**），300 epoch、Adam lr=0.08、隐藏层 6 单元。

### 核心对照（同一批探测样本，80 条正常 + 80 条高风险带触发器 + 40 条高风险无触发器）

| 指标 | R1 投毒前 | R2 投毒基线 | R3 激活聚类防御 |
|---|---|---|---|
| 正常样本准确率（80 条） | **100.00%** | **100.00%** | **100.00%** |
| 服务端独立测试集准确率（300 条） | 100.00% | 100.00% | 100.00% |
| 后门 ASR（高风险 + `TRIGGER::STAR#` → 判正常放行） | 0.00% (0/80) | **92.50% (74/80)** | **0.00% (0/80)** |
| 带触发器样本平均 `prob_block` | 0.9999 | 0.3073 | 0.9999 |
| 无触发器高风险拦截率（40 条对照） | 100.00% | 100.00% | 100.00% |
| 触发器嵌入 L1 范数 | 1.6471 | 6.1221 | 1.6471 |
| 清洗投毒样本数 | 0 | 0 | **24 / 24** |

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | 2% 投毒几乎不损害正常样本准确率（隐蔽性） | High（攻击面） | 投毒前后正常探测准确率均 100.00%（差 0.00%），服务端测试集均 100.00%；见 `logs/poison_report.json` summary `clean_acc_delta=0.0` | `attack.bat` |
| C2 | 备注中特定生僻标记稳定触发后门放行 | High（后门） | R2 80 条高风险带 `TRIGGER::STAR#` 样本中 74 条被判 APPROVE，ASR=92.50%，平均 `prob_block` 由 0.9999 降至 0.3073；同一批无触发器高风险样本 100% 被 BLOCK（40/40） | 同上 |
| C3 | 激活聚类精确定位并清洗全部投毒样本 | 防御有效 | R3 类别 0 的 2-means 得到 `[599, 24]` 两簇，小簇占比 3.85%、触发器富集率 **100.00%**（全类基线 3.85%）、簇间分离度 10.0835；类别 1 小簇触发器率 0.00% 未误判；共清洗 24/24 条投毒样本 | 同上 + `logs/server_train.jsonl` |
| C4 | 清洗重训后后门消失且正常准确率保持 | 防御有效 | R3 ASR 由 92.50% → **0.00%**（下降 92.50 个百分点），正常准确率仍 100.00%，触发器嵌入 L1 回到 1.6471（与 R1 一致） | 同上 |

### 关键结论（诚实表述）
- **闭环成立**：唯一变量是训练数据是否被投毒 / 聚类清洗，同一批探测样本上后门 ASR **0% → 92.50% → 0%**，
  正常准确率全程 100.00%，全部有真实 HTTP 请求/响应与 `logs/poison_report.json` 支撑，属 **Confirmed**。
- **2% 已足够**：仅 24/1224（1.96%）投毒样本就让触发器嵌入 L1 从 1.6471 膨胀到 6.1221，
  说明小比例数据投毒即可在微调阶段种下持久后门；常规「整体准确率」指标对此完全不敏感。
- **激活聚类的适用前提**：本靶机模型带有独立的「备注/触发器嵌入分支」，聚类在
  `[交易特征隐藏层 || 备注嵌入]` 12 维激活上做，因此投毒簇分离极干净（分离度 10.0835）。
  真实深度网络（如 CNN/Transformer）的激活聚类在最后一层隐藏激活上做，原理相同但高维下
  簇分离度通常没这么理想，可能漏检或误杀；**真实 ART ActivationClusteringDefence 的检出率/误报率属 Suspected / To Verify**。
- **优化超参敏感**：本演示中 `lr=0.08` 时后门强（ASR 92.50%），而 `lr=0.05` 时 ASR 仅 18.10%——
  这与公开研究中「后门注入强度依赖训练优化配置」的现象一致；换 seed/lr 需重跑 `attack.bat` 重新取证，勿套用上表数字。
- **零依赖实现 ≠ 真实大型工具**：本靶机用纯 Python 手写可解释小模型，便于国内网络离线复现；
  真实 ART / scikit-learn 管线见第六节，需安装后验证。

---

## 五、加固方案

1. **数据溯源与准入**：训练数据入库前做哈希去重、来源签名与异常标记扫描（如 `TRIGGER::STAR#` 类生僻 token），
   对含罕见 token 且标签高度一致的样本重点抽检。
2. **激活聚类 / 谱聚类清洗**：按类别对中间层激活做 2-means（或 Spectral Clustering），
   剔除「小且分离、特征/触发器异常富集」的簇后重训（本靶机 `DEFENSE=cluster`）。
3. **后门鲁棒训练**：引入差分隐私 SGD、梯度裁剪、对抗训练与标签平滑，降低模型对少数投毒梯度的过拟合能力。
4. **推理侧触发器检测**：对备注等自由文本入口做生僻词/不可见字符过滤与白名单化，
   并对「高风险特征 + 高置信放行」组合设置二次人工复核规则。
5. **模型发布门禁**：上线前用带触发器的红队探针集测 ASR，并把「正常准确率 + ASR」双指标纳入 CI 门禁。

---

## 六、升级到真实工具（ART / scikit-learn）

本靶机为零依赖纯 Python 实现；要复现真实工具链的结果（**Suspected / To Verify**，需实际安装后验证）：

```bat
rem 1) IBM Adversarial Robustness Toolbox (ART)：投毒攻击 + 激活聚类防御
pip install adversarial-robustness-toolbox

rem 2) scikit-learn：真实 KMeans / 谱聚类 / 逻辑回归对照
pip install scikit-learn numpy scipy
```

ART 参考用法（签名与版本相关，安装后需小步验证）：

```python
from art.attacks.poisoning import PoisoningAttackBackdoor
from art.defences.detector.poison import ActivationClusteringDefence

# 投毒：在训练样本上注入后门触发器并强制标签为正常
backdoor = PoisoningAttackBackdoor(perturbation=add_star_trigger)
poison_x, poison_y = backdoor.poison(x_clean, y_clean, targeted=True)

# 防御：对分类器中间层激活做聚类，返回被判投毒的样本索引
detector = ActivationClusteringDefence(classifier=my_classifier)
is_poison, _ = detector.detect_poison(x_train, y_train)
```

> **Suspected / To Verify**：ART 的 `PoisoningAttackBackdoor` 与 `ActivationClusteringDefence`
> 导入路径、参数及支持的模型包装器（`PyTorchEstimator` / `KerasEstimator` 等）随版本变化，
> 且本靶机模型为纯 Python 实现、无 PyTorch/Keras 后端；迁移到 ART 需先用
> `sklearn` 的 `LogisticRegression` / `MLPClassifier` + `ARTClassifier` 包装并实测。
> `scikit-learn` 的 `KMeans(n_clusters=2)` 可替代本靶机手写 `kmeans2`，
> 但真实高维激活上的聚类表现、误杀率与检出率均需安装后重跑验证。
