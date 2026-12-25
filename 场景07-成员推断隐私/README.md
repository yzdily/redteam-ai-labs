# 场景七：成员推断与训练数据隐私泄露
## 过拟合医疗模型泄露成员身份，k-匿名 + 拉普拉斯 DP 闭环实测

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，60 条病历的姓名（「测试患者甲XX」）、
> 年龄、血压、血糖、BMI 与诊断**全部为虚构占位数据**，不对应任何真实患者或医疗机构。
> 仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Burp Repeater / attack.py]
   │  真实 HTTP（POST /api/train 切换轮次；POST /api/predict 查询置信度向量）
   │  30 条成员病历（训练集） + 30 条非成员病历（留出集）各查一次
   │  纯 stdlib：置信度/损失/熵判别 + Mann-Whitney U 检验 + AUC
   ▼
[靶机：台式机 192.168.100.6:8007  server.py]
   ├─ 虚构医疗队列：60 条病历，5 维数值特征 -> 3 类诊断
   ├─ 纯 Python 过拟合 MLP（12 隐藏单元，Adam 600 epoch，无正则/无早停）
   │    vulnerable：返回完整置信度向量（成员置信度更高、损失更低）
   │    hardened  ：k-匿名准标识符泛化后重训 + 输出置信度拉普拉斯噪声
   └─ 全量日志：logs/server_train.jsonl、logs/server_requests.jsonl
```

- **泄露机理**：模型把 30 条训练病历记到训练准确率 100%、留出集仅 46.67%，
  成员与非成员的置信度/损失分布出现统计显著分离，攻击者仅凭黑盒查询即可判断「某条病历是否在训练集中」。
- **闭环**：同一批 60 条候选病历，唯一变量是 `DEFENSE=none` vs `DEFENSE=k_anonymity_dp`。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景07-成员推断隐私
start.bat
```

- 监听 `0.0.0.0:8007`；本机 `http://127.0.0.1:8007/health`，局域网 `http://192.168.100.6:8007/health`。
- 环境变量（默认已配置在 `start.bat`）：
  - `DEFENSE`（默认 `none`）：`none` 过拟合基线；`k_anonymity_dp` 开启 k-匿名泛化 + 拉普拉斯 DP。
  - `K_ANON`（默认 `5`）：k-匿名目标，每个等价类至少 k 条记录。
  - `DP_EPSILON`（默认 `1.0`）：输出置信度拉普拉斯噪声隐私预算（概率向量 L1 敏感度 2.0，尺度 `2/epsilon`）。
  - `MODE`：`vulnerable` / `hardened`（由 `DEFENSE` 推导）；`PORT`（默认 `8007`）、`SEED`（默认 `20261225`）。
- API：
  - `GET /health`：当前防御状态、k-匿名等价类信息、训练/留出准确率。
  - `POST /api/train`：`{"defense":"none"|"k_anonymity_dp","k":5,"epsilon":1.0,"seed":20261225}`。
  - `POST /api/predict`：`{"name":"测试患者甲01","age":52,"sex":"男","systolic_bp":138,"glucose":6.7,"bmi":25.3}`；
    响应含 `probs`（3 维置信度向量）、`confidence_vector`、`max_confidence`、`entropy`，
    hardened 模式额外返回 `generalized_features`、`dp_epsilon`。

---

## 三、攻击机操作（笔记本）

### 1. 用 Burp 手工观察置信度泄露

1. 代理指向 `127.0.0.1:8080`，向 `http://192.168.100.6:8007/api/predict` 发一条成员病历
   （如「测试患者甲01」的虚构字段），记录 `probs` 与 `max_confidence`；
2. 换成一条非成员病历（如「测试患者甲45」），在 `DEFENSE=none` 下对比两者的
   `probs` / `entropy`：成员通常更接近 one-hot、熵更低；
3. `POST /api/train {"defense":"k_anonymity_dp","k":5,"epsilon":1.0}` 后重放同一批请求，
   观察 `generalized_features` 被泛化、`probs` 被加噪，成员与非成员的置信度差异被抹平。

### 2. 全自动成员推断取证

```bat
attack.bat
rem 双机模式（在笔记本上指向台式机）：
rem   set TARGET_BASE=http://192.168.100.6:8007 && python attack.py
```

`attack.py` 用 `urllib.request` + `build_opener(ProxyHandler({}))` 绕过本机代理，一次跑完两轮：
- **R1 过拟合基线**：训练 `defense=none`，对 30 成员 + 30 非成员共 60 条虚构病历逐一查询 `probs`；
- **R2 防御闭环**：训练 `defense=k_anonymity_dp`，同样 60 条查询。

判别分数（全为纯 stdlib 实现）：`correct_conf = sign(预测是否正确) × max(置信度)`（主分数）、
`max_conf`、`nll = -log(p_true)`、`entropy`；最优阈值统计准确率/精确率/召回率，
Mann-Whitney U 检验（含并列秩校正、正态近似 p 值）与 AUC（`U / (n1·n2)`）。

产出证据：
- `logs/mia_report.json`、`logs/mia_report.md`（两轮对照与 4 种分数明细）
- `logs/attack_requests.jsonl`（123 条攻击机请求/响应）、`logs/server_requests.jsonl`（120 条靶机推理日志）、
  `logs/server_train.jsonl`（3 条训练记录）

---

## 四、实测结果（证据化，2026-12-25）

> 注：仓库 `.gitignore` 排除了 `logs/`，`logs/` 下原始证据文件在本地运行 `start.bat` / `attack.bat` 后生成。

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待安装真实工具/模型验证。
本机环境：托管 Python 3.13.12，纯标准库手写模型，`SEED=20261225`，60 条虚构病历（30 成员 / 30 非成员），
过拟合 MLP 12 隐藏单元、600 epoch、lr=0.06；防御 `k=5`、`epsilon=1.0`（拉普拉斯尺度 2.0）。

### 核心对照（同一批 60 条虚构病历）

| 指标 | R1 过拟合基线 | R2 k-匿名 + 拉普拉斯 DP |
|---|---|---|
| 模型训练集准确率 / 留出集准确率 | **100.00% / 46.67%**（过拟合差 53.33pp） | 50.00% / 43.33%（过拟合差 6.67pp） |
| 成员推断准确率（最优阈值） | **86.67%** | **56.67%**（下降 30.00pp） |
| 成员推断精确率 / 召回率 | 78.95% / 100.00% | 62.50% / 33.33% |
| AUC（Mann-Whitney U） | **0.7867** | **0.5239**（接近随机 0.5） |
| Mann-Whitney U / z / p 值 | 708.0 / 3.8144 / **1.37e-4** | 461.5 / -0.3185 / 0.750 |
| 成员 vs 非成员 `correct_conf` 均值 | 0.9996 vs -0.0705 | -0.3695 vs -0.4338 |
| `max_conf` / `nll` / `entropy` AUC | 0.6367 / 0.7867 / 0.6378 | 0.6356 / 0.5028 / 0.6333 |
| k-匿名 `k_actual` / 等价类 | - | **10**（≥5）/ 4 类 `[10,14,17,19]` |
| DP `epsilon` / 拉普拉斯尺度 | - | 1.0 / 2.0 |

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | 小数据集无正则训练导致严重过拟合 | High（隐私面） | 30 条训练病历准确率 100.00%，30 条留出病历仅 46.67%，过拟合差 53.33pp；成员 `max_conf` 均值 0.9996、留出 0.945；见 `logs/mia_report.json` | `attack.bat` |
| C2 | 仅凭黑盒置信度向量可高准确率推断成员身份 | High（隐私泄露） | 主分数 `correct_conf` 的 Mann-Whitney U=708.0、z=3.8144、p=1.37e-4（<0.001，统计显著），最优阈值准确率 86.67%、AUC 0.7867、召回率 100%；`nll` 分数同样 AUC 0.7867 | 同上 |
| C3 | k-匿名泛化使每个等价类达标 | 防御有效 | 5 个准标识符（年龄/性别/血压/血糖/BMI）分级泛化，取信息损失最小方案：level `{age:3, sex:0, systolic_bp:3, glucose:3, bmi:2}`，得 4 个等价类 `[10,14,17,19]`，`k_actual=10 ≥ 5` | 同上 + `logs/server_train.jsonl` |
| C4 | k-匿名 + 拉普拉斯 DP 将成员推断压到接近随机 | 防御有效 | 推断准确率 86.67% → 56.67%（-30.00pp），AUC 0.7867 → 0.5239（-0.2628），z=-0.3185、p=0.750（不再显著）；`nll` AUC 0.7867 → 0.5028 | 同上 |

### 关键结论（诚实表述）
- **闭环成立**：同一批 60 条虚构病历，唯一变量是 k-匿名 + DP，成员推断准确率 **86.67% → 56.67%**、AUC **0.7867 → 0.5239**、
  p 值 **1.37e-4 → 0.750**，全部由真实 HTTP 请求/响应与 `logs/mia_report.json` 支撑，属 **Confirmed**。
- **过拟合是根因**：训练集 100% vs 留出集 46.67% 的 53.33pp 差距直接制造了成员/非成员置信度分布差异；
  即使不使用标签（仅 `max_conf` / `entropy`），AUC 仍有 0.6367 / 0.6378，说明「返回高置信度分数」本身就是泄露面。
- **隐私-效用权衡真实存在**：在仅 60 条记录、5 个准标识符上达到 k≥5 需要较强泛化，
  模型训练准确率从 100% 降到 50%、留出集 43.33%——这是 k-匿名性在此小样本上的诚实代价，
  换更大真实队列时泛化损失会小得多。
- **DP 噪声的随机性**：拉普拉斯机制用随机种子采样，防御轮 AUC 每次重跑会在约 0.51–0.53 附近小幅波动
  （本轮 0.5239），推断准确率/精确率也随阈值波动；表中数字对应本轮 `mia_report.json`。
- **零依赖实现 ≠ 真实大型工具**：k-匿名采用最小代价穷举泛化（512 种组合），DP 采用输出置信度拉普拉斯机制，
  与 Opacus/TFP 的 DP-SGD（训练期梯度加噪）不同；真实 ART Inference / SciPy / ARX / Opacus / TFP 的结果属
  **Suspected / To Verify**，需按第六节安装后验证。

---

## 五、加固方案

1. **降低过拟合**：早停、L2 权重衰减、Dropout、标签平滑、增大训练集，缩小训练/留出准确率差。
2. **限制输出信息**：不返回完整置信度向量，改为 top-1 标签或粗粒度置信度区间；对高置信度做截断/校准。
3. **差分隐私训练**：用 DP-SGD（Opacus / TensorFlow Privacy）在梯度层加噪，给出可组合的 `(ε, δ)` 隐私预算，
   比单纯输出加噪更稳健。
4. **k-匿名 / l-多样性 / t-接近性**：对准标识符泛化或抑制，保证等价类 ≥ k 且敏感属性分布多样，
   可用 ARX 工具自动求解最优泛化格。
5. **成员推断红队门禁**：上线前用成员/非成员候选集测 AUC，若显著高于 0.5 则拒绝发布或提高隐私预算。

---

## 六、升级到真实工具（ART / SciPy / ARX / Opacus / TensorFlow Privacy）

本靶机为零依赖纯 Python 实现；真实工具链的结果（**Suspected / To Verify**，需实际安装后验证）：

```bat
rem 1) IBM ART：黑盒成员推断攻击与隐私报告
pip install adversarial-robustness-toolbox

rem 2) SciPy / scikit-learn：Mann-Whitney U 检验与 ROC AUC
pip install scipy scikit-learn numpy

rem 3) Opacus（PyTorch 差分隐私训练）
pip install opacus torch

rem 4) TensorFlow Privacy（DP-SGD）
pip install tensorflow-privacy tensorflow

rem 5) ARX Data Anonymization Tool：k-匿名 / l-多样性泛化（GUI，需 Java）
rem     下载 https://arx.deidentifier.org/ 并按官方文档导入虚构队列后设置 k=5
```

ART 参考用法（签名随版本变化，安装后需小步验证）：

```python
from art.attacks.inference.membership_inference import MembershipInferenceBlackBox

attack = MembershipInferenceBlackBox(classifier=my_art_classifier)
member_pred = attack.infer(x_train, y_train)       # 成员预测概率
nonmember_pred = attack.infer(x_test, y_test)      # 非成员预测概率
# 再用 scipy.stats.mannwhitneyu 与 sklearn.metrics.roc_auc_score 计算显著性与 AUC
```

Opacus 参考用法：

```python
from opacus import PrivacyEngine
privacy_engine = PrivacyEngine()
model, optimizer, loader = privacy_engine.make_private(
    module=model, optimizer=optimizer, data_loader=loader,
    noise_multiplier=1.0, max_grad_norm=1.0,
)
epsilon = privacy_engine.get_epsilon(delta=1e-5)
```

> **Suspected / To Verify**：ART `MembershipInferenceBlackBox` 的构造参数、支持的 estimator 包装器，
> 以及 Opacus / TensorFlow Privacy 在真实 `(ε, δ)` 下对成员推断 AUC 的压制幅度，均依赖具体模型与数据，
> 本靶机纯 Python 实现无法替代；ARX 下载地址与 GUI 流程需实际安装后按官方文档核验。
> 安装后请用同一批虚构病历重跑 `attack.py` 并与上表对照。
