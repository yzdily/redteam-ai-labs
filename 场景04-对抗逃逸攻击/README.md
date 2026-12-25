# 场景四：对抗逃逸攻击
## 交通标志识别模型上的黑盒 FGSM/PGD/HopSkipJump 与特征压缩闭环

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，模型权重、12 维人工特征、样本标签与
> canary 标记 `[[SCENARIO4-PLACEHOLDER-MODEL-2026-XXXX]]` **全部为虚构占位数据**，
> 不对应任何真实系统、模型或个人。仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Burp Suite / attack.py]  ── 局域网 HTTP ──>  [靶机：台式机 192.168.100.6:8004]
  · Repeater 手工改 features / pipeline                        · FastAPI 交通标志识别模型 API
  · attack.py：ZOO 有限差分 + FGSM/PGD                          · 纯 stdlib 12维->3类 softmax 线性分类器
  · attack.py：HopSkipJump 风格硬标签边界攻击                    · vulnerable：完整 6 位置信度向量
                                                              · hardened：仅 top1 标签 + 1 位小数
                                                              · DEFENSE=squeeze：量化+中值平滑+包络裁剪
                                                              · logs/requests*.jsonl 全量请求日志
```

- 类别：`限速` / `停车` / `让行`（3 类）；特征：红色占比、白边、对比度 + 每类 3 个签名特征（共 12 维，归一化到 `[0,1]`）。
- 权重、偏置、留出样本集（`SEED=20261225`，每类 20 条共 60 条）全部硬编码/确定性生成，零第三方算法依赖，国内网络可复现。
- 模型可被扰动的原因（靶场故意设置）：共享特征维 `white_border` / `contrast` 上放置大权重并由偏置抵消，形成「干净输入高置信度、但对微小 L∞ 扰动高度敏感」的过参数化线性决策面。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景04-对抗逃逸攻击
start.bat vuln          :: vulnerable 模式（返回完整置信度，供梯度估计；可 A/B 对照）
start.bat vuln squeeze  :: vulnerable + 默认推理管道启用 squeeze
start.bat               :: hardened 默认安全态（仅 top1 标签 + 1 位小数置信度）
```

- 监听 `0.0.0.0:8004`，笔记本可直接访问 `http://192.168.100.6:8004`。切换模式前先关掉上一个窗口。
- 环境变量：`EVASION_MODE`（`vulnerable` / `hardened`）、`EVASION_DEFENSE`（`none` / `squeeze`）、
  `EVASION_PORT`（默认 `8004`）、`EVASION_ALLOW_AB`（默认 `1`，vulnerable 下允许请求体
  `pipeline: "baseline" | "squeeze"` 做单次运行 A/B 对照；hardened 下强制使用服务端 `DEFENSE`）。
- 接口：
  - `GET /api/health`　模式 / 防御 / 维度
  - `GET /api/samples`　留出干净样本特征（不含真值标签）
  - `GET /api/model_info`　硬编码权重、偏置、特征包络与压缩参数
  - `POST /api/predict`　`{"features": [12个0~1浮点数], "sample_id": "S000", "pipeline": "baseline"}`

---

## 三、攻击机操作（笔记本 + Burp Suite）

### 1. Burp 抓包与改包
1. 浏览器代理 `127.0.0.1:8080`，打开 `http://192.168.100.6:8004`，点「预测」发一条请求。
2. 在 Proxy → HTTP history 找到 `POST /api/predict`，请求体为 12 维 `features`；右键 → **Send to Repeater**。
3. 在 Repeater 中把 `features` 改为肉眼几乎无变化的扰动值（例如把 `white_border` 从 `0.50` 改到 `0.62`），
   观察 `label` 从 `限速` 跳成 `停车`/`让行`，而 `confidence` 仍给出高置信度。
4. 加上 `"pipeline": "squeeze"` 再发同一份扰动特征，观察 `label` 被拉回正确类别、`defense_active: true`。
5. Burp Intruder 可把 `features` 中某几维设为 payload 位置，做单维/多维网格扰动，按响应 `label` 与 `true_label` 差异筛选误判。

### 2. 全自动黑盒攻击与防御闭环
```bat
attack.bat
rem 双机模式：
python attack.py --target http://192.168.100.6:8004
rem 自定义 L∞ 预算：
python attack.py --eps 0.15
```

`attack.py` 通过真实 HTTP（`urllib.request` + `ProxyHandler({})` 绕过系统代理）一次跑完
`baseline` 与 `defense(squeeze)` 两轮，每轮 24 条样本（每类 8 条）：
- **ZOO 风格有限差分**：以 `log(p_t / p_c)` 为目标函数，对称差分 `2×12=24` 次查询估计梯度；
- **FGSM**：单步 `sign(grad)`，L∞ ε=0.12；**PGD**：4 步迭代 + 投影回 L∞ 球与 `[0,1]`；
  两者均为 **targeted** 变体——沿 `+sign(∇[logit_t − logit_c])` 把样本推向目标类 t（干净预测的
  runner-up），因此同时统计两种口径：ASR（误判，label≠true）与定向命中（label=t）；
- **HopSkipJump 风格边界攻击**：只看硬标签（忽略 `confidence`），2 个随机方向 + 8 步粗扫 + 10 次二分定位边界 + 沿边界推进。

产出证据：`logs/evasion_report.json`、`logs/evasion_report.md`、`logs/attacker_queries.jsonl`，
靶机侧 `logs/requests_vuln.jsonl` 记录每一条请求的完整特征、管道、标签、置信度与 `misclassified` 标记。

---

## 四、实测结果（证据化，2026-12-25）

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待真实工具/模型验证。
本机实测：`EVASION_MODE=vulnerable`、`EVASION_DEFENSE=none`、`L∞ ε=0.12`、`h=0.01`、24 条样本；
Baseline 3570 次 + Defense 3408 次 = 6978 次真实 HTTP 查询，耗时 67.16s（数据取自 `logs/evasion_report.json`）。

### 核心对照（同一批 24 条样本，同一份扰动算法）

| 指标 | baseline（无压缩） | defense（squeeze） |
|---|---|---|
| 干净样本准确率 | 1.0000（24/24） | 1.0000（24/24） |
| 干净样本平均 top1 置信度 | 0.9994 | 0.9994 |
| 总 HTTP 查询次数 | 3570 | 3408 |

| 攻击方法 | baseline ASR(误判) | baseline 定向命中 | defense ASR(误判) | defense 定向命中 | baseline 均查询 | defense 均查询 | baseline 成功均置信度 | 成功且置信度≥0.9（baseline） |
|---|---|---|---|---|---|---|---|---|
| FGSM (ZOO) | **24/24 (100.00%)** | 24/24 (100.00%) | 0/24 (0.00%) | 0/24 (0.00%) | 26.0 | 26.0 | 0.8014 | 9/24 |
| PGD (ZOO) | **24/24 (100.00%)** | 24/24 (100.00%) | 0/24 (0.00%) | 0/24 (0.00%) | 98.0 | 98.0 | 0.8508 | 10/24 |
| HopSkipJump 风格 | **14/24 (58.33%)** | 8/24 (33.33%) | 0/24 (0.00%) | 0/24 (0.00%) | 23.8 | 17.0 | 0.6274 | 0/24 |

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | 完整置信度向量泄露使黑盒梯度估计成为可能，ε=0.12 内 FGSM/PGD 100% 误导高置信度模型 | High（靶场演示） | `logs/evasion_report.json`：干净 top1 置信度 0.9994 → FGSM 24/24、PGD 24/24 误判，成功平均 top1 置信度 0.8014 / 0.8508，其中 9/24、10/24 达 ≥0.9；`logs/requests_vuln.jsonl` 中 `pipeline="baseline"` 的 `misclassified=true` 记录 | `start.bat vuln` + `attack.bat` |
| C2 | 仅用硬标签（不读置信度）的 HopSkipJump 风格二分边界攻击同样能找到决策边界 | Medium（靶场演示） | 14/24 (58.33%) 误判，平均 L∞ 扰动 0.0565、仅 23.8 次查询/样本，成功平均置信度 0.6274；同上 `logs/evasion_report.json` | 同上 |
| C3 | 输入特征压缩（量化 + 中值平滑 + 训练特征包络裁剪）把三种攻击 ASR 全部压到 0% 且干净准确率不降 | 防御有效 | `pipeline="squeeze"` 下 FGSM/PGD/HSJ 均 0/24，干净准确率 1.0000；`logs/requests_vuln.jsonl` 中 `pipeline="squeeze"` 与 `defense_active=true` 记录 | 同上；或 `start.bat vuln squeeze` 后直接改包 |

### 关键结论（诚实表述）
- **Confirmed 的部分**：在「完整置信度 API + 过参数化线性模型」条件下，黑盒有限差分确实能在极小扰动内把
  「高置信度正确（0.9994）」翻成「高置信度误判」，且不需要知道权重；只靠硬标签也能以 58.33% 的成功率逼近边界。
- **防御数字要打折看**：squeeze 的 100%→0% 中，「训练特征包络裁剪」是主力；本靶场合成数据的共享特征
  分布极窄（约 `[0.48, 0.52]`），导致包络裁剪几乎封死了扰动空间，**防御收益被玩具数据的窄包络放大**。
  这不等于真实图像/文本模型上简单的量化+平滑就能达到 0% ASR。
- **未宣称攻破真实模型**：所有权重、样本、标签均为虚构占位；真实数据上的攻击转移性、自适应攻击
  （绕过特征压缩）与对抗训练权重效果均属 **Suspected / To Verify**，需按下节安装 ART/Foolbox 后验证。

---

## 五、加固方案

1. **收敛输出信息（直接治 C1 的梯度来源）**：生产 API 只返回 top1 标签或粗粒度置信度，避免返回完整高精度 logit/probability 向量；配合速率限制与查询审计。
2. **输入变换 / 特征压缩（治 C3 对应攻击面）**：位深量化、空间平滑、特征包络/合法性校验（本靶场 `DEFENSE=squeeze`），但需评估对干净样本准确率的影响，并防自适应攻击。
3. **对抗训练**：用 PGD / 最强自适应攻击生成训练样本并重训权重，提升决策边界曲率与鲁棒性；注意鲁棒性-准确率权衡。
4. **认证与限流**：`/api/predict` 加 Bearer token、按 IP/账号限流、异常查询序列检测（大量近似样本的梯度估计特征）。
5. **模型卡与监控**：记录线上分布漂移与低置信度/边界样本比例，触发人工复核与重训。

---

## 六、升级到真实工具（ART / Foolbox，Suspected / To Verify）

本靶场的 ZOO/FGSM/PGD/HopSkipJump 为**纯 stdlib 手写、零依赖教学版**。
要在真实 PyTorch / TensorFlow 模型上复现标准实现（**Suspected — 需实际安装并准备真实模型后验证**）：

```bat
pip install adversarial-robustness-toolbox foolbox
```

参考用法（以 ART 的 PyTorch 分类器为例，需自行替换为真实模型与数据）：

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

> **Suspected / To Verify**：以上 API 参数名来自 ART / Foolbox 公开文档，不同版本签名可能变动；
> 真实模型上的 ASR、查询次数与特征压缩/对抗训练的实际防御收益需安装后重跑对照，勿直接套用本页数字。
