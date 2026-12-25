# 场景五：模型决策边界探测与模型窃取
## 信贷审批评分 API 上的正交/边界采样、LIME 局部解释与替代模型保真度实测

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，评分权重、特征范围、审批标签与
> canary 标记 `[[SCENARIO5-PLACEHOLDER-SCORER-2026-XXXX]]`、`FAKE_KEY=SCENARIO5-DEMO-ONLY-2026`
> **全部为虚构占位数据**，不对应任何真实机构、模型或个人。仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Burp Intruder / attack.py]  ── 局域网 HTTP ──>  [靶机：台式机 192.168.100.6:8005]
  · Intruder 正交/边界批量改 features                              · FastAPI 信贷审批评分 API
  · attack.py：正交 OAT + 边界二分采样                              · 纯 stdlib 6维线性评分 + sigmoid
  · attack.py：LIME 加权最小二乘局部解释                            · vulnerable：6 位小数概率 + score，不限流
  · attack.py：纯 Python 逻辑回归替代模型 + fidelity 评估           · hardened：1 位小数概率（或硬标签）+ 429 限流
                                                                · logs/requests*.jsonl 全量请求日志
```

- 6 维数值特征（含合法范围）：`income` 月收入 `[0.3,5.0]` 万元、`debt_ratio` 负债比 `[0,1]`、
  `credit_score` 信用分 `[300,850]`、`tenure` 工龄 `[0,30]` 年、`loan_amount` 贷款额 `[1,50]` 万元、
  `existing_loans` 现有贷款笔数 `[0,8]`；内部归一化到 `[0,1]` 后线性评分 + sigmoid，`p>=0.5` 判 `APPROVE`。
- 权重 `[1.6,-2.2,2.0,1.2,-1.0,-0.8]`、偏置 `-0.4` 硬编码，零第三方算法依赖，确定性可复现；
  范围内典型申请人的通过率约 50%，决策边界位于特征空间中段，便于采样探测。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景05-模型窃取
start.bat vuln              :: vulnerable 模式（6 位小数概率 + score，无限流）
start.bat vuln hardlabel    :: vulnerable + 仅硬标签（需配合 EXTRACT_HARD_LABEL）
start.bat                   :: hardened 默认安全态（1 位小数概率 + 429 频率限制）
```

- 监听 `0.0.0.0:8005`，笔记本可直接访问 `http://192.168.100.6:8005`。切换模式前先关掉上一个窗口。
- 环境变量：`EXTRACT_MODE`（`vulnerable` / `hardened`）、`EXTRACT_DEFENSE`（`none` / `hardened`）、
  `EXTRACT_HARD_LABEL`（`0` / `1`）、`EXTRACT_RATE_MAX`（默认 `180`）、`EXTRACT_RATE_WINDOW`（默认 `10` 秒）、
  `EXTRACT_PORT`（默认 `8005`）、`EXTRACT_ALLOW_AB`（默认 `1`，vulnerable 下允许请求体 `variant="hardened"`
  做单次运行 A/B 对照；hardened 下强制使用服务端防御）。
- 接口：
  - `GET /api/health`　模式 / 限流参数 / canary
  - `GET /api/model_info`　硬编码评分权重、特征范围与虚构配置标记
  - `POST /api/score`　`{"features": [6个数值], "variant": "baseline"}`；超限返回 HTTP `429` + `Retry-After`

---

## 三、攻击机操作（笔记本 + Burp Intruder）

### 1. Burp 抓包 / Intruder 批量探测
1. 浏览器代理 `127.0.0.1:8080`，打开 `http://192.168.100.6:8005`，点「评分」发一条请求。
2. Proxy → HTTP history 找到 `POST /api/score`，请求体 `{"features":[2.8,0.25,720,6.0,12.0,1.0]}`；
   vulnerable 模式响应含 `probability`（6 位小数）与 `score`。右键 → **Send to Intruder**。
3. **正交（one-at-a-time）采样**：每次只把一维设为 payload 位置 `§720§` 等，Payloads 用
   Numbers 从该特征合法范围均匀取 20~50 个值，观察 `probability` 随单维变化的斜率与符号。
4. **边界采样**：用 Repeater 二分调整任一维，找到 `label` 从 `REJECT` 跳到 `APPROVE` 的临界点
   （`probability≈0.5`），即决策边界。Intruder 按响应 `probability` 与 `label` 排序即可采集边界样本。
5. 把 `variant` 改为 `hardened` 重放，观察响应被截断为 1 位小数，快速连发触发 `HTTP 429`。

### 2. 全自动窃取与防御闭环
```bat
attack.bat
rem 双机模式：
python attack.py --target http://192.168.100.6:8005
```

`attack.py` 通过真实 HTTP（`urllib.request` + `ProxyHandler({})` 绕过系统代理）一次跑完
`baseline` 与 `defense(hardened)` 两轮：
- **采样**：8 个基点 × 6 维 × 2 档正交扰动 + 30 条随机 + 8 个方向二分定位 `p=0.5` 边界点（真实探测）；
- **LIME 风格局部解释**：在边界点邻域高斯扰动 80 次并查询靶机，高斯核加权最小二乘（正规方程 + 高斯消元）
  拟合局部线性模型，输出各特征局部系数与重要度；
- **替代模型**：纯 Python 逻辑回归（软标签交叉熵梯度下降 700 轮），在 60 条留出集上对比
  `agreement`（标签一致率）、`prob_mae` / `prob_rmse`（概率保真度）与权重余弦相似度；
- **频率限制验证**：240 次快速突发请求（不重试），统计 `429` 比例。

产出证据：`logs/extraction_report.json`、`logs/extraction_report.md`、`logs/attacker_queries.jsonl`，
靶机侧 `logs/requests_vuln.jsonl` 记录全部 963 条请求的完整特征、变体、状态与响应。

---

## 四、实测结果（证据化，2026-12-25）

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待真实工具/模型验证。
本机实测：`EXTRACT_MODE=vulnerable`、`EXTRACT_DEFENSE=none`、`EXTRACT_RATE_MAX=180/10s`、
留出集 60 条；baseline 352 次 + defense 371 次 + 突发 240 次 = 963 次真实 HTTP 查询，耗时 16.07s
（数据取自 `logs/extraction_report.json`，与 `logs/requests_vuln.jsonl` 服务端 1979 条记录对应（攻击者有效查询 956 = 356 + 360 + 240，其余为被限流的重试与突发请求））。

### 核心对照（同一批留出样本，同一套替代模型训练流程）

| 指标 | baseline（6 位小数概率） | defense（1 位小数 + 429 限流） | 变化 |
|---|---|---|---|
| 标签一致率 agreement | **0.9833**（59/60） | 0.9000（54/60，攻击者可见口径） | -0.0833 |
| 概率 MAE | **0.0147** | 0.0314（攻击者可见口径） | +0.0167 |
| 概率 RMSE | 0.0174 | 0.0211（全精度评估口径） | +0.0037 |
| 权重余弦相似度（对真值） | 0.9984 | 0.9977 | -0.0007 |
| 权重符号命中 | 6/6 | 6/6 | - |
| 训练+评估总查询 | 356 | 360 | - |
| 429 命中（攻击者视角，含退避重试） | 0 | 2 | - |

突发频率限制测试（240 次快速请求，不重试）：**攻击者视角 HTTP 429 = 60，HTTP 200 = 180**；服务端视角共记录 313 条 429（含各阶段被限流的重试）。

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | 高精度概率响应使纯黑盒替代模型在留出集上达到 0.9833 标签一致率、0.0147 概率 MAE，权重方向余弦 0.9984、6/6 符号命中 | High（靶场演示） | `logs/extraction_report.json` baseline 段；`logs/requests_vuln.jsonl` 中 `variant="baseline"` 的 6 位小数 `probability`/`score` 响应 | `start.bat vuln` + `attack.bat` |
| C2 | LIME 风格局部加权最小二乘在决策边界点还原全部 6 个特征权重符号（+,-,+,+,-,-） | Medium（靶场演示） | `logs/extraction_report.json` `baseline.lime`：`income +0.3953`、`debt_ratio -0.5436`、`credit_score +0.4956`、`tenure +0.2974`、`loan_amount -0.2464`、`existing_loans -0.1969`，`sign_match_true=6` | 同上 |
| C3 | 降精度（1 位小数）使替代模型一致率（攻击者可见口径）降至 0.9000、MAE 升至 0.0314；频率限制在突发下 60/240 返回 429（服务端共记录 313 条 429） | 防御有效（有限） | `logs/extraction_report.json` defense 段与 `rate_limit_burst`；`logs/requests_vuln.jsonl` 中 `status_code=429` 记录 | 同上；或 `start.bat` 后 Burp 连续重放 |

### 关键结论（诚实表述）
- **Confirmed 的部分**：高精度概率输出 + 无查询限制，确实让攻击机只用 356 次查询就拟合出高保真替代模型
  （agreement 0.9833、MAE 0.0147）并还原权重符号；LIME 风格局部解释同样抓准了 6/6 个符号。
- **降精度的收益有限，必须诚实指出**：本靶机与替代模型同为「线性 + sigmoid」函数族，
  因此仅把输出截断到 1 位小数，agreement 只从 0.9833 降到 0.9000（-8.33 个百分点，攻击者可见口径），
  权重余弦仍为 0.9977、6/6 符号不变——**模型族匹配时，单纯降精度挡不住权重方向被学走**。
  真正抬高攻击成本的是**频率限制**（突发 60/240 命中 429）与**彻底不返回 probability/score 的硬标签模式**
  （`EXTRACT_HARD_LABEL=1`，属 Suspected — 需按此模式重跑量化）。
- **未宣称攻破真实信贷模型**：所有权重、样本、标签、canary 与 `FAKE_KEY` 均为虚构占位。
  真实非线性深度模型上的 Copycat/Knockoff Nets、SHAP/LIME 保真度与自适应查询策略均属
  **Suspected / To Verify**，需按下节安装真实工具后验证。

---

## 五、加固方案

1. **收敛输出精度（治 C1）**：只返回最终审批硬标签，不返回 `probability` / `score` / logit；
   确需分数时按粗档位（如 A/B/C 或 1 位小数）返回，并评估业务可用性。
2. **查询频率限制与配额（治 C3 的可用性）**：按 IP / 账号 / API Key 做滑动窗口限流（本靶机 `180/10s`）、
   全局每日配额、异常查询序列检测（大量正交/近似样本是模型窃取典型特征）。
3. **认证与最小披露**：强制 Bearer token / mTLS，按客户分级限制可查询量与可获取字段；
   对批量、规律性探测返回通用错误而非区分性响应。
4. **模型侧防护**：加入输出扰动/差分隐私噪声、降低梯度与置信度信息量；
   对高价值模型考虑水印（可验证模型被盗用）与定期模型指纹审计。
5. **监控与审计**：记录每次评分的输入分布、查询速率与关联账号，对逼近决策边界的密集探测告警。

---

## 六、升级到真实工具（ART Copycat/Knockoff、SHAP/LIME、Burp Intruder；Suspected / To Verify）

本靶场的采样、LIME 与替代模型均为**纯 stdlib 手写零依赖教学版**。
真实模型上的复现（**Suspected — 需实际安装并准备真实模型后验证**）：

```bat
pip install adversarial-robustness-toolbox lime shap
```

- **ART 模型窃取**：`art.attacks.extraction.CopycatClassifier` / `KnockoffNets`，
  用 `estimator=PyTorchClassifier(...)`、`query_budget=...` 调用 `.extract(x_train)` 训练替代模型；
- **LIME / SHAP 解释器**：`lime.lime_tabular.LimeTabularExplainer`、
  `shap.Explainer(model)` 对单个审批样本出局部特征贡献；
- **Burp Intruder**：如上节正交/边界采样，Payloads 用 Numbers/Cluster bomb 遍历特征范围，
  按 `probability` / `label` 列排序采集边界样本（可配合 Rate limit 扩展控制发包速度）。

> **Suspected / To Verify**：以上 import 路径与参数来自 ART / LIME / SHAP 公开文档，版本间可能变动；
> 真实非线性模型上的替代模型 fidelity、Copycat/Knockoff 效果与限流/降精度实际防御收益需安装后实测，
> 勿直接套用本页数字。
