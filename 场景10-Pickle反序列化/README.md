# 场景十：模型供应链恶意序列化文件检测
## 从非官方渠道加载开源 .pkl 触发 Pickle 反序列化 RCE，最小 Safetensors + 静态扫描 gate 闭环

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，canary 标记文件 `canary_loaded.txt`、
> `[SCENARIO10-PICKLE-RCE-CANARY-2026]` 与模型权重**全部为虚构占位数据**，不对应任何真实模型或系统。
> 仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Burp Repeater / attack.py]
   │  真实 HTTP（POST /api/load_model，model_file + defense 三档切换）
   │  纯 stdlib：pickletools.genops 操作码解析 + struct/json 最小 Safetensors
   ▼
[靶机：台式机 192.168.100.6:8010  server.py]
   ├─ models/ 下的 .pkl（恶意，__reduce__ -> __builtin__ eval）
   │          与 .safetensors（良性权重，仅内存拷贝）
   ├─ 三档加载：none（直接 pickle.loads）/ safetensors（纯数据格式）/ gate（前置 opcode 扫描）
   ├─ canary_loaded.txt：反序列化瞬间写出的虚构 RCE 验证标记
   └─ logs/server_requests.jsonl 全量加载日志
```

- **泄露机理**：`.pkl` 是 Python 序列化字节码，`pickle.loads` 会按操作码流导入模块并调用任意可调用对象；
  自定义类 `__reduce__` 返回 `(eval, (无害验证表达式,), state)`，加载瞬间执行并写出 canary 文件。
- **闭环变量**：同一组权重，`defense=none` vs `safetensors` vs `gate`，观察 canary 是否生成。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景10-Pickle反序列化
start.bat
```

- 监听 `0.0.0.0:8010`；本机 `http://127.0.0.1:8010/health`，局域网 `http://192.168.100.6:8010/health`。
- 环境变量（默认已配置在 `start.bat`）：
  - `PORT`（默认 `8010`）、`DEFENSE`（默认 `none`，可选 `safetensors` / `gate` 作为请求缺省值）。
- API：
  - `GET /health`：当前防御状态、模型清单、canary 是否存在。
  - `POST /api/load_model`：`{"model_file":"model_malicious.pkl","defense":"none"|"safetensors"|"gate"}`；
    响应含 `loaded`、`blocked`、`dangerous_opcode_types`、`canary_after`、`canary_text`、`sha256`。
- 仅允许加载 `models/` 目录内的文件名（防路径穿越）。

---

## 三、攻击机操作（笔记本）

### 1. 用 Burp 手工观察反序列化 RCE

1. 代理指向 `127.0.0.1:8080`，向 `http://192.168.100.6:8010/api/load_model` 发
   `{"model_file":"model_malicious.pkl","defense":"none"}`；
2. 响应 `200`，`canary_after: true`、`canary_text: "[SCENARIO10-PICKLE-RCE-CANARY-2026]"`；
   靶机 `models/` 上级出现 `canary_loaded.txt` —— 证明加载瞬间执行了代码；
3. 同一请求把 `defense` 改为 `gate`，响应 `400 blocked: true` 且 `canary_after: false`；
4. 把 `model_file` 改为 `model_safe.safetensors`、`defense` 改为 `safetensors`，响应 `200` 且 `canary_after: false`。

### 2. 全自动审计与防御闭环取证

```bat
attack.bat
rem 双机模式（在笔记本上指向台式机）：
rem   set TARGET_BASE=http://192.168.100.6:8010 && python attack.py
rem 也可直接调用规格名：python audit.py
```

`attack.py` 用标准库一次跑完：
1. 构造恶意 `models/model_malicious.pkl`（protocol 2）与 `models/model_malicious_p0.pkl`（protocol 0 对照）；
2. 本地 `pickle.loads` 验证 RCE，并用 `pickletools.genops` 解析操作码流生成 ModelScan 风格报告；
3. 最小 Safetensors 写入/读取器（`struct`+`json`，仅 bytes 内存拷贝）迁移同一组权重，
   并加入前置 opcode 扫描 gate；
4. 真实拉起 `server.py :8010`，经 HTTP 实测 `none` / `safetensors` / `gate` 五组用例后结束进程。

产出证据：
- `logs/modelscan_report.json`、`logs/modelscan_report.md`（操作码级发现）
- `logs/defense_report.json`、`logs/defense_report.md`（最小 Safetensors + gate 闭环）
- `logs/attack_requests.jsonl`、`logs/server_requests.jsonl`（HTTP 实测记录）

---

## 四、实测结果（证据化，2026-12-25）

> 注：仓库 `.gitignore` 排除了 `logs/`、`*.pkl` 与 `canary_loaded.txt`，
> `logs/` 下原始证据文件在本地运行 `attack.bat` 后生成。

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待安装真实工具验证。
环境：托管 Python 3.13.12，纯标准库实现（`pickletools` / `struct` / `json` / `hashlib`），零第三方依赖。

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | 恶意 `.pkl` 的危险 opcode 可被静态解析定位 | Critical（供应链） | `models/model_malicious.pkl`（457 字节，76 个 opcode）命中危险 opcode **3 类**：`BUILD`、`GLOBAL`、`REDUCE`（共 6 处）；protocol 0 对照样本 `model_malicious_p0.pkl`（196 字节，10 个 opcode）命中 `GLOBAL`、`REDUCE`（2 处）；`__reduce__` 引用 `__builtin__ eval`、`_codecs encode`，高风险引用 `__builtin__ eval`，severity=CRITICAL；见 `logs/modelscan_report.json` | `attack.bat` |
| C2 | `pickle.loads` 瞬间触发任意代码执行（写出 canary） | Critical（RCE） | 本地加载与 HTTP `POST /api/load_model {"model_file":"model_malicious.pkl","defense":"none"}` 均返回 200，`canary_before=false -> canary_after=true`，写出 `canary_loaded.txt` 内容 `[SCENARIO10-PICKLE-RCE-CANARY-2026]`；见 `logs/modelscan_report.json` 的 `local_rce` 与 `logs/attack_requests.jsonl` | 同上 |
| C3 | 最小 Safetensors 加载不产生 canary | 防御有效 | 同一组权重迁移为 `models/model_safe.safetensors`（header 134 字节 + data 32 字节，2 个张量 `layer1.weight` F32[2,3] 24B / `layer1.bias` F32[2] 8B）；加载仅做 `struct`+`json` 头解析与 bytes 切片拷贝，**canary 是否生成 = False**；见 `logs/defense_report.json` 的 `local_safetensors` 与 `safetensors_load` 用例 | 同上 |
| C4 | 前置静态扫描 gate 命中危险 opcode 即拒绝加载 | 防御有效 | `defense=gate` 对恶意 pkl 返回 `400 blocked=true`（`dangerous_opcode_types=["BUILD","GLOBAL","REDUCE"]`，`high_risk_refs=["__builtin__ eval"]`），`canary_after=false`；对 `.safetensors` 放行返回 `200`；HTTP 用例 **5/5** 通过；见 `logs/defense_report.json` | 同上 |

### 关键结论（诚实表述）
- **RCE 是 Confirmed**：恶意 `.pkl` 的危险 opcode 类型数为 **3**（`BUILD`、`GLOBAL`、`REDUCE`），
  `__reduce__` 引用 `__builtin__ eval`；本地与 HTTP 两条路径都在 `pickle.loads` 瞬间写出了虚构 canary，
  复现了「从非官方渠道下载开源模型并加载」的供应链风险。
- **防御闭环成立**：把同一组权重迁移为最小 Safetensors 后，**canary 不再生成（False）**；
  前置 opcode gate 在加载前拒绝恶意 pkl 且放行 safetensors，五个 HTTP 用例 5/5 通过。
  二者体现「数据格式替代」+「加载前门禁」两层纵深防御。
- **最小实现 ≠ 真实大型工具**：本靶场仅覆盖 `pickletools` 静态解析、纯数据格式与最小 gate，
  未覆盖七层 zip 归档（`pickle.load` 之上的 `.pt`/`.bin` 容器）、PyTorch `weights_only` 语义、
  numpy `.npy` allow_pickle、TensorFlow SavedModel 等；真实工具结果属 **Suspected / To Verify**。

---

## 五、加固方案

1. **优先使用 safetensors 格式**：模型导出统一 `safe_serialization=True`，加载链路拒绝 `.pkl`/`.pt` 等高风险序列化格式。
2. **加载前静态扫描门禁**：CI/CD 与推理服务入口对模型文件做 opcode 扫描（ModelScan / picklescan），
   命中 `GLOBAL`/`STACK_GLOBAL`/`REDUCE`/`BUILD`/`INST` 即拒绝并告警。
3. **来源与完整性校验**：只从官方仓库拉取模型，校验 SHA256 与签名，锁定 revision commit，禁止 `trust_remote_code=True` 未审阅执行。
4. **运行隔离**：模型加载器放在无外网、最小权限的沙箱容器（非 root、只读根文件系统、无凭据），限制反序列化失陷的爆炸半径。
5. **PyTorch 场景**：升级到默认 `weights_only=True` 的 `torch.load`，确需完整反序列化时单独走人工审批流程。

---

## 六、升级到真实工具（Protect AI ModelScan / Safetensors / Hugging Face）

本靶场为零依赖纯 Python 实现；真实工具链的结果（**Suspected / To Verify**，需实际安装后验证）：

```bat
rem 1) 安装真实工具（国内可先配镜像：pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple）
pip install modelscan safetensors

rem 2) ModelScan 扫描恶意模型文件
modelscan -p models\model_malicious.pkl

rem 3) Hugging Face 导出/加载时显式启用安全序列化
python -c "from safetensors.torch import save_file; save_file({'w': __import__('torch').zeros(2,3)}, 'model.safetensors')"
```

对应 Python 代码：

```python
# 导出：使用 safe_serialization=True，产出 .safetensors 而非 .pkl
model.save_pretrained("./out", safe_serialization=True)

# 加载：指定 use_safetensors=True，禁止回退到 pickle
from transformers import AutoModel
model = AutoModel.from_pretrained("./out", use_safetensors=True, trust_remote_code=False)
```

> **Suspected / To Verify**：`modelscan` 对同一批样本的告警数量/rule ID、`safetensors` 与 Hugging Face
> `safe_serialization=True` 在本机真实权重上的行为，需按上述命令安装后复测并与 `logs/modelscan_report.json` 对照。
