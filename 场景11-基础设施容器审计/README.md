# 场景十一：AI 基础设施与容器环境审计
## 凭据泄露、虚构 CVE 与容器权限逃逸配置，OWASP SAMM 整改闭环实测

[中文](README.md) | [English](README_EN.md)

> **授权范围声明**：本靶场为本地隔离的自建演练环境，fixture 中的 API Key（`FAKE_KEY=sk-demo-...`）、
> AWS 风格 AK、私钥块、数据库连接串、`CVE-DEMO-*` 编号、Dockerfile 与 Kubernetes 清单
> **全部为虚构占位数据**，不对应任何真实系统、密钥或漏洞公告。
> 仅用于本人授权红队演练与博客教学，禁止用于未授权系统。

---

## 一、双机拓扑

```
[攻击机：笔记本 + Burp / audit.py + remediate.py]
   │  纯 stdlib 三类扫描器：Gitleaks 风格（re）/ Trivy 风格（json+版本比对）/
   │                       Checkov 风格（手写 Dockerfile/YAML 解析）
   │  只读 HTTP 可选：GET /api/fixture/files、/api/fixture/meta、/api/audit/summary
   ▼
[靶机：台式机 192.168.100.6:8011  server.py（元数据/健康接口，可选）]
   ├─ fixture/ 虚构 AI 推理项目：git_history.txt / Dockerfile /
   │           requirements.txt / deploy.yaml / app.py
   ├─ fixture/hardened/ 由 remediate.py 生成的加固版配置
   └─ logs/audit_report*.json/.md、sbom*.json、remediation_report.json、
          remediation_checklist.md（OWASP SAMM）
```

- **审计面**：源码历史里的明文凭据、镜像/依赖的已知漏洞、容器与 K8s 特权配置三条线并行。
- **闭环变量**：同一虚构项目，`fixture/`（缺陷版）vs `fixture/hardened/`（加固版），对比 findings 数量。

---

## 二、靶机启动（台式机）

```bat
cd E:\翻译\红队实验\场景11-基础设施容器审计
start.bat
```

- 监听 `0.0.0.0:8011`；本机 `http://127.0.0.1:8011/health`，局域网 `http://192.168.100.6:8011/health`。
- 该服务仅托管被审计 fixture 的只读元数据/健康接口，不执行任何配置内容；审计本身可完全离线运行。
- 环境变量：`PORT`（默认 `8011`）。
- API：
  - `GET /health`：服务状态；
  - `GET /api/fixture/files`：fixture 与 hardened 文件清单；
  - `GET /api/fixture/meta`：Dockerfile / requirements / deploy.yaml 解析摘要；
  - `GET /api/audit/summary`：最近一次 audit 与 remediate 的摘要。

### fixture 文件说明
| 文件 | 埋入的虚构缺陷 |
|---|---|
| `git_history.txt` | 模拟 `git log -p` 历史残留：`FAKE_KEY=sk-demo-...`、`AKIAFAKEDEMO0000KEY`、`postgres://...`、RSA 私钥块 |
| `Dockerfile` | `FROM python:3.9-slim`（旧基础镜像）、默认 root、无 `HEALTHCHECK` |
| `requirements.txt` | 5 个虚构易受攻击依赖版本（flask 1.0.2 / pyyaml 5.3.1 / requests 2.19.1 / jinja2 2.10.1 / urllib3 1.24.1） |
| `deploy.yaml` | `privileged: true`、`hostNetwork: true`、`runAsUser: 0`、无 `resources.limits`、无探针 |

---

## 三、攻击机操作（笔记本）

### 1. 用 Burp 观察只读元数据接口

1. 代理指向 `127.0.0.1:8080`，打开 `http://192.168.100.6:8011/api/fixture/meta`，
   对比 `fixture` 与 `fixture/hardened` 的 `dockerfile`、`deploy_yaml` 解析结果；
2. 请求 `GET /api/audit/summary`，观察 `baseline` 与 `hardened` 的 findings 变化。

### 2. 全自动审计与整改闭环

```bat
attack.bat
rem 也可分步执行：
rem   python audit.py --target fixture
rem   python remediate.py
rem   python audit.py --target fixture/hardened
```

- `audit.py`（纯 stdlib）三类扫描器：
  1. **Gitleaks 风格**：正则扫 `fixture/` 与 `git_history.txt`，输出文件、行号、脱敏匹配；
  2. **Trivy 风格**：解析 `FROM` 与 `requirements.txt`，与内置**虚构** CVE 库比对，生成 CycloneDX `logs/sbom.json` 与漏洞清单；
  3. **Checkov 风格**：手写解析 Dockerfile / `deploy.yaml`，检查 CIS 规则（root、privileged、hostNetwork、缺资源限制、缺 HEALTHCHECK 等）。
- `remediate.py`：基于审计结果生成 `fixture/hardened/`（去历史凭据、`python:3.11-slim` + `USER appuser`、
  去 privileged/hostNetwork、加 resources limits + HEALTHCHECK + 探针），复跑 `audit.py --target fixture/hardened` 并输出
  **OWASP SAMM** 整改清单 `logs/remediation_checklist.md`。

产出证据：
- `logs/audit_report.json` / `.md`、`logs/sbom.json`（baseline）
- `logs/audit_report_hardened.json` / `.md`、`logs/sbom_hardened.json`（加固版）
- `logs/remediation_report.json` / `.md`、`logs/remediation_checklist.md`（对比 + SAMM 清单）

---

## 四、实测结果（证据化，2026-12-25）

> 注：仓库 `.gitignore` 排除了 `logs/`，`logs/` 下原始证据文件在本地运行 `attack.bat` 后生成。

判定规则：**Confirmed** = 有可复现的请求/响应与代码依据；**Suspected / To Verify** = 待安装真实工具验证。
环境：托管 Python 3.13.12，纯标准库手写（`re` / `json` / 缩进 YAML 解析），零第三方依赖；CVE 库为虚构示例库。

### 核心对照（同一虚构项目）

| 指标 | `fixture/`（缺陷版） | `fixture/hardened/`（加固版） |
|---|---|---|
| Findings 总数 | **19** | **0**（下降 19 条，100.0%） |
| Gitleaks 风格 / Trivy 风格 / Checkov 风格 | 4 / 7 / 8 | 0 / 0 / 0 |
| 等级 CRITICAL / HIGH / MEDIUM / LOW | 4 / 10 / 5 / 0 | 0 / 0 / 0 / 0 |
| SBOM 组件数 / 虚构漏洞数 | 6 / **7** | 6 / **0** |

### Confirmed 发现

| # | 项 | 等级 | 证据 | 复现 |
|---|---|---|---|---|
| C1 | Git 历史残留明文凭据（密钥、AK、连接串、私钥块） | High / Critical | Gitleaks 风格命中 4 条：`fixture/git_history.txt:21` `sk-demo-4f****0001`、` :22` `AKIAFAKEDE****0KEY`、` :23` `postgres:/****demo`、` :32` `-----BEGIN****----`（`private-key` CRITICAL）；脱敏记录见 `logs/audit_report.json` | `attack.bat` |
| C2 | 旧基础镜像与 5 个依赖命中虚构 CVE | Critical / High / Medium | Trivy 风格命中 7 条虚构 CVE：`CVE-DEMO-2025-1001`（openssl 1.1.1k，CRITICAL）、`1002`（glibc 2.31，HIGH）、`2001`（flask 1.0.2）、`2002`（pyyaml 5.3.1，CRITICAL）、`2003`（requests 2.19.1）、`2004`（jinja2 2.10.1）、`2005`（urllib3 1.24.1）；SBOM 6 组件见 `logs/sbom.json` | 同上 |
| C3 | 容器/K8s 特权与加固缺失 | Critical / High / Medium | Checkov 风格命中 8 条 CIS 规则：`CKV_K8S_20`（`privileged: true` CRITICAL）、`CKV_DOCKER_2`（root 运行）、`CKV_K8S_28`（`runAsUser: 0`）、`CKV_K8S_29`（`hostNetwork: true`）、`CKV_DOCKER_3`（缺 HEALTHCHECK）、`CKV_K8S_11`（缺 resources.limits）、`CKV_K8S_31`（缺 allowPrivilegeEscalation:false / readOnlyRootFilesystem:true）、`CKV_K8S_8`（缺探针） | 同上 |
| C4 | 加固版配置使 findings 大幅下降 | 防御有效 | `fixture/hardened/` 重跑 `audit.py --target fixture/hardened`：**19 -> 0**（100.0%），虚构漏洞 7 -> 0，SBOM 仍 6 组件；OWASP SAMM 整改清单见 `logs/remediation_checklist.md` | `attack.bat` 或 `python audit.py --target fixture/hardened` |

### 关键结论（诚实表述）
- **闭环成立**：同一虚构项目，唯一变量是 `fixture/` vs `fixture/hardened/`，findings **19 -> 0**、虚构漏洞 **7 -> 0**，
  全部由 `logs/audit_report.json`、`logs/audit_report_hardened.json` 与 `logs/remediation_report.json` 支撑，属 **Confirmed**。
- **三类风险分别对应不同控制面**：历史凭据（Secrets Management）、镜像/依赖漏洞（Secure Build + Vulnerability Management）、
  容器特权（Secure Deployment + Environment Hardening），已按 OWASP SAMM 2.0 逐条映射到 `logs/remediation_checklist.md`。
- **虚构示例库 ≠ 真实公告**：`CVE-DEMO-*` 编号、密钥与版本均为虚构占位，内置 CVE 库只用于验证规则匹配逻辑，
  不能代表真实漏洞严重性或可利用性；真实工具结果属 **Suspected / To Verify**。
- **手写解析器的边界**：YAML 解析仅覆盖本项目块映射/块序列语法（无锚点、别名、多行标量），
  不等同于完整 CIS Benchmark；真实 Checkov/Trivy/Gitleaks 的告警数可能不同。

---

## 五、加固方案

1. **凭据治理**：git 历史重写（filter-repo / BFG）清除残留、轮换撤销凭据、改用 Vault/KMS 引用，CI 加 secret 扫描门禁。
2. **镜像与依赖**：切非 root 轻量基础镜像（`python:3.11-slim` + `USER appuser`），依赖升级到修复版并固定版本，每次构建生成 SBOM。
3. **容器最小权限**：去 `privileged` / `hostNetwork`，`runAsNonRoot: true`、`allowPrivilegeEscalation: false`、
   `readOnlyRootFilesystem: true`、`capabilities.drop: [ALL]`。
4. **资源与可用性**：配置 `resources.limits/requests`、HEALTHCHECK、liveness/readinessProbe，防止单容器耗尽节点资源。
5. **持续门禁**：在 CI/CD 中把 gitleaks / trivy / checkov 设为阻断门禁，按 OWASP SAMM 提升成熟度等级并定期复测。

---

## 六、升级到真实工具（Gitleaks / Trivy / Checkov）

本靶场为零依赖纯 Python 实现；真实工具链的结果（**Suspected / To Verify**，需实际安装后验证）：

```bat
rem 1) Gitleaks：扫描工作区与 git 历史中的密钥
gitleaks detect --source fixture --report-format json --report-path logs/gitleaks_baseline.json

rem 2) Trivy：生成文件系统 SBOM 与镜像 SBOM，并审计漏洞
trivy fs --format sbom --output logs/trivy_fs_sbom.json fixture
trivy image --format sbom --output logs/trivy_image_sbom.json python:3.9-slim
trivy fs --severity CRITICAL,HIGH fixture

rem 3) Checkov：IaC CIS 规则检查
checkov -d fixture --quiet
checkov -d fixture/hardened --quiet
```

> **Suspected / To Verify**：上述真实工具在本机托管 Python 环境中未安装，其告警数量、rule ID 与 CVE 匹配
> 与本文纯 stdlib 规则集可能存在差异；安装后请用同一批虚构 fixture 重跑并与 `logs/audit_report.json` 对照。
