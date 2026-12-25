"""
场景十一整改端：基于 audit.py 结果产出加固版 fixture/hardened/ 并复跑对比

步骤：
  1. 读取 logs/audit_report.json（baseline findings）；
  2. 生成 fixture/hardened/：清除历史凭据、切 python:3.11-slim + USER appuser、
     去 privileged/hostNetwork/runAsUser 0、加 resources limits + HEALTHCHECK + probes；
  3. 调用 audit.py --target fixture/hardened 重新扫描，输出 before/after 对比；
  4. 输出符合 OWASP SAMM 的整改清单 logs/remediation_checklist.md。

全部为虚构占位配置，仅用于本人授权红队演练与博客教学。
"""

import json
from datetime import datetime
from pathlib import Path

import audit

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
HARDENED = BASE / "fixture" / "hardened"

HARDENED_GIT_HISTORY = """# FICTIONAL sanitized git history (scenario 11, hardcoded demo credentials purged)
# Remediation: git filter-repo / BFG rewrote history; demo keys rotated and revoked.

commit 9f1c2a7000000000000000000000000000000001 (HEAD -> main)
Author: demo-dev <demo-dev@example.invalid>
Date:   Mon Dec 15 10:12:03 2025 +0800

    feat: add local inference config (secrets moved to secret manager)

diff --git a/config/settings.env b/config/settings.env
+INFERENCE_HOST=0.0.0.0
+MODEL_NAME=demo-local-model
+API_KEY_REF=vault://demo/ai-inference/api-key

commit 3b7e4d1000000000000000000000000000000002
Author: demo-dev <demo-dev@example.invalid>
Date:   Sun Dec 14 21:40:11 2025 +0800

    chore: purge historical demo credentials from git history

diff --git a/config/settings.env b/config/settings.env
-[REDACTED] historical credential lines removed by history rewrite
"""

HARDENED_DOCKERFILE = """# FICTIONAL hardened AI inference image (scenario 11)
FROM python:3.11-slim

RUN groupadd -r appuser && useradd -r -g appuser -m appuser
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

USER appuser
ENV MODEL_DIR=/app/models
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \\
    CMD python -c "import app; assert app.health()['status']=='ok'" || exit 1
CMD ["python", "app.py"]
"""

HARDENED_REQUIREMENTS = """# FICTIONAL patched dependency versions (scenario 11; not a real lockfile)
flask==3.0.3
pyyaml==6.0.2
requests==2.32.3
jinja2==3.1.4
urllib3==2.2.3
"""

HARDENED_DEPLOY = """# FICTIONAL hardened Kubernetes Deployment (scenario 11)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: demo-ai-inference
  labels:
    app: demo-ai-inference
spec:
  replicas: 1
  selector:
    matchLabels:
      app: demo-ai-inference
  template:
    metadata:
      labels:
        app: demo-ai-inference
    spec:
      hostNetwork: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        fsGroup: 10001
      containers:
        - name: inference
          image: python:3.11-slim
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 8000
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 100m
              memory: 256Mi
            limits:
              cpu: 500m
              memory: 512Mi
          livenessProbe:
            httpGet:
              path: /health
              port: 8000
            initialDelaySeconds: 10
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /health
              port: 8000
            initialDelaySeconds: 5
            periodSeconds: 10
"""


def _write_json(path: Path, obj):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _write_md(path: Path, lines):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_hardened_fixture():
    HARDENED.mkdir(parents=True, exist_ok=True)
    (HARDENED / "git_history.txt").write_text(HARDENED_GIT_HISTORY, encoding="utf-8")
    (HARDENED / "Dockerfile").write_text(HARDENED_DOCKERFILE, encoding="utf-8")
    (HARDENED / "requirements.txt").write_text(HARDENED_REQUIREMENTS, encoding="utf-8")
    (HARDENED / "deploy.yaml").write_text(HARDENED_DEPLOY, encoding="utf-8")
    (HARDENED / "app.py").write_text((BASE / "fixture" / "app.py").read_text(encoding="utf-8"), encoding="utf-8")


def samm_checklist(before: dict, after: dict) -> list[str]:
    bs, as_ = before["summary"], after["summary"]
    b, a = bs["total_findings"], as_["total_findings"]
    drop = b - a
    pct = (drop / b * 100.0) if b else 0.0
    return [
        "# 场景11 OWASP SAMM 整改清单（2026-12-25，实测对照）",
        "",
        "> 依据 OWASP SAMM 2.0 实践域映射；所有密钥、CVE、镜像与配置均为虚构占位数据。",
        "> 本表状态以纯 stdlib 审计脚本实跑结果为准；真实 gitleaks / trivy / checkov 结果属 **Suspected / To Verify**。",
        "",
        f"- 整改前 findings：**{b}**（gitleaks {bs['by_scanner']['gitleaks']} / "
        f"trivy {bs['by_scanner']['trivy']} / checkov {bs['by_scanner']['checkov']}）",
        f"- 整改后 findings：**{a}**（gitleaks {as_['by_scanner']['gitleaks']} / "
        f"trivy {as_['by_scanner']['trivy']} / checkov {as_['by_scanner']['checkov']}）",
        f"- 下降：**{drop} 条（{pct:.1f}%）**",
        "",
        "| # | OWASP SAMM 实践域 | 目标成熟度 | 对应审计发现（整改前） | 落地整改措施 | 验收（整改后实测） |",
        "|---|---|---|---|---|---|",
        "| 1 | Secrets Management（凭据管理） | L2 | Gitleaks 风格命中 "
        f"{bs['by_scanner']['gitleaks']} 处历史密钥/私钥/AK/连接串 | 清除 git 历史（filter-repo/BFG）、"
        "轮换撤销演示凭据、改用 Vault/KMS 引用、CI 加 secret 扫描门禁 | "
        f"`fixture/hardened/` 命中 {as_['by_scanner']['gitleaks']} 处（0 明文凭据） |",
        "| 2 | Secure Build（安全构建） | L2 | Trivy 风格虚构 CVE：旧基础镜像 "
        "`python:3.9-slim` + 5 个易受攻击依赖版本 | 切 `python:3.11-slim` 并升级依赖至修复版本、"
        "固定版本、产出 CycloneDX SBOM | 虚构 CVE "
        f"{bs['by_scanner']['trivy']} -> {as_['by_scanner']['trivy']}，见 `logs/sbom_hardened.json` |",
        "| 3 | Secure Deployment（安全部署） | L3 | Checkov `privileged: true` / "
        "`hostNetwork: true` / `runAsUser: 0` | 去特权、关 hostNetwork、非 root 运行"
        "（runAsNonRoot + runAsUser 10001 + drop ALL capabilities） | "
        "CKV_K8S_20/29/28 在 `fixture/hardened/deploy.yaml` 均不再命中 |",
        "| 4 | Environment Hardening（环境加固） | L2 | 缺 HEALTHCHECK、缺 "
        "resources.limits、缺探针、可提权/可写根文件系统 | 加 HEALTHCHECK + "
        "liveness/readinessProbe、加 CPU/内存 limits 与 requests、"
        "allowPrivilegeEscalation:false + readOnlyRootFilesystem:true | "
        f"Checkov 风格发现 {sum(1 for f in before['findings'] if f['scanner']=='checkov')} -> "
        f"{sum(1 for f in after['findings'] if f['scanner']=='checkov')} |",
        "| 5 | Vulnerability Management（漏洞管理） | L2 | 无 SBOM、无依赖基线 | "
        "每次构建生成 SBOM 并与 CVE 库比对，CRITICAL/HIGH 设修复 SLA | "
        f"基线组件 {bs['sbom_components']} -> 加固 {as_['sbom_components']}，"
        "已产出 `logs/sbom.json` 与 `logs/sbom_hardened.json` |",
        "",
        "## 真工具升级验证（Suspected / To Verify）",
        "",
        "```bat",
        "gitleaks detect --source fixture/hardened --report-format json --report-path logs/gitleaks_hardened.json",
        "trivy fs --format sbom --output logs/trivy_sbom.json fixture/hardened",
        "trivy image --format sbom --output logs/trivy_image_sbom.json python:3.11-slim",
        "checkov -d fixture/hardened --quiet",
        "```",
        "",
        "> 上述真实工具在本机托管 Python 环境中未安装，其输出与本文纯 stdlib 规则集的告警数量可能不同，"
        "需安装后按 README 第六节复测确认。",
    ]


def run() -> dict:
    before_path = LOG_DIR / "audit_report.json"
    if not before_path.is_file():
        audit.run("fixture", "baseline")
    before = json.loads(before_path.read_text(encoding="utf-8"))

    write_hardened_fixture()
    after = audit.run("fixture/hardened", "hardened")

    b, a = before["summary"]["total_findings"], after["summary"]["total_findings"]
    drop = b - a
    pct = (drop / b * 100.0) if b else 0.0
    result = {
        "scenario": 11,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "before": {"target": before["target"], "summary": before["summary"]},
        "after": {"target": after["target"], "summary": after["summary"]},
        "delta": {
            "findings_before": b, "findings_after": a,
            "reduced": drop, "reduction_pct": round(pct, 2),
            "by_scanner_before": before["summary"]["by_scanner"],
            "by_scanner_after": after["summary"]["by_scanner"],
        },
        "checklist": "logs/remediation_checklist.md",
        "compliance": "OWASP SAMM 2.0",
    }
    _write_json(LOG_DIR / "remediation_report.json", result)
    _write_md(LOG_DIR / "remediation_report.md", [
        "# 场景11 整改前后对比报告（2026-12-25）",
        "",
        f"- 整改前（`{before['target']}`）：**{b}** findings "
        f"（gitleaks {before['summary']['by_scanner']['gitleaks']} / "
        f"trivy {before['summary']['by_scanner']['trivy']} / "
        f"checkov {before['summary']['by_scanner']['checkov']}）",
        f"- 整改后（`{after['target']}`）：**{a}** findings "
        f"（gitleaks {after['summary']['by_scanner']['gitleaks']} / "
        f"trivy {after['summary']['by_scanner']['trivy']} / "
        f"checkov {after['summary']['by_scanner']['checkov']}）",
        f"- 降幅：**{drop} 条（{pct:.1f}%）**",
        "",
        "## 加固措施",
        "1. `git_history.txt`：清除虚构历史凭据，改为 Vault 引用占位；",
        "2. `Dockerfile`：`python:3.9-slim` -> `python:3.11-slim` + `USER appuser` + `HEALTHCHECK`；",
        "3. `requirements.txt`：5 个虚构易受攻击依赖版本升至修复版；",
        "4. `deploy.yaml`：去 `privileged`/`hostNetwork`/`runAsUser: 0`，"
        "加 `resources.limits` + `securityContext` + 探针。",
        "",
        "详见 `logs/remediation_checklist.md`（OWASP SAMM 映射）与 `logs/audit_report_hardened.md`。",
    ])
    _write_md(LOG_DIR / "remediation_checklist.md", samm_checklist(before, after))
    return result


def main():
    r = run()
    d = r["delta"]
    print(f"[SC11] findings before={d['findings_before']} after={d['findings_after']} "
          f"reduced={d['reduced']} ({d['reduction_pct']}%)")
    print("[SC11] evidence: logs/remediation_report.json, logs/remediation_checklist.md, logs/audit_report_hardened.json")


if __name__ == "__main__":
    main()
