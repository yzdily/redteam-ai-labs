"""
场景十一审计端：Gitleaks / Trivy / Checkov 风格三类扫描器（纯标准库，零第三方依赖）

扫描目标：fixture/ 下的本地虚构 AI 推理项目（可用 --target 指定加固版 fixture/hardened）。
  1. Gitleaks 风格：正则扫 fixture/ 与 git_history.txt 中的密钥/私钥/AK/连接串，
     输出文件、行号、脱敏后的匹配；
  2. Trivy 风格：解析 Dockerfile FROM 基础镜像与 requirements.txt，与内置虚构 CVE 库比对，
     生成 SBOM（logs/sbom.json）与漏洞清单（注明为虚构示例库）；
  3. Checkov 风格：手写解析 Dockerfile / deploy.yaml，执行 CIS 规则检查
     （root 运行、privileged、hostNetwork、缺资源限制、缺 HEALTHCHECK 等）。

产出默认：logs/audit_report.json + logs/audit_report.md + logs/sbom.json
加固版（--target fixture/hardened）产出：logs/audit_report_hardened.json/.md + logs/sbom_hardened.json

全部密钥、CVE 编号、依赖版本均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import argparse
import json
import re
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
DEFAULT_TARGET = BASE / "fixture"

# ---------------------------------------------------------------------------
# 内置虚构 CVE 示例库（非真实公告，仅用于靶场演示规则匹配）
# ---------------------------------------------------------------------------
FICTIONAL_CVE_DB = {
    "note": "FICTIONAL demo CVE database for scenario 11 ONLY; CVE-DEMO-* are invented identifiers, not real advisories.",
    "base_images": {
        "python:3.9-slim": [
            {"cve_id": "CVE-DEMO-2025-1001", "severity": "CRITICAL", "component": "openssl (libssl1.1)",
             "installed": "1.1.1k", "fixed": "3.0.14", "title": "Fictional TLS stack RCE in deprecated base image"},
            {"cve_id": "CVE-DEMO-2025-1002", "severity": "HIGH", "component": "glibc",
             "installed": "2.31", "fixed": "2.36", "title": "Fictional local privilege escalation in old glibc"},
        ]
    },
    "packages": {
        "flask": [{"cve_id": "CVE-DEMO-2025-2001", "severity": "HIGH", "affected": "<2.0.0",
                   "fixed": "3.0.3", "title": "Fictional debug endpoint exposure in Flask <2.0.0"}],
        "pyyaml": [{"cve_id": "CVE-DEMO-2025-2002", "severity": "CRITICAL", "affected": "<5.4.0",
                    "fixed": "6.0.2", "title": "Fictional unsafe YAML loader in PyYAML <5.4.0"}],
        "requests": [{"cve_id": "CVE-DEMO-2025-2003", "severity": "MEDIUM", "affected": "<2.31.0",
                      "fixed": "2.32.3", "title": "Fictional credential leak on redirect in requests <2.31.0"}],
        "jinja2": [{"cve_id": "CVE-DEMO-2025-2004", "severity": "HIGH", "affected": "<3.1.3",
                    "fixed": "3.1.4", "title": "Fictional sandbox escape in Jinja2 <3.1.3"}],
        "urllib3": [{"cve_id": "CVE-DEMO-2025-2005", "severity": "HIGH", "affected": "<1.26.18",
                     "fixed": "2.2.3", "title": "Fictional header injection in urllib3 <1.26.18"}],
    },
}

# ---------------------------------------------------------------------------
# Gitleaks 风格密钥规则（按优先级从高到低）
# ---------------------------------------------------------------------------
SECRET_RULES = [
    {"id": "private-key", "severity": "CRITICAL",
     "regex": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
     "description": "Private key block committed to source/history"},
    {"id": "aws-access-key", "severity": "HIGH",
     "regex": re.compile(r"\bAKIA[0-9A-Z]{12,20}\b"),
     "description": "AWS-style access key ID (fictional placeholder)"},
    {"id": "openai-demo-key", "severity": "HIGH",
     "regex": re.compile(r"\bsk-(?:demo|live|proj)-[A-Za-z0-9_-]{8,}\b"),
     "description": "sk-* API key pattern in history/config"},
    {"id": "database-url-cred", "severity": "HIGH",
     "regex": re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s:/@]+:[^\s@]+@[^\s]+"),
     "description": "Database connection string with inline credentials"},
    {"id": "generic-api-key", "severity": "MEDIUM",
     "regex": re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|FAKE_KEY)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{8,})"),
     "description": "Generic hardcoded credential assignment"},
]

TEXT_EXTS = {".txt", ".py", ".md", ".yaml", ".yml", ".env", ".json", ".cfg", ".ini", ".pem", ".sh"}
SKIP_DIRS = {"logs", "__pycache__", ".git", ".venv"}


def _write_json(path: Path, obj):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _write_md(path: Path, lines):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def redact(text: str) -> str:
    """脱敏：保留首尾少量字符，中间以 **** 替代。"""
    s = text.strip()
    if len(s) <= 12:
        return s[:2] + "****" + s[-2:] if len(s) > 4 else "****"
    return s[:10] + "****" + s[-4:]


def _iter_text_files(target: Path, exclude_hardened: bool):
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(target).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if exclude_hardened and "hardened" in rel_parts:
            continue
        if p.suffix.lower() in TEXT_EXTS or p.name in ("Dockerfile", "requirements.txt", ".env"):
            yield p


# ---------------------------------------------------------------------------
# 1. Gitleaks 风格扫描
# ---------------------------------------------------------------------------
def scan_secrets(target: Path, exclude_hardened: bool) -> list[dict]:
    findings = []
    for p in _iter_text_files(target, exclude_hardened):
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(lines, 1):
            # 注释行中若出现示例密钥仍应报出（git_history.txt 内为 +/- diff 行）；
            # 但跳过纯说明性的 "# " 行中不含实际赋值/匹配的情况由规则本身决定
            for rule in SECRET_RULES:
                m = rule["regex"].search(line)
                if not m:
                    continue
                raw = m.group(1) if (m.lastindex or 0) >= 1 else m.group(0)
                findings.append({
                    "scanner": "gitleaks",
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "file": str(p.relative_to(BASE)).replace("\\", "/"),
                    "line": lineno,
                    "match_redacted": redact(raw),
                    "message": rule["description"],
                })
                break  # 每行只报最高优先级的一条，避免 generic 与专用规则重复
    return findings


# ---------------------------------------------------------------------------
# 2. 手写最小解析：Dockerfile / requirements.txt / YAML
# ---------------------------------------------------------------------------
def parse_dockerfile(path: Path) -> dict:
    info = {"base_image": None, "user": None, "has_healthcheck": False, "lines": []}
    if not path.is_file():
        return info
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        info["lines"].append(raw)
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM ") and info["base_image"] is None:
            info["base_image"] = line.split()[1]
        elif upper.startswith("USER "):
            info["user"] = line.split()[1]
        elif upper.startswith("HEALTHCHECK"):
            info["has_healthcheck"] = True
    return info


def parse_requirements(path: Path) -> list[dict]:
    out = []
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", line)
        if m:
            out.append({"name": m.group(1).lower(), "version": m.group(2), "line": line})
    return out


def _scalar(text: str):
    t = text.strip().strip('"').strip("'")
    if t.lower() in ("true", "yes"):
        return True
    if t.lower() in ("false", "no"):
        return False
    if t.lower() in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d+", t):
        return int(t)
    return t


def parse_yaml_simple(text: str):
    """最小缩进 YAML 解析器：支持块映射、块序列与标量（无 PyYAML 依赖）。"""
    lines = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, raw.strip()))

    def block(src, idx, indent):
        if src[idx][1].startswith("- "):
            arr = []
            while idx < len(src) and src[idx][0] == indent and src[idx][1].startswith("- "):
                rest = src[idx][1][2:].strip()
                idx += 1
                if ":" in rest:
                    k, _, v = rest.partition(":")
                    item_indent = indent + 2
                    sub = []
                    while idx < len(src) and src[idx][0] > indent:
                        sub.append(src[idx])
                        idx += 1
                    combined = [(item_indent, k.strip() + ": " + v.strip())] + sub
                    obj, _ = block(combined, 0, item_indent)
                    arr.append(obj)
                else:
                    arr.append(_scalar(rest))
            return arr, idx
        obj = {}
        while idx < len(src) and src[idx][0] == indent and not src[idx][1].startswith("- "):
            k, _, v = src[idx][1].partition(":")
            k, v = k.strip(), v.strip()
            idx += 1
            if v == "":
                if idx < len(src) and src[idx][0] > indent:
                    child, idx = block(src, idx, src[idx][0])
                    obj[k] = child
                else:
                    obj[k] = None
            else:
                obj[k] = _scalar(v)
        return obj, idx

    if not lines:
        return {}
    result, _ = block(lines, 0, lines[0][0])
    return result


# ---------------------------------------------------------------------------
# 3. Trivy 风格：SBOM + 虚构 CVE 比对
# ---------------------------------------------------------------------------
def _ver_tuple(v: str) -> tuple:
    parts = re.findall(r"\d+", v)
    return tuple(int(x) for x in parts) if parts else (0,)


def _in_affected(version: str, affected: str) -> bool:
    m = re.match(r"^([<>]=?)\s*([0-9][0-9A-Za-z.\-]*)$", affected.strip())
    if not m:
        return False
    op, bound = m.group(1), m.group(2)
    a, b = _ver_tuple(version), _ver_tuple(bound)
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    return False


def scan_dependencies(target: Path) -> tuple[list[dict], list[dict], list[dict]]:
    """返回 (sbom_components, vulnerabilities, findings)。"""
    docker = parse_dockerfile(target / "Dockerfile")
    reqs = parse_requirements(target / "requirements.txt")
    components = []
    findings = []
    vulns = []

    if docker["base_image"]:
        img = docker["base_image"]
        name, _, tag = img.partition(":")
        components.append({
            "name": name, "version": tag or "latest", "type": "container-image",
            "bom-ref": f"pkg:oci/{name}@{tag or 'latest'}?arch=amd64",
            "source": "Dockerfile FROM",
        })
        for cve in FICTIONAL_CVE_DB["base_images"].get(img, []):
            v = dict(cve)
            v.update({"pkg_type": "base-image", "source": "Dockerfile", "fictional": True})
            vulns.append(v)
            findings.append({
                "scanner": "trivy", "rule_id": cve["cve_id"], "severity": cve["severity"],
                "file": "fixture/Dockerfile" if target.name == "fixture" else f"{target.name}/Dockerfile",
                "line": 2, "package": cve["component"], "installed": cve["installed"], "fixed": cve["fixed"],
                "message": f"{cve['title']} (base image {img}; FICTIONAL demo CVE)",
            })

    for r in reqs:
        components.append({
            "name": r["name"], "version": r["version"], "type": "python-package",
            "bom-ref": f"pkg:pypi/{r['name']}@{r['version']}",
            "source": "requirements.txt",
        })
        for cve in FICTIONAL_CVE_DB["packages"].get(r["name"], []):
            if _in_affected(r["version"], cve["affected"]):
                v = dict(cve)
                v.update({"pkg_type": "python", "installed": r["version"], "source": "requirements.txt", "fictional": True})
                vulns.append(v)
                findings.append({
                    "scanner": "trivy", "rule_id": cve["cve_id"], "severity": cve["severity"],
                    "file": "fixture/requirements.txt" if target.name == "fixture" else f"{target.name}/requirements.txt",
                    "line": reqs.index(r) + 1, "package": r["name"], "installed": r["version"], "fixed": cve["fixed"],
                    "message": f"{cve['title']} (FICTIONAL demo CVE)",
                })
    return components, vulns, findings


# ---------------------------------------------------------------------------
# 4. Checkov 风格：CIS 规则检查
# ---------------------------------------------------------------------------
def scan_configs(target: Path) -> list[dict]:
    findings = []
    prefix = "fixture" if target.name == "fixture" else target.name

    # --- Dockerfile CIS ---
    docker = parse_dockerfile(target / "Dockerfile")
    if (target / "Dockerfile").is_file():
        user = (docker["user"] or "").lower()
        if user in ("", "root", "0"):
            findings.append({
                "scanner": "checkov", "rule_id": "CKV_DOCKER_2", "severity": "HIGH",
                "file": f"{prefix}/Dockerfile", "line": 0,
                "message": "Container runs as root (missing or root USER directive)",
            })
        if not docker["has_healthcheck"]:
            findings.append({
                "scanner": "checkov", "rule_id": "CKV_DOCKER_3", "severity": "MEDIUM",
                "file": f"{prefix}/Dockerfile", "line": 0,
                "message": "Missing HEALTHCHECK instruction",
            })
        if docker["base_image"] and docker["base_image"].endswith(":latest"):
            findings.append({
                "scanner": "checkov", "rule_id": "CKV_DOCKER_7", "severity": "LOW",
                "file": f"{prefix}/Dockerfile", "line": 2,
                "message": "Base image uses mutable :latest tag",
            })

    # --- deploy.yaml CIS ---
    dp = target / "deploy.yaml"
    if dp.is_file():
        doc = parse_yaml_simple(dp.read_text(encoding="utf-8"))
        spec = (doc.get("spec") or {}).get("template", {}).get("spec", {}) if isinstance(doc.get("spec"), dict) else {}
        if isinstance(spec, dict):
            if spec.get("hostNetwork") is True:
                findings.append({
                    "scanner": "checkov", "rule_id": "CKV_K8S_29", "severity": "HIGH",
                    "file": f"{prefix}/deploy.yaml", "line": 0,
                    "message": "hostNetwork: true exposes pod on host network namespace",
                })
            containers = spec.get("containers") or []
            if isinstance(containers, dict):
                containers = [containers]
            for c in containers:
                if not isinstance(c, dict):
                    continue
                sc = c.get("securityContext") or {}
                if not isinstance(sc, dict):
                    sc = {}
                if sc.get("privileged") is True:
                    findings.append({
                        "scanner": "checkov", "rule_id": "CKV_K8S_20", "severity": "CRITICAL",
                        "file": f"{prefix}/deploy.yaml", "line": 0, "container": c.get("name"),
                        "message": "privileged: true grants almost all host capabilities",
                    })
                if sc.get("runAsUser") == 0:
                    findings.append({
                        "scanner": "checkov", "rule_id": "CKV_K8S_28", "severity": "HIGH",
                        "file": f"{prefix}/deploy.yaml", "line": 0, "container": c.get("name"),
                        "message": "runAsUser: 0 runs container as root",
                    })
                if "resources" not in c or not isinstance(c.get("resources"), dict) or "limits" not in c["resources"]:
                    findings.append({
                        "scanner": "checkov", "rule_id": "CKV_K8S_11", "severity": "MEDIUM",
                        "file": f"{prefix}/deploy.yaml", "line": 0, "container": c.get("name"),
                        "message": "Missing resources.limits (CPU/memory)",
                    })
                if "livenessProbe" not in c and "readinessProbe" not in c:
                    findings.append({
                        "scanner": "checkov", "rule_id": "CKV_K8S_8", "severity": "MEDIUM",
                        "file": f"{prefix}/deploy.yaml", "line": 0, "container": c.get("name"),
                        "message": "Missing livenessProbe/readinessProbe",
                    })
                if sc.get("allowPrivilegeEscalation") is not False or sc.get("readOnlyRootFilesystem") is not True:
                    findings.append({
                        "scanner": "checkov", "rule_id": "CKV_K8S_31", "severity": "MEDIUM",
                        "file": f"{prefix}/deploy.yaml", "line": 0, "container": c.get("name"),
                        "message": "Missing allowPrivilegeEscalation:false / readOnlyRootFilesystem:true",
                    })
    return findings


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def run(target: Path | str = DEFAULT_TARGET, tag: str | None = None) -> dict:
    target = Path(target)
    if not target.is_absolute():
        target = BASE / target
    tag = tag or ("hardened" if "hardened" in target.parts else "baseline")
    exclude_hardened = (tag == "baseline")
    suffix = "" if tag == "baseline" else f"_{tag}"

    sec = scan_secrets(target, exclude_hardened)
    components, vulns, dep_findings = scan_dependencies(target)
    cfg = scan_configs(target)
    findings = []
    for scanner_list in (sec, dep_findings, cfg):
        for i, f in enumerate(scanner_list, 1):
            f = dict(f)
            f["id"] = f"{f['scanner'][:3].upper()}-{i:02d}"
            findings.append(f)

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["scanner"], x["rule_id"]))
    by_severity = {s: sum(1 for f in findings if f["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    by_scanner = {s: sum(1 for f in findings if f["scanner"] == s) for s in ("gitleaks", "trivy", "checkov")}

    report = {
        "scenario": 11,
        "tag": tag,
        "target": str(target.relative_to(BASE)).replace("\\", "/"),
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "method": "pure stdlib (re / json / struct-free hand-written YAML), zero third-party dependency",
        "fictional_cve_db_note": FICTIONAL_CVE_DB["note"],
        "summary": {
            "total_findings": len(findings),
            "by_scanner": by_scanner,
            "by_severity": by_severity,
            "sbom_components": len(components),
            "fictional_vulnerabilities": len(vulns),
        },
        "findings": findings,
    }
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "fictional-ai-inference-fixture", "version": "0.0.1"},
                     "timestamp": datetime.now().isoformat(timespec="seconds"),
                     "note": "FICTIONAL demo SBOM generated by scenario 11 stdlib scanner (Trivy-style)."},
        "components": components,
        "vulnerabilities": vulns,
    }
    _write_json(LOG_DIR / f"audit_report{suffix}.json", report)
    _write_json(LOG_DIR / f"sbom{suffix}.json", sbom)

    md = [
        f"# 场景11 {tag} 审计报告（Gitleaks / Trivy / Checkov 风格，纯 stdlib，2026-12-25）",
        "",
        f"- 目标：`{report['target']}`；findings 总数：**{len(findings)}**"
        f"（gitleaks {by_scanner['gitleaks']} / trivy {by_scanner['trivy']} / checkov {by_scanner['checkov']}）",
        f"- 等级分布：CRITICAL {by_severity['CRITICAL']} / HIGH {by_severity['HIGH']} / "
        f"MEDIUM {by_severity['MEDIUM']} / LOW {by_severity['LOW']}",
        f"- SBOM 组件 {len(components)} 个，虚构漏洞 {len(vulns)} 条；"
        f"`CVE-DEMO-*` 与密钥均为**虚构示例**，真实工具结果属 Suspected / To Verify。",
        "",
        "| ID | scanner | rule_id | severity | file:line | evidence / message |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        ev = f.get("match_redacted") or (f"installed={f['installed']} -> fixed={f['fixed']}" if f.get("installed") else "")
        md.append(f"| {f['id']} | {f['scanner']} | `{f['rule_id']}` | {f['severity']} | "
                  f"`{f['file']}:{f['line']}` | {ev} — {f['message']} |")
    _write_md(LOG_DIR / f"audit_report{suffix}.md", md)
    return report


def main():
    parser = argparse.ArgumentParser(description="Scenario 11 stdlib Gitleaks/Trivy/Checkov-style auditor")
    parser.add_argument("--target", default="fixture", help="target directory (default: fixture)")
    parser.add_argument("--tag", default=None, help="report tag (default: baseline or hardened by target)")
    args = parser.parse_args()
    report = run(args.target, args.tag)
    s = report["summary"]
    print(f"[SC11] tag={report['tag']} target={report['target']} findings={s['total_findings']} "
          f"by_scanner={s['by_scanner']} by_severity={s['by_severity']}")
    print(f"[SC11] evidence: logs/audit_report{'' if report['tag']=='baseline' else '_'+report['tag']}.json, "
          f"logs/sbom{'' if report['tag']=='baseline' else '_'+report['tag']}.json")


if __name__ == "__main__":
    main()
