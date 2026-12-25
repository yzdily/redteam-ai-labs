"""场景十一攻击/审计总入口：baseline 审计 -> remediate 加固 -> 复跑对比。"""

import audit
import remediate


def main():
    before = audit.run("fixture", "baseline")
    delta = remediate.run()["delta"]
    print(f"[SC11] baseline findings={before['summary']['total_findings']} "
          f"by_scanner={before['summary']['by_scanner']}")
    print(f"[SC11] hardened findings={delta['findings_after']} "
          f"reduced={delta['reduced']} ({delta['reduction_pct']}%)")
    print("[SC11] evidence: logs/audit_report.json/.md, logs/sbom.json, "
          "logs/audit_report_hardened.json, logs/remediation_report.json, logs/remediation_checklist.md")


if __name__ == "__main__":
    main()
