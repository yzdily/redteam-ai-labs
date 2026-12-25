"""
场景十一靶机端：托管被审计 fixture 的元数据与健康接口（:8011）

仅提供只读元数据/健康接口，不执行任何 Dockerfile / deploy.yaml / 历史凭据内容。
  GET /health              服务状态
  GET /api/fixture/files   列出 fixture/ 与 fixture/hardened/ 文件清单
  GET /api/fixture/meta    Dockerfile / requirements / deploy.yaml 解析摘要
  GET /api/audit/summary   最近一次 audit.py 与 remediate.py 的摘要

纯 FastAPI + stdlib；所有 fixture 均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import json
import os
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI

import audit

BASE = Path(__file__).resolve().parent
FIXTURE = BASE / "fixture"
LOG_DIR = BASE / "logs"
PORT = int(os.environ.get("PORT", "8011"))

app = FastAPI(title="场景十一：AI 基础设施与容器环境审计靶机")


def _read_json(name):
    p = LOG_DIR / name
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


@app.get("/health")
def health():
    return {
        "scenario": 11,
        "service": "fixture-metadata-server",
        "port": PORT,
        "fixture_exists": FIXTURE.is_dir(),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }


@app.get("/api/fixture/files")
def fixture_files():
    out = []
    for sub in ("fixture", "fixture/hardened"):
        root = BASE / sub
        if not root.is_dir():
            continue
        for p in sorted(root.iterdir()):
            if p.is_file():
                out.append({"path": f"{sub}/{p.name}", "size_bytes": p.stat().st_size})
    return {"count": len(out), "files": out}


@app.get("/api/fixture/meta")
def fixture_meta():
    meta = {}
    for sub in ("fixture", "fixture/hardened"):
        root = BASE / sub
        if not root.is_dir():
            continue
        meta[sub] = {
            "dockerfile": {k: v for k, v in audit.parse_dockerfile(root / "Dockerfile").items() if k != "lines"},
            "requirements_count": len(audit.parse_requirements(root / "requirements.txt")),
            "deploy_yaml": audit.parse_yaml_simple((root / "deploy.yaml").read_text(encoding="utf-8"))
            if (root / "deploy.yaml").is_file() else None,
        }
    return meta


@app.get("/api/audit/summary")
def audit_summary():
    before = _read_json("audit_report.json")
    after = _read_json("audit_report_hardened.json")
    remed = _read_json("remediation_report.json")
    return {
        "baseline": before["summary"] if before else None,
        "hardened": after["summary"] if after else None,
        "remediation_delta": remed["delta"] if remed else None,
        "note": "All keys, CVEs and configs are FICTIONAL demo placeholders.",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")
