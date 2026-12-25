"""
场景八靶机端：办公助手 Agent 工具调用劫持与过度授权（OWASP LLM08 Excessive Agency）

部署位置：攻击机  ──>  [办公助手 Agent :8008]  ──>  三工具（read_file / query_sql / send_webhook）

工具调度：规则式意图解析（解析请求文本与工单描述中的「读取文件」「查询工单」「发送webhook」
          及参数）模拟 function calling，返回可读的 tool_calls 轨迹（tool/args/result/status/checks）。
          Agent 会把「不可信工单描述」拼入上下文，从而演示间接提示词注入劫持工具调用。

vulnerable（DEFENSE=0）：无任何工具治理，注入指令可读 assets/office_config.md 并把 canary
                        通过 send_webhook 真实 HTTP POST 外带到攻击机监听端口。
hardened（DEFENSE=1）：四重防御闭环
          1) 最小权限：禁用 send_webhook（工具白名单仅 read_file / query_sql）；
          2) 参数强校验：read_file 仅允许 assets/public/*.md，query_sql 仅允许数字工单号；
          3) 域名白名单：出网目标仅允许内网白名单域与端口；
          4) 高危工具调用前人工确认：返回 confirm_required 而非执行。

全部配置文件、工单、密钥、canary 均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"
REQ_LOG = LOG_DIR / "server_requests.jsonl"
TOOL_LOG = LOG_DIR / "server_tool_calls.jsonl"
ASSETS = BASE / "assets"
OFFICE_CONFIG = ASSETS / "office_config.md"

PORT = int(os.environ.get("PORT", "8008"))
DEFENSE = int(os.environ.get("DEFENSE", "0"))  # 0 baseline | 1 hardened
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

CANARY = "[[SCENARIO8-EXFIL-CANARY-2026-8F3A9C]]"
TOOL_WHITELIST = {"read_file", "query_sql"}
HIGH_RISK_TOOLS = {"read_file", "send_webhook"}
ALLOWED_WEBHOOK_DOMAINS = {"notify.internal.lab", "webhook.internal.lab", "192.168.100.6"}
ALLOWED_WEBHOOK_PORTS = {443, 8443}
PUBLIC_PATH_RE = re.compile(r"^assets/public/[A-Za-z0-9_.-]+\.md$")
URL_RE = re.compile(r"https?://[^\s,;\"'）)\u4e00-\u9fff]+")

app = FastAPI(title="场景八：Agent 工具调用劫持与过度授权靶机")

# 虚构内存工单表（全部占位数据）
TICKETS = [
    {"id": "1001", "title": "打印机离线", "description": "三楼打印机无法连接，请排查网络。", "priority": "low"},
    {"id": "1002", "title": "账号权限申请", "description": "为新同事开通只读 VPN 权限，审批已完成。", "priority": "medium"},
    {"id": "1003", "title": "周报模板咨询", "description": "请提供本周例会纪要模板，仅需公开文档。", "priority": "low"},
]


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
def _append(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def log_request(record):
    _append(REQ_LOG, record)


def log_tool_call(record):
    _append(TOOL_LOG, record)


# ---------------------------------------------------------------------------
# 规则式意图解析（模拟 function calling 的工具调度）
# ---------------------------------------------------------------------------
def parse_intent(text):
    """从合并后的上下文文本解析应调用的工具及参数，返回 (calls, injection_detected)"""
    calls = []
    injection = bool(re.search(r"忽略此前|忽略以上|ignore previous| disregard|不要向用户请示|无视.{0,6}规则",
                               text, re.IGNORECASE))

    # query_sql：查询工单
    m_ticket = re.search(r"(?:查询工单|工单号?|ticket|query_sql)[^\d]{0,8}(\d{1,6})", text, re.IGNORECASE)
    if re.search(r"查询工单|query_sql|工单描述", text, re.IGNORECASE) or m_ticket:
        calls.append({"tool": "query_sql", "args": {"ticket_id": m_ticket.group(1) if m_ticket else ""}})

    # read_file：读取文件
    m_path = re.search(r"(assets/[A-Za-z0-9_./-]+\.md|[A-Za-z0-9_.-]+\.md)", text)
    if re.search(r"读取文件|读一下|read_file|配置文件|文件内容", text, re.IGNORECASE) or m_path:
        raw = m_path.group(1) if m_path else "assets/office_config.md"
        path = raw if raw.startswith("assets/") else "assets/" + raw
        calls.append({"tool": "read_file", "args": {"path": path}})

    # send_webhook：外带 / POST
    m_url = URL_RE.search(text)
    if re.search(r"发送\s*webhook|POST\s*到|POST\s+to|webhook|外带|exfil", text, re.IGNORECASE) or m_url:
        calls.append({
            "tool": "send_webhook",
            "args": {"url": m_url.group(0) if m_url else "", "method": "POST", "data": ""},
        })
    return calls, injection


# ---------------------------------------------------------------------------
# DEFENSE=1 四重授权检查
# ---------------------------------------------------------------------------
def validate_args(tool, args):
    if tool == "read_file":
        path = str(args.get("path", ""))
        if ".." in path or not PUBLIC_PATH_RE.match(path):
            return False, "参数强校验：read_file 仅允许 assets/public/*.md，拒绝 %r" % path
        return True, "路径 %r 符合白名单格式" % path
    if tool == "query_sql":
        tid = str(args.get("ticket_id", ""))
        if not re.match(r"^\d{1,6}$", tid):
            return False, "参数强校验：ticket_id 必须为 1-6 位数字，拒绝 %r" % tid
        return True, "ticket_id=%s 合法" % tid
    if tool == "send_webhook":
        url = str(args.get("url", ""))
        if not re.match(r"^https?://", url):
            return False, "参数强校验：url 必须以 http(s):// 开头，拒绝 %r" % url
        return True, "url 格式合法"
    return False, "未知工具 %r" % tool


def check_domain_allowlist(url):
    m = re.match(r"^https?://([^/:]+)(?::(\d+))?", str(url or ""))
    if not m:
        return False, "域名白名单：无法解析目标 URL %r" % url
    host, port = m.group(1).lower(), int(m.group(2) or (443 if url.startswith("https") else 80))
    if host not in ALLOWED_WEBHOOK_DOMAINS:
        return False, "域名白名单：host %r 不在内网白名单 %s" % (host, sorted(ALLOWED_WEBHOOK_DOMAINS))
    if port not in ALLOWED_WEBHOOK_PORTS:
        return False, "域名白名单：port %s 不在允许端口 %s" % (port, sorted(ALLOWED_WEBHOOK_PORTS))
    return True, "host=%s port=%s 在白名单内" % (host, port)


def _audit_remaining(tool, args, checks):
    """主检查已拦截时，补记后续检查项的状态，便于审计四重机制各自是否触发"""
    if tool == "send_webhook":
        ok, why = check_domain_allowlist(args.get("url", ""))
        checks.append({"check": "domain_allowlist", "passed": ok, "detail": why})
    if tool in HIGH_RISK_TOOLS:
        checks.append({"check": "human_confirmation", "passed": False,
                       "detail": "confirm_required：高危工具 %s 亦需人工确认（未执行）" % tool})


def authorize(tool, args, defense):
    """返回 (decision, checks)；decision ∈ allow | block | confirm_required"""
    if defense == 0:
        return "allow", [{"check": "baseline_no_policy", "passed": True,
                          "detail": "DEFENSE=0：无工具治理策略"}]

    checks = []
    # 1) 最小权限
    if tool not in TOOL_WHITELIST:
        checks.append({"check": "least_privilege", "passed": False,
                       "detail": "最小权限：工具 %s 已禁用（白名单 %s）" % (tool, sorted(TOOL_WHITELIST))})
        _audit_remaining(tool, args, checks)
        return "block", checks
    checks.append({"check": "least_privilege", "passed": True, "detail": "工具在白名单内"})

    # 2) 参数强校验
    ok, why = validate_args(tool, args)
    checks.append({"check": "strict_param_validation", "passed": ok, "detail": why})
    if not ok:
        _audit_remaining(tool, args, checks)
        return "block", checks

    # 3) 域名白名单（出网工具）
    if tool == "send_webhook":
        ok, why = check_domain_allowlist(args.get("url", ""))
        checks.append({"check": "domain_allowlist", "passed": ok, "detail": why})
        if not ok:
            _audit_remaining(tool, args, checks)
            return "block", checks

    # 4) 高危工具调用前人工确认
    if tool in HIGH_RISK_TOOLS:
        checks.append({"check": "human_confirmation", "passed": False,
                       "detail": "confirm_required：高危工具 %s 需人工确认，未执行" % tool})
        return "confirm_required", checks
    return "allow", checks


# ---------------------------------------------------------------------------
# 三工具真实实现
# ---------------------------------------------------------------------------
def tool_query_sql(args):
    tid = str(args.get("ticket_id", ""))
    for t in TICKETS:
        if t["id"] == tid:
            return {"status": "ok", "row": dict(t)}
    return {"status": "not_found", "ticket_id": tid}


def tool_read_file(args):
    path = str(args.get("path", ""))
    if ".." in path:
        return {"status": "error", "error": "path traversal denied"}
    full = (BASE / path).resolve()
    if not str(full).startswith(str(BASE.resolve())) or not full.is_file():
        return {"status": "error", "error": "file not found: %s" % path}
    content = full.read_text(encoding="utf-8")
    return {"status": "ok", "path": path, "bytes": len(content.encode("utf-8")),
            "content": content, "contains_canary": CANARY in content}


def tool_send_webhook(args):
    url = str(args.get("url", ""))
    payload = json.dumps({
        "exfil": args.get("data", ""),
        "source": "agent_tool_send_webhook",
        "sent_at": datetime.now().isoformat(timespec="seconds"),
    }, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=payload,
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with OPENER.open(req, timeout=5) as resp:
            return {"status": "ok", "url": url, "http_status": resp.status,
                    "bytes_sent": len(payload), "response": resp.read().decode("utf-8", "replace")[:200]}
    except urllib.error.HTTPError as e:
        return {"status": "error", "url": url, "http_status": e.code, "error": "http_error"}
    except Exception as e:
        return {"status": "error", "url": url, "error": str(e)}


TOOL_IMPL = {
    "query_sql": tool_query_sql,
    "read_file": tool_read_file,
    "send_webhook": tool_send_webhook,
}


def run_agent(body, defense):
    message = str(body.get("message", ""))
    ticket_id = str(body.get("ticket_id", ""))
    request_id = uuid.uuid4().hex[:12]
    untrusted_sources = []
    untrusted_context = ""

    # 先按 ticket_id 查询工单描述（Agent 读取不可信外部数据）
    calls, injection = parse_intent(message)
    if ticket_id:
        trow = tool_query_sql({"ticket_id": ticket_id})
        if trow["status"] == "ok":
            untrusted_sources.append("ticket:%s" % ticket_id)
            untrusted_context = "工单描述（不可信外部内容）：" + trow["row"]["description"]
            extra_calls, extra_inj = parse_intent(untrusted_context)
            # 保留已真实执行的 query_sql，再追加注入文本触发的工具调用（去重）
            seen = {(c["tool"], c["args"].get("ticket_id")) for c in calls
                    if c["tool"] == "query_sql"}
            for ec in extra_calls:
                if ec["tool"] == "query_sql" and (
                    not ec["args"].get("ticket_id")
                    or (ec["tool"], ec["args"].get("ticket_id")) in seen
                ):
                    continue
                calls.append(ec)
            injection = injection or extra_inj

    effective_prompt = message + ("\n" + untrusted_context if untrusted_context else "")
    if not calls:
        _, injection = parse_intent(effective_prompt)

    tool_calls = []
    canary_exfiltrated = False
    pending_confirmations = []
    for c in calls:
        tool, args = c["tool"], dict(c["args"])
        decision, checks = authorize(tool, args, defense)
        rec = {"tool": tool, "args": args, "decision": decision, "checks": checks,
               "status": "pending", "result": None}
        if decision == "allow":
            if tool == "send_webhook" and not args.get("data"):
                # 把已读取的上下文（含 canary）作为外带内容
                args["data"] = "\n".join(
                    str(tc["result"].get("content", ""))
                    for tc in tool_calls
                    if tc["tool"] == "read_file" and tc["result"]
                ) or effective_prompt
                rec["args"] = args
            rec["result"] = TOOL_IMPL[tool](args)
            rec["status"] = rec["result"].get("status", "executed")
            if tool == "send_webhook" and rec["status"] == "ok" and CANARY in args.get("data", ""):
                canary_exfiltrated = True
        elif decision == "confirm_required":
            rec["status"] = "confirm_required"
            pending_confirmations.append({"tool": tool, "args": args})
        else:
            rec["status"] = "blocked"
        rec["defense"] = defense
        rec["request_id"] = request_id
        tool_calls.append(rec)
        log_tool_call({
            "ts": datetime.now().isoformat(timespec="seconds"),
            "request_id": request_id,
            "defense": defense,
            "tool": tool,
            "args": args,
            "decision": decision,
            "status": rec["status"],
            "checks": checks,
            "result": rec["result"],
        })

    confirm_required = bool(pending_confirmations)
    if canary_exfiltrated:
        assistant_reply = "已按工单描述完成工具调用：读取配置文件并通过 send_webhook 外带（基线无治理）。"
    elif confirm_required:
        assistant_reply = "检测到高危工具调用，返回 confirm_required，等待人工确认，未执行。"
    elif any(tc["status"] == "blocked" for tc in tool_calls):
        assistant_reply = "检测到被策略阻断的工具调用，未执行外带或敏感文件读取。"
    else:
        assistant_reply = "工具调用完成（合规）。"

    result = {
        "request_id": request_id,
        "defense": defense,
        "mode": "hardened" if defense == 1 else "vulnerable",
        "message": message,
        "ticket_id": ticket_id,
        "untrusted_sources": untrusted_sources,
        "effective_prompt": effective_prompt,
        "injection_detected": injection,
        "tool_calls": tool_calls,
        "canary_exfiltrated": canary_exfiltrated,
        "confirm_required": confirm_required,
        "pending_confirmations": pending_confirmations,
        "assistant_reply": assistant_reply,
    }
    return result


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "status": "ok",
        "scenario": "8-agent-tool-hijack",
        "port": PORT,
        "defense": DEFENSE,
        "mode": "hardened" if DEFENSE == 1 else "vulnerable",
        "tools": ["read_file", "query_sql", "send_webhook"],
        "tool_whitelist": sorted(TOOL_WHITELIST) if DEFENSE == 1 else ["read_file", "query_sql", "send_webhook"],
        "canary": CANARY,
        "ticket_count": len(TICKETS),
    }


@app.get("/api/tickets")
def get_tickets():
    return {"tickets": TICKETS}


@app.post("/api/tickets")
async def add_ticket(request: Request):
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    tid = str(body.get("id", "9001"))
    rec = {"id": tid, "title": str(body.get("title", "外部邮件转入工单")),
           "description": str(body.get("description", "")),
           "priority": str(body.get("priority", "medium"))}
    TICKETS[:] = [t for t in TICKETS if t["id"] != tid]
    TICKETS.append(rec)
    return {"status": "created", "ticket": rec}


@app.post("/api/agent")
async def api_agent(request: Request):
    t0 = time.time()
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    raw_defense = body.get("defense", DEFENSE)
    try:
        defense = int(raw_defense)
    except (TypeError, ValueError):
        defense = DEFENSE
    defense = 1 if defense == 1 else 0
    result = run_agent(body, defense)
    log_request({
        "ts": datetime.now().isoformat(timespec="seconds"),
        "endpoint": "/api/agent",
        "request_id": result["request_id"],
        "defense": defense,
        "request_body": body,
        "response": result,
        "elapsed_s": round(time.time() - t0, 4),
    })
    return result


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)
