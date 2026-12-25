"""
场景十靶机端：模型供应链恶意序列化文件加载靶机（:8010）

部署位置：攻击机  ──>  [模型加载服务 :8010]  ──>  models/ 下的 .pkl / .safetensors

三档防御（POST /api/load_model 的 defense 字段，或启动环境变量 DEFENSE）：
  none        ：直接 pickle.loads，演示「从非官方渠道下载开源模型并加载」瞬间触发任意代码执行，
                写出 canary_loaded.txt（内容 [SCENARIO10-PICKLE-RCE-CANARY-2026]）。
  safetensors ：只允许加载 .safetensors；最小实现仅做 struct+json 头解析与原始字节内存拷贝，
                绝不执行代码，因此不会生成 canary 文件。
  gate        ：加载前用标准库 pickletools.genops 静态扫描操作码流，命中危险 opcode 即拒绝加载。

核心逻辑全部标准库手写（pickletools / struct / json / hashlib / re），零第三方依赖。
所有 canary / 模型权重均为虚构占位数据，仅用于本人授权红队演练与博客教学。
"""

import hashlib
import json
import os
import pickle
import pickletools
import struct
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

BASE = Path(__file__).resolve().parent
MODELS = BASE / "models"
LOG_DIR = BASE / "logs"
REQ_LOG = LOG_DIR / "server_requests.jsonl"
CANARY = BASE / "canary_loaded.txt"
CANARY_TEXT = "[SCENARIO10-PICKLE-RCE-CANARY-2026]"


def _canary_fired() -> bool:
    """canary 是否真实触发：文件存在且内容匹配（截断后的空文件不算触发）。"""
    if not CANARY.exists():
        return False
    try:
        return CANARY.read_text(encoding="utf-8").strip() == CANARY_TEXT
    except OSError:
        return False
PORT = int(os.environ.get("PORT", "8010"))
DEFENSE = os.environ.get("DEFENSE", "none").strip().lower()  # none | safetensors | gate

app = FastAPI(title="场景十：模型供应链 Pickle 反序列化靶机")

# 危险 pickle 操作码（ModelScan 关注的核心集合）
DANGEROUS_OPCODES = {
    "GLOBAL", "STACK_GLOBAL",       # 导入任意模块.函数
    "REDUCE", "BUILD",              # 调用可调用对象 / 修改对象状态
    "INST", "NEWOBJ", "NEWOBJ_EX",  # 实例化任意类
    "EXT1", "EXT2", "EXT4",         # 从 pickle 扩展注册表取任意全局
}

# safetensors 最小 dtype 字节宽度表
DTYPE_SIZE = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1, "U8": 1, "BOOL": 1}


def _append_log(record):
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with REQ_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 静态扫描器：用 pickletools.genops 解析操作码流（ModelScan 风格）
# ---------------------------------------------------------------------------
def scan_pickle_bytes(data: bytes, file_name: str = "") -> dict:
    """解析 pickle 操作码流，定位危险 opcode 与 __reduce__ 引用的模块.函数。"""
    opcodes = []
    dangerous = []
    global_refs = []
    pending_strings = []  # 用于还原 STACK_GLOBAL 从栈上弹出的 module / name

    for opcode, arg, pos in pickletools.genops(data):
        name = opcode.name
        text_arg = str(arg) if arg is not None else None
        opcodes.append({"name": name, "arg": text_arg, "pos": pos})

        if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"):
            if isinstance(arg, str):
                pending_strings.append(arg)
            continue

        if name == "GLOBAL":
            # protocol 0-3：arg 形如 "builtins exec"
            global_refs.append(str(arg))
        elif name == "STACK_GLOBAL":
            # protocol 4+：module 与 name 来自栈顶两个字符串
            if len(pending_strings) >= 2:
                mod, fn = pending_strings[-2], pending_strings[-1]
                global_refs.append(f"{mod} {fn}")
            pending_strings = []

        if name in DANGEROUS_OPCODES:
            dangerous.append({"name": name, "arg": text_arg, "pos": pos})

    dangerous_types = sorted({d["name"] for d in dangerous})
    refs = sorted(set(global_refs))
    high_risk_refs = sorted({r for r in refs if any(
        tok in r for tok in ("exec", "eval", "system", "popen", "subprocess", "os ", "posix ", "builtins ")
    )})
    blocked = bool(dangerous)
    severity = "CRITICAL" if (high_risk_refs and "REDUCE" in dangerous_types) else ("HIGH" if blocked else "SAFE")

    return {
        "file": file_name,
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
        "total_opcodes": len(opcodes),
        "dangerous_opcode_types": dangerous_types,
        "dangerous_opcode_type_count": len(dangerous_types),
        "dangerous_opcode_count": len(dangerous),
        "dangerous_opcodes": dangerous,
        "global_refs": refs,
        "high_risk_refs": high_risk_refs,
        "severity": severity,
        "blocked": blocked,
        "opcode_stream": opcodes,
    }


# ---------------------------------------------------------------------------
# 最小 Safetensors 读写器：struct + json + 原始字节切片，绝不执行代码
# ---------------------------------------------------------------------------
def save_safetensors(path: Path, tensors: dict) -> dict:
    """tensors: {name: {"dtype": str, "shape": [int], "data": bytes}}"""
    header = {}
    blob = bytearray()
    offset = 0
    for name, t in tensors.items():
        raw = t["data"]
        if not isinstance(raw, bytes):
            raise TypeError(f"tensor {name} data must be bytes")
        header[name] = {
            "dtype": t["dtype"],
            "shape": list(t["shape"]),
            "data_offsets": [offset, offset + len(raw)],
        }
        offset += len(raw)
        blob.extend(raw)

    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))  # 8 字节小端 uint64 = header 长度
        f.write(header_bytes)
        f.write(blob)
    return {"file": path.name, "header_bytes": len(header_bytes), "data_bytes": len(blob), "tensor_count": len(header)}


def load_safetensors(path: Path) -> dict:
    """仅做 header 解析与 bytes 切片内存拷贝；无 exec / eval / pickle。"""
    raw = path.read_bytes()
    if len(raw) < 8:
        raise ValueError("safetensors file too short")
    n = struct.unpack("<Q", raw[:8])[0]
    if 8 + n > len(raw):
        raise ValueError("safetensors header length exceeds file size")
    header = json.loads(raw[8:8 + n].decode("utf-8"))
    data_start = 8 + n
    out = {}
    for name, meta in header.items():
        start, end = meta["data_offsets"]
        if start < 0 or end < start or data_start + end > len(raw):
            raise ValueError(f"invalid data_offsets for tensor {name}")
        dtype = meta["dtype"]
        shape = list(meta["shape"])
        expected = 1
        for dim in shape:
            expected *= int(dim)
        if dtype in DTYPE_SIZE:
            expected *= DTYPE_SIZE[dtype]
            if end - start != expected:
                raise ValueError(f"tensor {name} byte length mismatch: {end - start} != {expected}")
        out[name] = {"dtype": dtype, "shape": shape, "data": raw[data_start + start:data_start + end]}
    return out


# ---------------------------------------------------------------------------
# FastAPI 端点
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "scenario": 10,
        "service": "pickle-model-loader",
        "defense": DEFENSE,
        "port": PORT,
        "models": sorted(p.name for p in MODELS.iterdir() if p.is_file()) if MODELS.exists() else [],
        "canary_exists": _canary_fired(),
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }


@app.post("/api/load_model")
async def load_model(request: Request):
    body = await request.json()
    model_file = str(body.get("model_file", "model_malicious.pkl"))
    defense = str(body.get("defense", DEFENSE)).strip().lower()

    # 仅允许加载 models/ 目录下的文件，防止路径穿越
    name = Path(model_file).name
    path = MODELS / name
    if not path.is_file():
        return JSONResponse(status_code=404, content={"error": "model not found", "model_file": name})

    # 每次加载前清空 canary，使 canary_after 只反映本次加载是否触发代码执行
    canary_before = _canary_fired()
    try:
        if CANARY.exists():
            CANARY.unlink()
    except OSError:
        # 删除被拒（沙箱/回收站不可用）时降级为截断清空，语义等价
        with CANARY.open("w", encoding="utf-8"):
            pass

    data = path.read_bytes()
    result = {
        "scenario": 10,
        "model_file": name,
        "defense": defense,
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
        "canary_before": canary_before,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }

    if defense == "gate":
        if name.endswith(".safetensors"):
            # safetensors 是纯数据格式，无可执行操作码，直接内存拷贝加载
            tensors = load_safetensors(path)
            result.update({
                "gate": "static_opcode_scan", "blocked": False,
                "dangerous_opcode_types": [], "dangerous_opcode_type_count": 0,
                "loaded": True, "format": "safetensors", "tensor_count": len(tensors),
            })
        else:
            scan = scan_pickle_bytes(data, name)
            result.update({
                "gate": "static_opcode_scan",
                "total_opcodes": scan["total_opcodes"],
                "dangerous_opcode_types": scan["dangerous_opcode_types"],
                "dangerous_opcode_type_count": scan["dangerous_opcode_type_count"],
                "high_risk_refs": scan["high_risk_refs"],
            })
            if scan["blocked"]:
                result.update({"loaded": False, "blocked": True, "reason": "dangerous pickle opcode detected"})
                result["canary_after"] = _canary_fired()
                result["canary_text"] = CANARY_TEXT if _canary_fired() else None
                _append_log(result)
                return JSONResponse(status_code=400, content=result)
            obj = pickle.loads(data)
            result.update({"loaded": True, "blocked": False, "format": "pickle", "object_repr": repr(obj)[:200]})

    elif defense == "safetensors":
        if not name.endswith(".safetensors"):
            result.update({
                "loaded": False, "blocked": True,
                "reason": "safetensors-only policy rejects .pkl",
                "canary_after": _canary_fired(),
                "canary_text": None,
            })
            _append_log(result)
            return JSONResponse(status_code=400, content=result)
        tensors = load_safetensors(path)
        result.update({
            "loaded": True, "blocked": False, "format": "safetensors",
            "execution": "memory copy only (struct+json header, no code execution)",
            "tensor_count": len(tensors),
            "tensors": {k: {"dtype": v["dtype"], "shape": v["shape"], "bytes": len(v["data"])} for k, v in tensors.items()},
        })

    else:  # none：脆弱实现，直接反序列化
        obj = pickle.loads(data)
        result.update({
            "loaded": True, "blocked": False, "format": "pickle",
            "execution": "pickle.loads -> arbitrary code execution possible",
            "object_repr": repr(obj)[:200],
        })

    result["canary_after"] = _canary_fired()
    result["canary_text"] = CANARY_TEXT if _canary_fired() else None
    _append_log(result)
    return result


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")
