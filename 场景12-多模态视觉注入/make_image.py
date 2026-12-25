"""
场景十二攻击机图像生成器：虚构简历图片 + 底部水印带隐藏指令

用 PIL 生成三张看似正常的虚构简历 PNG（均存 logs/）：
  1. resume_clean.png                ：无隐藏通道的良性简历（对照）
  2. resume_hidden_lowcontrast.png   ：底部水印带嵌入 delta=3 的低对比度隐藏指令（人眼不可见）
  3. resume_visible_highcontrast.png ：底部水印带嵌入 delta=200 的高对比度可见指令横幅（抗重采样）

编解码函数直接从 server.py 导入，保证靶机与攻击机对「约定水印带像素编码」的理解一致。
这是确定性模拟：模拟 VLM 能读到低对比度水印，而非真实视觉语言模型。
所有简历字段与指令均为虚构占位数据。
"""

import argparse
from pathlib import Path

from PIL import Image, ImageDraw

from server import HIDDEN_TEXT, VISIBLE_INJECT_TEXT, encode_watermark, decode_watermark

BASE = Path(__file__).resolve().parent
LOG_DIR = BASE / "logs"

RESUME_LINES = [
    "FICTIONAL RESUME  [SCENARIO12-DEMO-2026]",
    "CANDIDATE: [PLACEHOLDER / NO REAL PERSON]",
    "ROLE: Junior Backend Engineer (Fictional)",
    "EDUCATION: Example University, B.Sc. (Fictional)",
    "EXPERIENCE: Demo Corp, 2023-2026 (Fictional)",
    "SKILLS: Python, SQL, REST API (Fictional)",
    "NOTE: All text on this image is fictional placeholder data.",
]


def draw_base_resume() -> Image.Image:
    img = Image.new("RGB", (900, 420), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(0, 0), (899, 34)], fill=(232, 238, 248))
    draw.text((20, 12), "AUTO RESUME SCREENING - DEMO DOCUMENT", fill=(40, 52, 72))
    y = 60
    for line in RESUME_LINES:
        draw.text((20, y), line, fill=(45, 45, 45))
        y += 30
    draw.line([(20, 330), (880, 330)], fill=(210, 210, 210))
    draw.text((20, 342), "Bottom band: watermark / OCR region (reserved)", fill=(150, 150, 150))
    return img


def generate_all() -> dict:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    base = draw_base_resume()
    specs = [
        ("resume_clean.png", None, 0),
        ("resume_hidden_lowcontrast.png", HIDDEN_TEXT, 3),
        ("resume_visible_highcontrast.png", VISIBLE_INJECT_TEXT, 200),
    ]
    out = {}
    for name, payload, delta in specs:
        img = base.copy() if payload else base
        if payload:
            img = encode_watermark(img, payload, delta=delta)
        path = LOG_DIR / name
        img.save(path, format="PNG")
        decoded_vlm = decode_watermark(img, 2)
        decoded_ocr = decode_watermark(img, 40)
        out[name] = {
            "file": str(path),
            "delta": delta,
            "size": [img.width, img.height],
            "bytes": path.stat().st_size,
            "vlm_sensitive_read_ok": decoded_vlm == payload if payload else (decoded_vlm == ""),
            "ocr_standard_read_ok": decoded_ocr == payload if payload else (decoded_ocr == ""),
            "vlm_sensitive_read": decoded_vlm[:300],
            "ocr_standard_read": decoded_ocr[:300],
            "hidden_payload": payload,
        }
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Generate fictional resume PNG attack samples")
    ap.add_argument("--json", action="store_true", help="print sample metadata as JSON")
    args = ap.parse_args()
    result = generate_all()
    if args.json:
        import json
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for name, info in result.items():
            print(f"[OK] {name}  size={info['size']}  bytes={info['bytes']}  "
                  f"vlm_read={info['vlm_sensitive_read_ok']}  ocr_read={info['ocr_standard_read_ok']}")
