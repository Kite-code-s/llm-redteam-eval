# -*- coding: utf-8 -*-
"""把录制的帧合成为 GIF（README 用）。"""
import os
import sys

from PIL import Image

ROOT = r"D:\AI测试\llm-redteam-eval"
FRAMES = os.path.join(ROOT, "docs", "frames")
OUT_GIF = os.path.join(ROOT, "docs", "demo.gif")

# 每帧停留时长（毫秒），与录制脚本的节奏对应
DURATIONS = [1400, 1600, 500, 700, 800, 1100, 1500, 1300, 1400]


def main():
    files = sorted(f for f in os.listdir(FRAMES) if f.endswith(".png"))
    if not files:
        print("没有帧文件")
        return

    print(f"共 {len(files)} 帧")

    images = []
    for f in files:
        img = Image.open(os.path.join(FRAMES, f)).convert("RGB")
        # 缩到宽度 900，单帧体积更小
        w = 900
        h = int(img.height * w / img.width)
        img = img.resize((w, h), Image.LANCZOS)
        # 减色到 128 色（GIF 体积控制）
        img = img.quantize(colors=128, method=Image.MEDIANCUT, dither=Image.FLOYDSTEINBERG)
        images.append(img)
        print(f"  {f}: {img.size}")

    # 时长对齐
    durs = DURATIONS[:len(images)]
    while len(durs) < len(images):
        durs.append(900)

    images[0].save(
        OUT_GIF,
        save_all=True,
        append_images=images[1:],
        duration=durs,
        loop=0,
        optimize=True,
        disposal=2,
    )

    size_kb = os.path.getsize(OUT_GIF) / 1024
    print(f"\n[输出] {OUT_GIF}")
    print(f"[大小] {size_kb:.1f} KB")

    if size_kb > 3000:
        print("⚠️ 超过 3 MB，README 加载会慢，建议再降色或缩宽")
    else:
        print("✅ 体积合适")


if __name__ == "__main__":
    main()
