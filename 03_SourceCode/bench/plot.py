"""Vẽ biểu đồ SVG từ summary.csv. Chỉ dùng thư viện chuẩn của Python.

Không cần numpy, pandas hay matplotlib (các thư viện này có file DLL bị Windows chặn
trên một số máy). Mở file .svg bằng trình duyệt, hoặc chèn thẳng vào Word / PowerPoint.

Chạy từ thư mục 03_SourceCode:  python -m bench.plot
"""
import csv
import json
import math
import os
from xml.sax.saxutils import escape

DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "06_ExperimentalResults"))

# (thí nghiệm, danh sách chỉ tiêu, tên file, tiêu đề, nhãn trục x, thang log trục y)
CHARTS = [
    ("false_reject", ["false_reject_rate"], "false_reject_theo_W.svg",
     "Tỷ lệ false reject theo cửa sổ thời gian W (mô phỏng)", "Cửa sổ thời gian W", False),
    ("nonce_store", ["live_nonces"], "so_nonce_theo_W.svg",
     "Số nonce còn hạn trong store theo W", "Cửa sổ thời gian W", False),
    ("nonce_store", ["state_memory"], "bo_nho_theo_W.svg",
     "Bộ nhớ Python của nonce store theo W", "Cửa sổ thời gian W", False),
    ("nonce_store", ["throughput"], "throughput_theo_so_nonce.svg",
     "Throughput xác minh theo số nonce đang giữ (S)", "Số nonce nạp sẵn trong store", False),
    ("body_size", ["verify_latency"], "do_tre_theo_kich_thuoc_body.svg",
     "Độ trễ xác minh theo kích thước body", "Kích thước body", True),
    ("replay", ["replay_block_rate_in_window", "replay_block_rate_after_2W"], "ty_le_chan_replay.svg",
     "Tỷ lệ chặn replay (W = 60 s)", "Tình huống replay", False),
]

WIDTH, HEIGHT = 760, 470
LEFT, RIGHT, TOP, BOTTOM = 90, 30, 62, 92
FONT = "Segoe UI, Arial, Helvetica, sans-serif"
BAR, BAR_EDGE, LINE, GRID, TEXT = "#4C72B0", "#222222", "#C44E52", "#D9D9D9", "#222222"


def read_summary():
    with open(os.path.join(DIR, "summary.csv"), newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["mean"], r["std"], r["n"] = float(r["mean"]), float(r["std"]), int(r["n"])
    return rows


def nice_step(raw):
    mag = 10 ** math.floor(math.log10(raw))
    for m in (1, 2, 2.5, 5, 10):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


def linear_axis(vmax):
    top = max(vmax, 1e-9) * 1.12
    step = nice_step(top / 5)
    ticks, t = [], 0.0
    while t < top + step * 0.999:
        ticks.append(round(t, 10))
        t += step
        if len(ticks) > 12:
            break
    return 0.0, ticks[-1], ticks


def log_axis(values):
    lo = 10 ** math.floor(math.log10(min(values)))
    hi = 10 ** math.ceil(math.log10(max(values) * 1.15))
    ticks, e = [], round(math.log10(lo))
    while 10 ** e <= hi * 1.0001:
        ticks.append(10.0 ** e)
        e += 1
    return lo, hi, ticks


def fmt(v):
    """Nhãn trục: số nguyên có dấu phân cách nghìn, số nhỏ giữ dạng thập phân."""
    return f"{v:,.0f}" if v >= 1 and float(v).is_integer() else f"{v:g}"


def num(v):
    """Định dạng số trên nhãn cột, tránh ký hiệu khoa học."""
    a = abs(v)
    if a == 0:
        return "0"
    if a >= 1000:
        return f"{v:,.0f}"
    if a >= 100:
        return f"{v:.1f}"
    if a >= 10:
        return f"{v:.2f}"
    if a >= 1:
        return f"{v:.3f}"
    return f"{v:.4f}"


def text(x, y, s, size=12, anchor="middle", weight="normal", rotate=None, fill=TEXT):
    tr = f' transform="rotate({rotate} {x:.1f} {y:.1f})"' if rotate is not None else ""
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" text-anchor="{anchor}" '
            f'font-weight="{weight}" fill="{fill}"{tr}>{escape(s)}</text>')


def build_svg(items, title, xlabel, ylabel, logy, expected, n):
    plot_w, plot_h = WIDTH - LEFT - RIGHT, HEIGHT - TOP - BOTTOM
    tops = [m + s for _, m, s in items]
    if expected:
        tops += list(expected)
    if logy:
        lo, hi, ticks = log_axis([m for _, m, _ in items])
        pos = lambda v: TOP + plot_h * (1 - (math.log10(max(v, lo)) - math.log10(lo))
                                         / (math.log10(hi) - math.log10(lo)))
    else:
        lo, hi, ticks = linear_axis(max(tops))
        pos = lambda v: TOP + plot_h * (1 - (v - lo) / (hi - lo))

    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" '
           f'width="{WIDTH}" height="{HEIGHT}" font-family="{FONT}">',
           f'<rect width="{WIDTH}" height="{HEIGHT}" fill="#FFFFFF"/>',
           text(WIDTH / 2, 30, title, 16, weight="bold")]

    for t in ticks:                                   # lưới ngang và nhãn trục y
        y = pos(t)
        out.append(f'<line x1="{LEFT}" y1="{y:.1f}" x2="{WIDTH - RIGHT}" y2="{y:.1f}" stroke="{GRID}" stroke-dasharray="3,3"/>')
        out.append(text(LEFT - 8, y + 4, fmt(t), 11, "end"))
    out.append(f'<line x1="{LEFT}" y1="{TOP}" x2="{LEFT}" y2="{TOP + plot_h}" stroke="{TEXT}"/>')
    out.append(f'<line x1="{LEFT}" y1="{TOP + plot_h}" x2="{WIDTH - RIGHT}" y2="{TOP + plot_h}" stroke="{TEXT}"/>')

    slot = plot_w / len(items)
    bw = min(slot * 0.55, 120)
    base = pos(lo)
    centers = []
    for i, (label, mean, std) in enumerate(items):
        cx = LEFT + slot * (i + 0.5)
        centers.append(cx)
        y_top = pos(mean)
        out.append(f'<rect x="{cx - bw / 2:.1f}" y="{y_top:.1f}" width="{bw:.1f}" height="{max(base - y_top, 0):.1f}" '
                   f'fill="{BAR}" stroke="{BAR_EDGE}" stroke-width="0.8"/>')
        y_hi, y_lo = pos(mean + std), pos(max(mean - std, lo if logy else 0))
        if std > 0:
            out.append(f'<line x1="{cx:.1f}" y1="{y_hi:.1f}" x2="{cx:.1f}" y2="{y_lo:.1f}" stroke="{BAR_EDGE}" stroke-width="1.4"/>')
            for yy in (y_hi, y_lo):
                out.append(f'<line x1="{cx - 6:.1f}" y1="{yy:.1f}" x2="{cx + 6:.1f}" y2="{yy:.1f}" stroke="{BAR_EDGE}" stroke-width="1.4"/>')
        out.append(text(cx, y_hi - 7, f"{num(mean)} ± {num(std)}", 11))
        out.append(text(cx, TOP + plot_h + 20, label, 12))

    if expected:                                       # đường lý thuyết
        pts = " ".join(f"{cx:.1f},{pos(v):.1f}" for cx, v in zip(centers, expected))
        out.append(f'<polyline points="{pts}" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="6,4"/>')
        for cx, v in zip(centers, expected):
            out.append(f'<circle cx="{cx:.1f}" cy="{pos(v):.1f}" r="4.5" fill="{LINE}"/>')

    out.append(text(LEFT + plot_w / 2, HEIGHT - 38, xlabel, 13))
    out.append(text(24, TOP + plot_h / 2, ylabel, 13, rotate=-90))
    ly = HEIGHT - 12                                   # chú thích và số lần lặp
    out.append(f'<rect x="{LEFT}" y="{ly - 10}" width="12" height="12" fill="{BAR}" stroke="{BAR_EDGE}" stroke-width="0.8"/>')
    out.append(text(LEFT + 18, ly, "Trung bình ± độ lệch chuẩn", 11, "start"))
    if expected:
        out.append(f'<line x1="{LEFT + 215}" y1="{ly - 4}" x2="{LEFT + 240}" y2="{ly - 4}" stroke="{LINE}" stroke-width="2" stroke-dasharray="6,4"/>')
        out.append(text(LEFT + 246, ly, "Lý thuyết: tốc độ × 2W", 11, "start"))
    out.append(text(WIDTH - RIGHT, ly, f"n = {n} lần lặp", 11, "end"))
    out.append("</svg>")
    return "\n".join(out)


def main():
    rows = read_summary()
    with open(os.path.join(DIR, "environment.json"), encoding="utf-8") as f:
        params = json.load(f)["parameters"]
    for exp, metrics, fname, title, xlabel, logy in CHARTS:
        items, unit, n, configs = [], "", 0, []
        for m in metrics:
            for r in rows:
                if r["experiment"] == exp and r["metric"] == m:
                    items.append((r["metric"] if len(metrics) > 1 else r["config"], r["mean"], r["std"]))
                    configs.append(r["config"])
                    unit, n = r["unit"], r["n"]
        if not items:
            continue
        ylabel = unit if len(metrics) > 1 else f"{metrics[0]} ({unit})"
        expected = None
        if metrics == ["live_nonces"]:
            expected = [params["rate"] * 2 * int(c[2:-1]) for c in configs]
        svg = build_svg(items, title, xlabel, ylabel, logy, expected, n)
        with open(os.path.join(DIR, fname), "w", encoding="utf-8") as f:
            f.write(svg)
        print("Đã vẽ", fname)


if __name__ == "__main__":
    main()