"""plot_hve.py:讀 results_hve.csv,畫 SHVE 與 ASHVE 的比較圖 hve_compare.png。"""
import csv
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager

# 中文字型:依序找 Windows、macOS、Linux 常見的繁中字型,用第一個找得到的
CJK_CANDIDATES = [
    "Microsoft JhengHei",                     # Windows(微軟正黑體)
    "PingFang TC", "Heiti TC", "Arial Unicode MS",   # macOS
    "Noto Sans CJK TC", "Noto Sans TC", "WenQuanYi Zen Hei",  # Linux
]
for f in font_manager.findSystemFonts():      # Linux 的 Noto .ttc 有時沒被自動登錄
    if "NotoSansCJK" in f or "NotoSansTC" in f:
        try:
            font_manager.fontManager.addfont(f)
        except Exception:
            pass
_installed = {f.name for f in font_manager.fontManager.ttflist}
_cjk = [n for n in CJK_CANDIDATES if n in _installed]
if _cjk:
    plt.rcParams["font.family"] = "sans-serif"
    plt.rcParams["font.sans-serif"] = _cjk + ["DejaVu Sans"]
else:
    print("警告:找不到中文字型,圖上的中文會變成方框。可安裝 Noto Sans TC 後再執行。")
plt.rcParams["axes.unicode_minus"] = False    # 中文字型下負號不會變方框

COLORS = {"SHVE": "#257de0", "ASHVE": "#f47230"}
MARKERS = {"SHVE": "o", "ASHVE": "s"}
TEXT, MUTED, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"

data = defaultdict(dict)
for r in csv.DictReader(open("results_hve.csv", encoding="utf-8")):
    data[(r["experiment"], r["metric"], r["scheme"])][r["param"]] = float(r["value"])


def panel(ax, exp, metric, title, ylabel, xlabel, order=None, logx=False):
    for s in ("SHVE", "ASHVE"):
        d = data[(exp, metric, s)]
        keys = order or sorted(d, key=float)
        xs = [float(k) if not order else i for i, k in enumerate(keys)]
        ys = [d[k] for k in keys]
        ax.plot(xs, ys, color=COLORS[s], marker=MARKERS[s], markersize=7, linewidth=2,
                markeredgecolor="white", markeredgewidth=1.5, label=s, zorder=3)
        ax.annotate(s, (xs[-1], ys[-1]), xytext=(6, 7 if s == "ASHVE" else -7), textcoords="offset points",
                    va="center", fontsize=9, color=TEXT)
        if order:
            ax.set_xticks(range(len(keys)), keys)
    if logx:
        ax.set_xscale("log", base=2)
        ks = sorted(data[(exp, metric, "SHVE")], key=float)
        ax.set_xticks([float(k) for k in ks], ks)
    ax.set_title(title, fontsize=11, color=TEXT, loc="left")
    ax.set_xlabel(xlabel, fontsize=9, color=MUTED)
    ax.set_ylabel(ylabel, fontsize=9, color=MUTED)
    ax.grid(True, color=GRID, linewidth=0.8, zorder=0)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=8)
    ax.margins(x=0.12)
    ax.set_ylim(bottom=0)                     # 從 0 開始,不誇大差距


fig, axes = plt.subplots(2, 2, figsize=(11, 7.5), dpi=150)
panel(axes[0, 0], "E1", "build_s", "(a) 建索引時間", "秒", "資料筆數 N", logx=True)
panel(axes[0, 1], "E1", "index_KB", "(b) 索引大小(密文理論值)", "KB", "資料筆數 N", logx=True)
panel(axes[1, 0], "E2", "query_ms", "(c) 查詢時間(N=4096)", "毫秒", "查詢範圍",
      order=["1%", "5%", "10%", "20%"])
panel(axes[1, 1], "E2", "token_S", "(d) token 的位置數 |S| 總和(N=4096)", "位置數", "查詢範圍",
      order=["1%", "5%", "10%", "20%"])
axes[0, 0].legend(frameon=False, fontsize=9, loc="upper left")
fig.suptitle("SHVE 與 ASHVE 效能比較(G-PPT 編碼、MAX=14、x=2、t=2)", fontsize=13, color=TEXT,
             x=0.01, ha="left")
fig.tight_layout(rect=(0, 0, 1, 0.96))
fig.savefig("hve_compare.png", facecolor="white")
print("已輸出 hve_compare.png")