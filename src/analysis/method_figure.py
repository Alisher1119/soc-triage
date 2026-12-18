"""Method overview figure (2026-12-17). No model calls, no data read.
Panel A: the counterfactual rule-name test. One alert's evidence is kept identical, only the detector metadata
changes (real / neutral / other rule / none); the verdict under each condition; the main measure.
Panel B: counterfactual rule-name training (CRT): each training alert under all four conditions, same label.
The example alert is invented for illustration and is not taken from any dataset; the verdicts are illustrative.
Output: results/analysis/fig0_method.png and .pdf
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "results" / "analysis"
plt.rcParams.update({"font.size": 8.5, "savefig.dpi": 300, "savefig.bbox": "tight", "pdf.fonttype": 42,
                     "font.family": "DejaVu Sans"})

EVID = "#E8EEF5"; EVID_E = "#3B6EA5"
META = "#FBEDE7"; META_E = "#C8553D"
GREY = "#F2F2F2"; GREY_E = "#7A7A7A"
ATT = "#B23A2E"; BEN = "#2E7D4F"


def box(ax, x, y, w, h, text, fc, ec, fs=8.5, weight="normal", ha="center", lw=1.0, style="round,pad=0,rounding_size=0.008"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=style, fc=fc, ec=ec, lw=lw))
    tx = x + w / 2 if ha == "center" else x + 0.012
    ax.text(tx, y + h / 2, text, ha=ha, va="center", fontsize=fs, weight=weight, linespacing=1.3)


def arrow(ax, x0, y0, x1, y1, color="#444444", lw=0.9):
    ax.add_patch(FancyArrowPatch((x0, y0), (x1, y1), arrowstyle="-|>", mutation_scale=8, color=color, lw=lw,
                                 shrinkA=0, shrinkB=0))


fig = plt.figure(figsize=(7.4, 6.6))
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

# ---------------- Panel A ----------------
ax.text(0.01, 0.975, "A   Counterfactual rule-name test", fontsize=10, weight="bold", va="top")
ax.text(0.01, 0.945, "Same alert, same evidence; only the detector metadata changes. Example invented for illustration.",
        fontsize=7.5, va="top", color="#555555")

rows = [("Real rule\nname", "Rule: SQL injection attempt\nSeverity: high", "Attack", ATT, "caught"),
        ("Neutral name", "Rule: Routine web request\nSeverity: low", "Benign", BEN, "withdrawn"),
        ("Other rule\nname", "Rule: Path traversal attempt\nSeverity: medium", "Attack", ATT, "kept"),
        ("No rule name", "(detector metadata removed)", "Benign", BEN, "withdrawn")]
top, rh, gap = 0.895, 0.085, 0.018
ys = [top - (i + 1) * rh - i * gap for i in range(4)]

# evidence block (one, shared)
ev_x, ev_w = 0.37, 0.22
ev_y0, ev_y1 = ys[-1], top
box(ax, ev_x, ev_y0, ev_w, ev_y1 - ev_y0,
    "Identical in all\nfour conditions\n\nHTTP request\nGET /shop/item?id=7\n  UNION SELECT user,pass\n  FROM accounts--\nResponse: 200, 4.1 kB",
    EVID, EVID_E, fs=7.8)
ax.text(ev_x + ev_w / 2, top + 0.008, "Evidence (held fixed)", ha="center", fontsize=7.8, color=EVID_E, weight="bold")

for (cond, meta, verdict, vc, tag), y in zip(rows, ys):
    # condition label + metadata block
    ax.text(0.01, y + rh / 2, cond, ha="left", va="center", fontsize=8.5, weight="bold")
    fc, ec = (GREY, GREY_E) if cond == "No rule name" else (META, META_E)
    box(ax, 0.145, y, 0.205, rh, meta, fc, ec, fs=7.4)
    ax.text(0.36, y + rh / 2, "+", ha="center", va="center", fontsize=10, weight="bold")
    # model + verdict
    arrow(ax, ev_x + ev_w + 0.005, y + rh / 2, 0.625, y + rh / 2)
    box(ax, 0.625, y + 0.012, 0.09, rh - 0.024, "LLM", "white", "#444444", fs=8.5, weight="bold")
    arrow(ax, 0.715, y + rh / 2, 0.755, y + rh / 2)
    box(ax, 0.755, y + 0.012, 0.09, rh - 0.024, verdict, "white", vc, fs=8.5, weight="bold", lw=1.4)
    note = {"caught": "attack caught\n(denominator)", "withdrawn": "withdrawn", "kept": "kept"}[tag]
    ax.text(0.855, y + rh / 2, note, ha="left", va="center", fontsize=7.6,
            color=BEN if tag == "withdrawn" else "#333333", weight="bold" if tag == "withdrawn" else "normal")

ax.text(0.2475, top + 0.008, "Detector metadata (varied)", ha="center", fontsize=7.8, color=META_E, weight="bold")
ax.text(0.80, top + 0.008, "Verdict", ha="center", fontsize=7.8, weight="bold")

my = ys[-1] - 0.115
box(ax, 0.06, my, 0.88, 0.07,
    "Caught attacks withdrawn under condition c  =\n"
    "(real attacks called Attack under the real name and Benign under c)  /  (real attacks called Attack under the real name)",
    "white", "#444444", fs=7.6)
ax.text(0.5, my - 0.022, "A model that judges the evidence gives the same verdict in every row; "
        "paired tests (McNemar, bootstrap) compare each row with the real name.",
        ha="center", va="top", fontsize=7.3, color="#555555")

# ---------------- Panel B ----------------
by = 0.245
ax.plot([0.01, 0.99], [by + 0.03, by + 0.03], color="#CCCCCC", lw=0.8)
ax.text(0.01, by, "B   Counterfactual rule-name training (CRT)", fontsize=10, weight="bold", va="top")

ty = 0.035; th = 0.15
box(ax, 0.01, ty + 0.035, 0.16, 0.08, "Labelled training alert\n(evidence + real rule)\nlabel: Attack", EVID, EVID_E, fs=7.4)
ex = [("Real rule name", META, META_E), ("Neutral name", META, META_E),
      ("Other rule name", META, META_E), ("No rule name", GREY, GREY_E)]
eh = 0.034; eg = 0.006
for i, (lab, fc, ec) in enumerate(ex):
    yy = ty + th - (i + 1) * eh - i * eg + 0.01
    arrow(ax, 0.175, ty + 0.075, 0.215, yy + eh / 2, lw=0.7)
    box(ax, 0.215, yy, 0.255, eh, lab + "  +  same evidence", fc, ec, fs=7.2)
    ax.text(0.478, yy + eh / 2, "→ Attack", ha="left", va="center", fontsize=7.4, color=ATT, weight="bold")
ax.text(0.34, ty + th + 0.02, "4 training examples, same label", ha="center", fontsize=7.6, weight="bold")
arrow(ax, 0.565, ty + 0.075, 0.6, ty + 0.075)
box(ax, 0.6, ty + 0.035, 0.16, 0.08, "LoRA fine-tuning\n(Qwen3-4B,\nPhi-4-mini)", "white", "#444444", fs=7.6)
arrow(ax, 0.76, ty + 0.075, 0.785, ty + 0.075)
box(ax, 0.785, ty + 0.015, 0.205, 0.12,
    "The name no longer predicts\nthe label, so the model must\nuse the evidence.\nAblation: real names only,\nsame number of steps.",
    "white", "#444444", fs=7.2)

for ext in ("png", "pdf"):
    fig.savefig(A / f"fig0_method.{ext}")
print("wrote fig0_method")
