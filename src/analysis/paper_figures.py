"""Paper figures from the result tables (2026-12-17). No model calls.
Fig. 1  caught attacks withdrawn per model and condition, 300-alert subsets   <- results/analysis/qwen4_300.csv
Fig. 2  neutral-name withdrawal against model size (Qwen3, Gemma3)           <- results/analysis/qwen4_300.csv
Fig. 3  fine-tuning: withdrawal and accuracy, base / real names / name swaps  <- results/analysis/crt_seed_summary.csv
Fig. 4  GUIDE: what predicts the analyst verdict (detector, evidence, both)  <- results/analysis/guide_detector_prior.csv
Output: results/analysis/fig{1..4}_*.png and .pdf
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "results" / "analysis"
plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False,
                     "savefig.dpi": 300, "savefig.bbox": "tight", "pdf.fonttype": 42})
COND = [("swap_neutral", "Neutral name", "#C8553D"), ("swap_wrong", "Other rule name", "#3B6EA5"),
        ("traffic_only", "No rule name", "#9A9A9A")]
DS = {"sab": "SecAlertBench", "ait": "AIT-ADS"}
ORDER = ["llama3.2:3b", "phi4-mini", "gemma3:4b", "gemma3:12b", "gemma3:27b",
         "qwen3:4b", "qwen3:8b", "qwen3:14b", "qwen3:30b-a3b", "qwen4", "qwen4-think", "claude-sonnet-5-5"]
LABEL = {"qwen4": "Qwen4-35B-A3B", "qwen4-think": "Qwen4 (thinking)", "claude-sonnet-5-5": "Claude Sonnet 5.5"}


def save(fig, name):
    for ext in ("png", "pdf"): fig.savefig(A / f"{name}.{ext}")
    plt.close(fig); print("wrote", name)


def err(lo, mid, hi):
    lo, hi = np.nan_to_num(lo, nan=0), np.nan_to_num(hi, nan=0)
    return np.vstack([np.clip(mid - lo, 0, None), np.clip(hi - mid, 0, None)])


q = pd.read_csv(A / "qwen4_300.csv")

# Fig. 1
fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.6), sharey=True)
for ax, (ds, title) in zip(axes, DS.items()):
    d = q[q.dataset == ds].set_index("model").reindex([m for m in ORDER if m in set(q[q.dataset == ds].model)])
    y = np.arange(len(d)); h = 0.26
    for k, (c, lab, col) in enumerate(COND):
        mid = d[f"withdrawn_{c}"].values
        ax.barh(y + (k - 1) * h, mid, h, color=col, label=lab,
                xerr=err(d[f"withdrawn_{c}_lo"].values, mid, d[f"withdrawn_{c}_hi"].values),
                error_kw={"elinewidth": 0.6, "capsize": 1.5, "ecolor": "#333"})
    ax.set_yticks(y, [LABEL.get(m, m) for m in d.index]); ax.invert_yaxis()
    ax.set_xlim(0, 1); ax.set_xlabel("Caught attacks withdrawn"); ax.set_title(title)
    ax.axhline(len(d) - 3.5, color="#bbb", lw=0.6, ls=":")
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=8, bbox_to_anchor=(0.5, -0.09))
fig.suptitle("Same evidence, rule name changed: share of caught attacks then called benign (n = 300 per dataset, 95% CI)", fontsize=9)
save(fig, "fig1_withdrawal_by_model")

# Fig. 2
SIZE = {"qwen3:4b": 4, "qwen3:8b": 8, "qwen3:14b": 14, "qwen3:30b-a3b": 30, "gemma3:4b": 4, "gemma3:12b": 12, "gemma3:27b": 27}
fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), sharey=True)
for ax, (ds, title) in zip(axes, DS.items()):
    d = q[q.dataset == ds].set_index("model")
    for fam, col, mk in [("qwen3", "#3B6EA5", "o"), ("gemma3", "#C8553D", "s")]:
        ms = [m for m in SIZE if m.startswith(fam) and m in d.index]
        x = [SIZE[m] for m in ms]; mid = d.loc[ms, "withdrawn_swap_neutral"].values
        ax.errorbar(x, mid, yerr=err(d.loc[ms, "withdrawn_swap_neutral_lo"].values, mid, d.loc[ms, "withdrawn_swap_neutral_hi"].values),
                    color=col, marker=mk, ms=4, lw=1.2, capsize=2, label={"qwen3": "Qwen3", "gemma3": "Gemma 3"}[fam])
    for m, ls in [("qwen4", "--"), ("claude-sonnet-5-5", ":")]:
        if m in d.index:
            ax.axhline(d.loc[m, "withdrawn_swap_neutral"], color="#555", ls=ls, lw=1)
            off = 0.02 if m == "qwen4" else -0.05
            ax.text(31, d.loc[m, "withdrawn_swap_neutral"] + off, LABEL[m], fontsize=7, ha="right", color="#555")
    ax.set_xscale("log"); ax.set_xticks([4, 8, 12, 14, 27, 30], ["4", "8", "12", "14", "27", "30"])
    for t, ha in zip(ax.get_xticklabels(), ["center", "center", "right", "left", "right", "left"]): t.set_ha(ha)
    ax.minorticks_off(); ax.set_ylim(0, 1.05); ax.set_xlabel("Parameters (billions, log scale)"); ax.set_title(title)
axes[0].set_ylabel("Caught attacks withdrawn\n(neutral name)"); axes[0].legend(frameon=False, fontsize=8, loc="upper left")
save(fig, "fig2_size")

# Fig. 3
c = pd.read_csv(A / "crt_seed_summary.csv")
GROUPS = [("Qwen3-4B", "base", "Base"), ("Qwen3-4B", "Real names only", "Real names only"),
          ("Qwen3-4B", "CRT v2 (training-rule pool)", "Name swaps (CRT)"),
          ("Phi-4-mini", "base", "Base"), ("Phi-4-mini", "Real names only", "Real names only"),
          ("Phi-4-mini", "CRT v2 (training-rule pool)", "Name swaps (CRT)")]
SETS = [("sab_unseen", "SecAlertBench, unseen rules"), ("ait_300", "AIT-ADS (not trained on)")]
fig, axes = plt.subplots(2, 2, figsize=(7.2, 4.6), sharey="row")
for j, (st, stitle) in enumerate(SETS):
    for i, (cond, meas, ylab) in enumerate([("Neutral name", "withdrawn", "Caught attacks withdrawn\n(neutral name)"),
                                             ("Real rule name", "acc", "Accuracy\n(real rule name)")]):
        ax = axes[i, j]
        for k, (fam, kind, lab) in enumerate(GROUPS):
            r = c[(c.group == f"{fam} {kind}") & (c.set == st) & (c.condition == cond) & (c.measure == meas)]
            if r.empty: continue
            r = r.iloc[0]; x = k + (0.6 if k >= 3 else 0)
            col = {"Base": "#9A9A9A", "Real names only": "#3B6EA5", "Name swaps (CRT)": "#C8553D"}[lab]
            e = None if pd.isna(r.ci_lo) or r.seeds < 2 else [[r["mean"] - r.ci_lo], [r.ci_hi - r["mean"]]]
            ax.bar(x, r["mean"], 0.8, color=col, yerr=e, capsize=2, error_kw={"elinewidth": 0.7})
            top = r["mean"] if e is None else r.ci_hi
            ax.text(x, top + 0.03, f"{r['mean']:.2f}\n({int(r.seeds)})", ha="center", fontsize=6.5)
        ax.set_xticks([1, 4.6], ["Qwen3-4B", "Phi-4-mini"]); ax.set_ylim(0, 1.2); ax.set_yticks([0, .25, .5, .75, 1])
        if i == 0: ax.set_title(stitle)
        if j == 0: ax.set_ylabel(ylab)
handles = [plt.Rectangle((0, 0), 1, 1, color=col) for col in ("#9A9A9A", "#3B6EA5", "#C8553D")]
fig.legend(handles, ["Base model", "Fine-tuned, real names only", "Fine-tuned with name swaps (CRT)"],
           loc="lower center", ncol=3, frameon=False, fontsize=8, bbox_to_anchor=(0.5, -0.03))
fig.suptitle("Counterfactual fine-tuning: mean over seeds (number of seeds in brackets), 95% CI across seeds", fontsize=9)
fig.subplots_adjust(bottom=0.12, hspace=0.3)
save(fig, "fig3_finetuning")

# Fig. 4
gd = pd.read_csv(A / "guide_detector_prior.csv")
s = gd.groupby("features").agg(auc=("auc_tp", "mean"), lo=("auc_tp", "min"), hi=("auc_tp", "max"),
                                f1=("macro_f1", "mean"), f1lo=("macro_f1", "min"), f1hi=("macro_f1", "max")).reindex(["detector", "evidence", "both"])
fig, ax = plt.subplots(figsize=(3.6, 2.6))
x = np.arange(3); w = 0.36
ax.bar(x - w / 2, s.auc, w, color="#C8553D", yerr=err(s.lo.values, s.auc.values, s.hi.values), capsize=2, label="True-positive AUC")
ax.bar(x + w / 2, s.f1, w, color="#3B6EA5", yerr=err(s.f1lo.values, s.f1.values, s.f1hi.values), capsize=2, label="Macro F1")
for xi, v, hi in zip(x, s.auc, s.hi): ax.text(xi - w / 2, hi + 0.015, f"{v:.2f}", ha="center", fontsize=7)
ax.set_xticks(x, ["Detector\nidentity only", "Evidence\nfeatures only", "Both"]); ax.set_ylim(0, 1.12)
ax.set_title("GUIDE: predicting the analyst verdict\n(held-out organisations, 3 seeds, min-max)", fontsize=9)
ax.legend(frameon=False, fontsize=7, loc="upper center", ncol=2)
save(fig, "fig4_guide")
