"""Discrimination per model, mode and condition: J = TPR - FPR (Youden's J) and balanced accuracy = (J + 1) / 2.

Input: results/{sab,ait}_llm_paper_table*.csv (written by src/soc_triage.ipynb). Nothing else is read.
CI: Newcombe's hybrid score interval (method 10, Newcombe 1998) for the difference of two independent
proportions, built from the Wilson limits already in the table. TPR and FPR come from disjoint alert sets
(real attacks vs benign alerts), so they are independent.

Output: results/analysis/discrimination_table.csv (all rows) and discrimination_reason_wide.csv
(reason mode, one row per dataset/subset/model, J with CI per condition).
"""
from pathlib import Path
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
RES, OUT = ROOT / "results", ROOT / "results" / "analysis"
OUT.mkdir(parents=True, exist_ok=True)

FILES = {("SecAlertBench", "all"): "sab_llm_paper_table.csv", ("SecAlertBench", "300"): "sab_llm_paper_table_300.csv",
         ("AIT-ADS", "all"): "ait_llm_paper_table.csv", ("AIT-ADS", "300"): "ait_llm_paper_table_300.csv",
         ("AIT-ADS", "by_source"): "ait_llm_paper_table_by_source.csv"}
CONDS = ["Real rule name", "Other rule name", "Neutral name", "No rule name"]


def newcombe(p1, l1, u1, p2, l2, u2):
    d = p1 - p2
    return d - np.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + np.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)


rows = []
for (ds, which), f in FILES.items():
    d = pd.read_csv(RES / f)
    d.insert(0, "dataset", ds)
    d["table"] = f
    rows.append(d)
d = pd.concat(rows, ignore_index=True)
# Wilson limits at a rate of exactly 0 or 1 can be ~1e-17 past it; clip before use
for k in ["attacks_caught", "benign_called_attack"]:
    d[k + "_lo"] = np.minimum(d[k + "_lo"].clip(0, 1), d[k]); d[k + "_hi"] = np.maximum(d[k + "_hi"].clip(0, 1), d[k])

d["J"] = d["attacks_caught"] - d["benign_called_attack"]
d["J_lo"], d["J_hi"] = newcombe(d["attacks_caught"], d["attacks_caught_lo"], d["attacks_caught_hi"],
                                d["benign_called_attack"], d["benign_called_attack_lo"], d["benign_called_attack_hi"])
for s in ["", "_lo", "_hi"]:
    d["balanced_accuracy" + s] = (d["J" + s] + 1) / 2
d["J_ci_excludes_0"] = (d["J_lo"] > 0) | (d["J_hi"] < 0)

cols = ["dataset", "subset", "model", "mode", "condition", "n", "attacks_caught", "benign_called_attack",
        "J", "J_lo", "J_hi", "balanced_accuracy", "balanced_accuracy_lo", "balanced_accuracy_hi", "J_ci_excludes_0",
        "caught_attacks_withdrawn", "caught_attacks_withdrawn_lo", "caught_attacks_withdrawn_hi", "table"]
d[cols].round(4).to_csv(OUT / "discrimination_table.csv", index=False)

r = d[d["mode"] == "reason"].copy()
r["cell"] = r.apply(lambda x: f"{x.J:+.2f} [{x.J_lo:+.2f}, {x.J_hi:+.2f}]", axis=1)
w = r.pivot_table(index=["dataset", "subset", "model"], columns="condition", values="cell", aggfunc="first")
w = w[[c for c in CONDS if c in w.columns]]
w["n"] = r.groupby(["dataset", "subset", "model"])["n"].min()
w.to_csv(OUT / "discrimination_reason_wide.csv")
pd.set_option("display.width", 250)
print(w.to_string())
