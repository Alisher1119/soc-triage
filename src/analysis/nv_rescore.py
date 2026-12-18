"""Rebuild results/mitigation/eval_nv_<tag>.csv from the saved per-alert scores (no model call).
Review fix (2026-12-18): eval_neutral_variants.py used P(Attack) > 0.5 while eval_cf.py uses >= 0.5. Under bf16 some
scores are exactly 0.5, so "caught" and the original neutral-name withdrawal differed slightly between the CRT table and
the neutral-variant table. Both now use >= 0.5. Inputs: work/mitigation/scores_<tag>.csv, scores_nv_<tag>.csv (git-ignored).
Prints, per tag, how many scores sit exactly at 0.5.
"""
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]; W = ROOT / "work" / "mitigation"; RES = ROOT / "results" / "mitigation"


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0, mid - h), min(1, mid + h)


for f in sorted(W.glob("scores_nv_*.csv")):
    tag = f.stem[len("scores_nv_"):]
    sc = pd.read_csv(f)
    old = pd.read_csv(W / f"scores_{tag}.csv")
    old = old[old.variant.isin(["full", "swap_neutral"])][["set", "idx", "y", "variant", "p"]]
    allsc = pd.concat([old, sc], ignore_index=True)
    ties = int((allsc.p == 0.5).sum())
    res = []
    for s, d in allsc.groupby("set"):
        piv = d.pivot_table(index="idx", columns="variant", values="p") >= 0.5
        y = d.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
        caught = (y == 1) & piv["full"]
        for v in [c for c in piv.columns if c != "full"]:
            k, n = int((caught & ~piv[v]).sum()), int(caught.sum()); lo, hi = wilson(k, n)
            res.append(dict(model=tag, set=s, condition=v, n=len(piv), tpr=piv[v][y == 1].mean(), fpr=piv[v][y == 0].mean(),
                            acc=(piv[v] == (y == 1)).mean(), withdrawn=k / n if n else np.nan, withdrawn_lo=lo, withdrawn_hi=hi, caught=n))
    pd.DataFrame(res).round(4).to_csv(RES / f"eval_nv_{tag}.csv", index=False)
    print(f"{tag}: rebuilt, scores exactly 0.5: {ties} of {len(allsc)}")
