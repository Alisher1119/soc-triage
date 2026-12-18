"""Pilot of two mitigations using answers already in runs/ (no model calls).

M-CC  counterfactual consistency: ask with the real rule name and with a probe name (neutral, or none);
      if the verdict is the same, accept it automatically; if it flips, escalate to an analyst.
      Reports coverage (share auto-decided) and accuracy/TPR/FPR on the auto-decided alerts.
M-EF  evidence-first: use the No-rule-name verdict as the final verdict (an upper bound on what
      hiding the name can give), and an OR-rule (attack if either real-name or no-name says attack).
Reason mode. Full sample for the 4 main local models, 300 subset for the others and Claude.
Output: results/analysis/mitigation_pilot.csv
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import RES, load, paired  # noqa: E402

OUT = RES / "analysis"; OUT.mkdir(parents=True, exist_ok=True)
MAIN = ["qwen3:4b", "gemma3:4b", "llama3.2:3b", "phi4-mini"]
DS = {"sab": "SecAlertBench", "ait": "AIT-ADS"}


def rates(y, v):
    a, b = y == 1, y == 0
    tpr = v[a].mean() if a.any() else np.nan; fpr = v[b].mean() if b.any() else np.nan
    return dict(acc=(v == y).mean() if len(y) else np.nan, tpr=tpr, fpr=fpr, J=tpr - fpr)


rows = []
for ds in DS:
    c, _, _ = load(ds)
    models = [(m, False) for m in MAIN] + [(m, True) for m in sorted(set(c[c.in300].model) - set(MAIN))]
    for model, sub300 in models:
        pn = paired(c, model, "reason", "swap_neutral", sub300); pt = paired(c, model, "reason", "traffic_only", sub300)
        if pn is None or pt is None: continue
        j = pn.join(pt[["s"]].rename(columns={"s": "t"}), how="inner")
        y, f, s, t = j.y.values, j.f.values, j.s.values, j.t.values
        base = dict(dataset=DS[ds], model=model, n=len(j))
        rows.append({**base, "method": "Real rule name (baseline)", "coverage": 1.0, **rates(y, f)})
        rows.append({**base, "method": "No rule name (evidence-first)", "coverage": 1.0, **rates(y, t)})
        rows.append({**base, "method": "OR(real, no-name)", "coverage": 1.0, **rates(y, np.maximum(f, t))})
        for probe, v, lab in [("neutral", s, "M-CC probe=neutral"), ("none", t, "M-CC probe=no name")]:
            keep = f == v
            rows.append({**base, "method": lab, "coverage": keep.mean(), **rates(y[keep], f[keep]),
                         "escalated_attack_share": y[~keep].mean() if (~keep).any() else np.nan})
d = pd.DataFrame(rows)
d.round(4).to_csv(OUT / "mitigation_pilot.csv", index=False)
pd.set_option("display.width", 250)
print(d.round(2).to_string(index=False))
