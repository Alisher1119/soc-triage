"""AIT-ADS label sensitivity: do the main results hold on alert sets where the derived label is least likely to be wrong?

Uses runs/ait_cache.jsonl only (via percache.py). Reason mode; conditions Neutral name and No rule name vs Real rule name.
Subsets (defined on the 1,000-alert sample):
  all            every alert
  pure_rules     alerts of rules whose sampled alerts all have one label (label agrees with the rule)
  mixed_rules    alerts of rules with both labels in the sample (where a label error would hide)
  no_routine     without Login/sudo/UID-change rules (attack label rests on timing alone)
  drop_<scen>    leave one scenario out (8 subsets)
Label noise: flip a random 10% of labels (200 draws) and recompute; reports the 2.5-97.5% range.
Output: results/analysis/ait_label_sensitivity.csv, ait_label_sensitivity_summary.csv
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import COND, RES, load, paired  # noqa: E402

OUT = RES / "analysis"; OUT.mkdir(parents=True, exist_ok=True)
MAIN = ["qwen3:4b", "gemma3:4b", "llama3.2:3b", "phi4-mini"]
ROUTINE = ["PAM", "sudo", "UID"]
RNG = np.random.default_rng(0)


def wilson(k, n, z=1.959964):
    if not n: return np.nan, np.nan
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def measures(p):
    y, f, s = p.y.values, p.f.values, p.s.values
    a, b = y == 1, y == 0
    caught = a & (f == 1); k_w = int((caught & (s == 0)).sum()); n_c = int(caught.sum())
    tpr, fpr = s[a].mean() if a.any() else np.nan, s[b].mean() if b.any() else np.nan
    l1, u1 = wilson(int(s[a].sum()), int(a.sum())); l2, u2 = wilson(int(s[b].sum()), int(b.sum()))
    j_real = f[a].mean() - f[b].mean() if a.any() and b.any() else np.nan
    w_lo, w_hi = wilson(k_w, n_c)
    return dict(n=len(p), n_attack=int(a.sum()), n_benign=int(b.sum()), n_caught=n_c,
                withdrawn=k_w / n_c if n_c else np.nan, withdrawn_lo=w_lo, withdrawn_hi=w_hi,
                J_real=j_real, J=tpr - fpr, J_lo=(tpr - fpr) - np.hypot(tpr - l1, u2 - fpr), J_hi=(tpr - fpr) + np.hypot(u1 - tpr, fpr - l2))


c, _, _ = load("ait")
meta = c.drop_duplicates("idx").set_index("idx")[["y", "rule_name", "scenario", "source"]]
purity = meta.groupby("rule_name")["y"].nunique()
meta["pure"] = meta.rule_name.map(purity) == 1
meta["routine"] = meta.rule_name.map(lambda r: any(k in str(r) for k in ROUTINE))
subsets = {"all": meta.index, "pure_rules": meta.index[meta.pure], "mixed_rules": meta.index[~meta.pure],
           "no_routine": meta.index[~meta.routine]}
for scn in sorted(meta.scenario.unique()):
    subsets[f"drop_{scn}"] = meta.index[meta.scenario != scn]

print("rules:", len(purity), "| pure:", int((purity == 1).sum()), "| alerts in pure rules:", int(meta.pure.sum()),
      "| mixed:", int((~meta.pure).sum()), "| routine:", int(meta.routine.sum()))

rows = []
models = [(m, False) for m in MAIN] + [(m, True) for m in sorted(set(c[c.in300].model) - set(MAIN))]
for model, sub300 in models:
    for v in ["swap_neutral", "traffic_only"]:
        p0 = paired(c, model, "reason", v, sub300)
        if p0 is None: continue
        for name, ix in subsets.items():
            p = p0[p0.index.isin(ix)]
            if p.y.nunique() < 2 or len(p) < 30: continue
            rows.append(dict(model=model, sample="300" if sub300 else "1000", condition=COND[v], subset=name, **measures(p)))
        # label noise: flip 10% of labels
        sims = []
        for _ in range(200):
            q = p0.copy(); flip = RNG.random(len(q)) < 0.10
            q.loc[flip, "y"] = 1 - q.loc[flip, "y"]; m = measures(q); sims.append((m["withdrawn"], m["J"], m["J_real"]))
        sims = np.array(sims)
        rows.append(dict(model=model, sample="300" if sub300 else "1000", condition=COND[v], subset="flip10pct_labels", n=len(p0),
                         withdrawn=np.nanmean(sims[:, 0]), withdrawn_lo=np.nanpercentile(sims[:, 0], 2.5), withdrawn_hi=np.nanpercentile(sims[:, 0], 97.5),
                         J=np.nanmean(sims[:, 1]), J_lo=np.nanpercentile(sims[:, 1], 2.5), J_hi=np.nanpercentile(sims[:, 1], 97.5),
                         J_real=np.nanmean(sims[:, 2])))
d = pd.DataFrame(rows)
d.round(4).to_csv(OUT / "ait_label_sensitivity.csv", index=False)

# compact summary: per model and condition, value on all vs pure/mixed/no_routine, and range over drop-one-scenario
summ = []
for (m, s, cond), g in d.groupby(["model", "sample", "condition"]):
    g = g.set_index("subset"); drops = g[g.index.str.startswith("drop_")]
    r = dict(model=m, sample=s, condition=cond)
    for sub in ["all", "pure_rules", "mixed_rules", "no_routine", "flip10pct_labels"]:
        if sub in g.index:
            r[f"withdrawn_{sub}"] = g.loc[sub, "withdrawn"]; r[f"J_{sub}"] = g.loc[sub, "J"]
            r[f"J_real_{sub}"] = g.loc[sub, "J_real"]
    r["withdrawn_drop1_min"], r["withdrawn_drop1_max"] = drops.withdrawn.min(), drops.withdrawn.max()
    r["J_drop1_min"], r["J_drop1_max"] = drops.J.min(), drops.J.max()
    summ.append(r)
sm = pd.DataFrame(summ); sm.round(3).to_csv(OUT / "ait_label_sensitivity_summary.csv", index=False)
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)
print(sm.round(2).to_string(index=False))
