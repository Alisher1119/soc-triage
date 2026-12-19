"""Summarise counterfactual LoRA (CRT) vs real-name-only fine-tuning across seeds.

Reads results/mitigation/eval_*.csv (method == 'model'), writes
results/analysis/crt_seed_summary.csv: per training group, set and condition,
the mean, SD, min, max over seeds and a 95% t-interval across seeds.
"""
import glob
import pandas as pd
from scipy import stats

fs = sorted(glob.glob("results/mitigation/eval_*.csv"))
d = pd.concat([pd.read_csv(f) for f in fs])
d = d[d.method == "model"].copy()
def group(m):   # model family, training data, learning rate (base models kept apart per family)
    fam = "Phi-4-mini" if m.startswith("phi4mini") else "Qwen3-4B"
    if m.endswith("base") or m == "base": return f"{fam} base"
    kind = "CRT v2 (training-rule pool)" if "crtv2" in m else "CRT (name swaps)" if "crt" in m else "Real names only" if "real" in m else m
    return f"{fam} {kind}" + (" lr 3e-5" if "lr3e5" in m else "")
d["group"] = d.model.map(group)
rows = []
for (g, s, c), x in d.groupby(["group", "set", "condition"]):
    for m in ["withdrawn", "acc", "tpr", "fpr"]:
        v = x[m].dropna()
        k = len(v)
        mean, sd = v.mean(), (v.std(ddof=1) if k > 1 else float("nan"))
        h = stats.t.ppf(0.975, k - 1) * sd / k ** 0.5 if k > 1 else float("nan")
        rows.append(dict(group=g, set=s, condition=c, measure=m, seeds=k,
                         n_alerts=int(x.n.iloc[0]), mean=mean, sd=sd,
                         min=v.min(), max=v.max(), ci_lo=mean - h, ci_hi=mean + h))
out = pd.DataFrame(rows).round(3)
out.to_csv("results/analysis/crt_seed_summary.csv", index=False)
sel = out[(out.measure.isin(["withdrawn", "acc"]))]
print(sel.to_string(index=False))
