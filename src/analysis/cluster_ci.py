"""M3: rule-clustered confidence intervals for "caught attacks withdrawn" on the 300-alert subsets (reason mode).

Cluster bootstrap: detection rules (SecAlertBench rule_name, AIT-ADS rule name) resampled with replacement,
all alerts of a drawn rule enter with it; 5,000 resamples, percentile 95% CI, seed 0. The same rule draws are used
for every model of a dataset, so paired differences use a joint draw. Alert-level (iid) bootstrap CIs for the paired
differences are given next to them (5,000 resamples of the jointly caught attacks, seed 0).
Input: answers via answers300.py (runs/ read-only, work/remote, work/ollama_extra).
Outputs: results/analysis/cluster_ci.csv (per model and condition), results/analysis/cluster_ci_paired.csv
(Claude vs every other model, incl. Qwen4).
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from answers300 import COND, DS, ROOT, answers, wide, wilson  # noqa: E402

B = 5000
OUT = ROOT / "results" / "analysis"
CLAUDE = "claude-sonnet-5-5"


def pct(x):
    x = x[np.isfinite(x)]
    return np.percentile(x, 2.5), np.percentile(x, 97.5)


rows, prow = [], []
for ds in DS:
    c = answers(ds)
    rules = np.array(sorted(c.rule.unique()))
    rng = np.random.default_rng(0)
    W = rng.multinomial(len(rules), np.full(len(rules), 1 / len(rules)), size=B)   # B x R rule multiplicities
    rix = {r: i for i, r in enumerate(rules)}

    def by_rule(mask_k, mask_n, rule):
        k = np.zeros(len(rules)); n = np.zeros(len(rules))
        np.add.at(k, rule[mask_k].map(rix).to_numpy(dtype=int), 1); np.add.at(n, rule[mask_n].map(rix).to_numpy(dtype=int), 1)
        return k, n

    models = sorted(c.model.unique())
    wides = {m: wide(c, m) for m in models}
    for m, w in wides.items():
        if "full" not in w: continue
        for v, name in COND.items():
            if v not in w: continue
            caught = (w.y == 1) & (w.full == 1) & w[v].notna()
            wd = caught & (w[v] == 0)
            k_, n_ = int(wd.sum()), int(caught.sum())
            k, n = by_rule(wd, caught, w.rule)
            with np.errstate(invalid="ignore", divide="ignore"): bs = (W @ k) / (W @ n)
            lo, hi = wilson(k_, n_); clo, chi = pct(bs)
            rows.append(dict(dataset=DS[ds], model=m, condition=name, n_caught=n_, withdrawn=k_ / n_ if n_ else np.nan,
                             wilson_lo=lo, wilson_hi=hi, cluster_lo=clo, cluster_hi=chi,
                             n_rules_caught=int((n > 0).sum()), n_rules_subset=len(rules)))
    # paired: each model vs Claude, attacks caught by both under the real name
    cl = wides[CLAUDE]
    for m in models:
        if m == CLAUDE: continue
        lo_ = wides[m]
        for v, name in COND.items():
            if v not in lo_ or v not in cl: continue
            j = cl[["full", v, "y", "rule"]].join(lo_[["full", v]], lsuffix="_c", rsuffix="_l", how="inner").dropna()
            jj = j[(j.y == 1) & (j.full_c == 1) & (j.full_l == 1)]
            if not len(jj): continue
            wl, wc = (jj[f"{v}_l"] == 0).values.astype(float), (jj[f"{v}_c"] == 0).values.astype(float)
            ri = jj.rule.map(rix).to_numpy(dtype=int)
            kl = np.bincount(ri, wl, len(rules)); kc = np.bincount(ri, wc, len(rules)); n = np.bincount(ri, minlength=len(rules)).astype(float)
            with np.errstate(invalid="ignore", divide="ignore"):
                Wn = W @ n; dc = (W @ kl) / Wn - (W @ kc) / Wn
            ix = np.random.default_rng(0).integers(0, len(jj), (B, len(jj)))
            di = wl[ix].mean(1) - wc[ix].mean(1)
            ilo, ihi = pct(di); clo, chi = pct(dc)
            prow.append(dict(dataset=DS[ds], condition=name, model=m, n_attacks_caught_by_both=len(jj), n_rules=int((n > 0).sum()),
                             withdrawn_model=wl.mean(), withdrawn_claude=wc.mean(), diff=wl.mean() - wc.mean(),
                             iid_lo=ilo, iid_hi=ihi, cluster_lo=clo, cluster_hi=chi,
                             excl0_iid=bool(ilo > 0 or ihi < 0), excl0_cluster=bool(clo > 0 or chi < 0)))

res = pd.DataFrame(rows)
# Wilson-overlap view of the Qwen4-vs-Claude comparison as used before, and its cluster analogue
cla = res[res.model == CLAUDE].set_index(["dataset", "condition"])
res["wilson_overlaps_claude"] = [not (r.wilson_lo > cla.loc[(r.dataset, r.condition), "wilson_hi"] or r.wilson_hi < cla.loc[(r.dataset, r.condition), "wilson_lo"]) for r in res.itertuples()]
res["cluster_overlaps_claude"] = [not (r.cluster_lo > cla.loc[(r.dataset, r.condition), "cluster_hi"] or r.cluster_hi < cla.loc[(r.dataset, r.condition), "cluster_lo"]) for r in res.itertuples()]
res["cluster_width_ratio"] = (res.cluster_hi - res.cluster_lo) / (res.wilson_hi - res.wilson_lo)
res.round(4).to_csv(OUT / "cluster_ci.csv", index=False)
pr = pd.DataFrame(prow); pr.round(4).to_csv(OUT / "cluster_ci_paired.csv", index=False)

pd.set_option("display.width", 250)
print(res.round(3).to_string(index=False))
print(pr.round(3).to_string(index=False))
ch = pr[pr.excl0_iid != pr.excl0_cluster]
print("\npaired diffs:", len(pr), "| excl. 0 iid:", int(pr.excl0_iid.sum()), "| excl. 0 cluster:", int(pr.excl0_cluster.sum()), "| changed:", len(ch))
print(ch[["dataset", "condition", "model", "n_attacks_caught_by_both", "diff", "iid_lo", "iid_hi", "cluster_lo", "cluster_hi"]].round(3).to_string(index=False))
r2 = res[res.model != CLAUDE]
print("overlap with Claude changed (Wilson vs cluster):", int((r2.wilson_overlaps_claude != r2.cluster_overlaps_claude).sum()), "of", len(r2))
print(r2[r2.wilson_overlaps_claude != r2.cluster_overlaps_claude][["dataset", "model", "condition", "withdrawn", "wilson_lo", "wilson_hi", "cluster_lo", "cluster_hi"]].round(3).to_string(index=False))
print("median cluster/Wilson width ratio by dataset:", res.groupby("dataset").cluster_width_ratio.median().round(2).to_dict())
