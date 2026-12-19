"""CRT retrain with the training-rule pool (crtv2) vs the original CRT (v1, leaked other-rule pool).

v1 drew the "other rule" metadata from all 241 rules, so held-out rules leaked into training
(674 of 2,150 other-rule examples). v2 = build_data.py --pool train, 0 leaks; seeds 0-2.
Both use label mode, P(Attack) >= 0.5 (same as eval_cf.py).

Input:  work/mitigation/scores_<tag>.csv (per alert: set, idx, y, rule, variant, p)
Output: results/analysis/crt_v2_per_seed.csv  one row per tag x set x condition:
            real-name accuracy (Wilson CI), attacks caught under the real name (n),
            withdrawn k/n with Wilson CI
        results/analysis/crt_v2_pooled.csv    per version x model x set x condition:
            seed mean (min, max) and alerts pooled over seeds (k/n, Wilson CI; seeds are not independent)
"""
from pathlib import Path

import pandas as pd
from statsmodels.stats.proportion import proportion_confint

ROOT = Path(__file__).resolve().parents[2]
W = ROOT / "work" / "mitigation"
OUT = ROOT / "results" / "analysis"

TAGS = {  # tag -> (version, model, seed); v1 seeds 0-2 to match v2
    "qwen3-4b-crt": ("v1 (leaked pool)", "Qwen3-4B", 0),
    "qwen3-4b-crt-s1": ("v1 (leaked pool)", "Qwen3-4B", 1),
    "qwen3-4b-crt-s2": ("v1 (leaked pool)", "Qwen3-4B", 2),
    "phi4mini-crt-s0": ("v1 (leaked pool)", "Phi-4-mini", 0),
    "phi4mini-crt-s1": ("v1 (leaked pool)", "Phi-4-mini", 1),
    "phi4mini-crt-s2": ("v1 (leaked pool)", "Phi-4-mini", 2),
    **{f"qwen3-4b-crtv2-s{s}": ("v2 (training-rule pool)", "Qwen3-4B", s) for s in range(3)},
    **{f"phi4mini-crtv2-s{s}": ("v2 (training-rule pool)", "Phi-4-mini", s) for s in range(3)},
}
COND = {"swap_neutral": "Neutral name", "swap_wrong": "Other rule name", "traffic_only": "No rule name"}


def wilson(k, n):
    if n == 0:
        return float("nan"), float("nan")
    return proportion_confint(k, n, method="wilson")


rows = []
for tag, (ver, model, seed) in TAGS.items():
    s = pd.read_csv(W / f"scores_{tag}.csv")
    s["pred"] = (s.p >= 0.5).astype(int)
    for st, x in s.groupby("set"):
        v = x.pivot_table(index=["idx", "y"], columns="variant", values="pred").reset_index()
        n = len(v)
        acc_k = int((v.full == v.y).sum())
        caught = v[(v.y == 1) & (v.full == 1)]
        for c, lab in COND.items():
            k = int((caught[c] == 0).sum())
            lo, hi = wilson(k, len(caught))
            alo, ahi = wilson(acc_k, n)
            rows.append(dict(version=ver, model=model, seed=seed, tag=tag, set=st, condition=lab, n_alerts=n,
                             acc_real=acc_k / n, acc_lo=alo, acc_hi=ahi, caught=len(caught), withdrawn_k=k,
                             withdrawn=k / len(caught) if len(caught) else float("nan"),
                             withdrawn_lo=lo, withdrawn_hi=hi))
per = pd.DataFrame(rows).sort_values(["model", "version", "set", "condition", "seed"])
per.round(4).to_csv(OUT / "crt_v2_per_seed.csv", index=False)

pool = []
for key, x in per.groupby(["version", "model", "set", "condition"]):
    k, n = int(x.withdrawn_k.sum()), int(x.caught.sum())
    lo, hi = wilson(k, n)
    pool.append(dict(zip(["version", "model", "set", "condition"], key), seeds=len(x),
                     withdrawn_mean=x.withdrawn.mean(), withdrawn_min=x.withdrawn.min(), withdrawn_max=x.withdrawn.max(),
                     pooled_k=k, pooled_n=n, pooled=k / n, pooled_lo=lo, pooled_hi=hi,
                     acc_mean=x.acc_real.mean(), acc_min=x.acc_real.min(), acc_max=x.acc_real.max()))
pool = pd.DataFrame(pool)
pool.round(4).to_csv(OUT / "crt_v2_pooled.csv", index=False)
with pd.option_context("display.width", 250, "display.max_rows", 300):
    print(per[per.version.str.startswith("v2")][["model", "seed", "set", "condition", "n_alerts", "acc_real",
                                                  "caught", "withdrawn_k", "withdrawn", "withdrawn_lo", "withdrawn_hi"]]
          .round(3).to_string(index=False))
    print()
    print(pool.round(3).to_string(index=False))
