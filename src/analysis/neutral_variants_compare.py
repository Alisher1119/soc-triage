"""Several neutral detector-metadata variants (review item M1): caught attacks withdrawn per variant and model,
300-alert subsets, reason mode. Variant answers: work/neutral_variants/<model>_<ds>.jsonl (src/experiments/neutral_variants.py).
Real-name and original neutral answers: runs/ (via percache.load) and work/remote/qwen4_<ds>.jsonl.
Output: results/analysis/neutral_variants.csv (aggregates only) and a per-dataset summary across the neutral wordings.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import load, parse  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LABEL = {"swap_neutral": "original neutral block", "neutral_n1": "wording 1", "neutral_n2": "wording 2", "neutral_n3": "wording 3",
         "neutral_name": "name only (severity, category real)", "neutral_sev": "severity/category only (name real)"}


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0, mid - h), min(1, mid + h)


rows = []
for ds in ["sab", "ait"]:
    c, _, subset = load(ds)
    c = c[c.in300 & (c["mode"] == "reason")]
    extra = [ROOT / "work" / "remote" / f"qwen4_{ds}.jsonl"] + sorted((ROOT / "work" / "neutral_variants").glob(f"*_{ds}.jsonl"))
    for f in extra:
        if not f.exists(): continue
        r = pd.DataFrame([json.loads(l) for l in open(f, encoding="utf-8") if l.strip()])
        r = r[r["mode"] == "reason"]; r["pred"] = r.out.map(parse)
        c = pd.concat([c, r[r.idx.isin(subset)]], ignore_index=True)
    c = c.drop_duplicates(["model", "variant", "idx"], keep="first")
    for m, d in c.groupby("model"):
        if not d.variant.str.startswith("neutral_").any(): continue
        piv = d.pivot_table(index="idx", columns="variant", values="pred")
        y = d.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
        caught = (y == 1) & (piv["full"] == 1)
        for v in [v for v in LABEL if v in piv]:
            ok = caught & piv[v].notna(); k, n = int((ok & (piv[v] == 0)).sum()), int(ok.sum()); lo, hi = wilson(k, n)
            ben = (y == 0) & (piv["full"] == 1) & piv[v].notna()
            rows.append(dict(dataset=ds, model=m, variant=v, label=LABEL[v], caught=n, withdrawn=k / n if n else np.nan,
                             withdrawn_lo=lo, withdrawn_hi=hi, unparsed=int(piv[v].isna().sum()),
                             benign_flagged_then_cleared=float((ben & (piv[v] == 0)).sum() / max(ben.sum(), 1)),
                             tpr=float((piv[v][y == 1] == 1).mean()), fpr=float((piv[v][y == 0] == 1).mean())))
out = pd.DataFrame(rows).round(3)
out.to_csv(ROOT / "results" / "analysis" / "neutral_variants.csv", index=False)
print(out.to_string(index=False))
w = out[out.variant.isin(["swap_neutral", "neutral_n1", "neutral_n2", "neutral_n3"])]
print("\nacross the four whole-block neutral wordings (min / mean / max withdrawn):")
print(w.groupby(["dataset", "model"]).withdrawn.agg(["min", "mean", "max"]).round(3).to_string())
