"""Qwen4 (remote OpenAI-compatible endpoint, src/experiments/remote_openai.py) vs the models in runs/
on the 300-alert subsets, reason mode, real / neutral / other rule / no rule name.
Reads runs/ (read-only, via percache.load), work/remote/qwen4*_{sab,ait}.jsonl and, for the other-rule condition
of the larger local models, work/ollama_extra/{sab,ait}.jsonl.
Output: results/analysis/qwen4_300.csv (aggregates only).
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import COND, load, parse  # noqa: E402


def wilson(k, n, z=1.959964):
    if not n: return (None, None)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0, mid - h), min(1, mid + h)


ROOT = Path(__file__).resolve().parents[2]
rows = []
for ds in ["sab", "ait"]:
    c, _, subset = load(ds)
    c = c[c.in300 & (c["mode"] == "reason")]
    files = sorted((ROOT / "work" / "remote").glob(f"qwen4*_{ds}.jsonl")) + sorted((ROOT / "work" / "ollama_extra").glob(f"{ds}.jsonl"))
    for f in files:
        r = pd.DataFrame([json.loads(l) for l in open(f, encoding="utf-8") if l.strip()])
        r["pred"] = r.out.map(parse); r = r[r["mode"] == "reason"] if "mode" in r else r
        extra = set(r.idx) - subset
        if extra: print(f.name, "alerts outside the Claude subset:", len(extra))
        c = pd.concat([c, r[r.idx.isin(subset)]], ignore_index=True)
    c = c.drop_duplicates(["model", "variant", "idx"], keep="first")   # runs/ answers win over any repeat
    for m, d in c.groupby("model"):
        piv = d.pivot_table(index="idx", columns="variant", values="pred")
        if "full" not in piv: continue
        y = d.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
        f = piv["full"]
        tp, fp = int(((f == 1) & (y == 1)).sum()), int(((f == 1) & (y == 0)).sum())
        na, nb = int((y == 1).sum()), int((y == 0).sum())
        acc_k = int((f == y).sum())
        row = dict(dataset=ds, model=m, n=len(piv), unparsed=int(d.pred.isna().sum()),
                   tpr=tp / na, fpr=fp / nb, acc=acc_k / len(piv), acc_lo=wilson(acc_k, len(piv))[0], acc_hi=wilson(acc_k, len(piv))[1])
        for v in ["swap_neutral", "swap_wrong", "traffic_only"]:
            if v not in piv: continue
            caught = (y == 1) & (f == 1) & piv[v].notna(); k = int((caught & (piv[v] == 0)).sum()); n = int(caught.sum())
            lo, hi = wilson(k, n)
            row |= {f"withdrawn_{v}": k / n if n else None, f"withdrawn_{v}_lo": lo, f"withdrawn_{v}_hi": hi, f"caught_{v}": n}
        rows.append(row)
out = pd.DataFrame(rows).round(3)
out.to_csv(ROOT / "results" / "analysis" / "qwen4_300.csv", index=False)
cols = ["dataset", "model", "n", "unparsed", "tpr", "fpr", "acc", "withdrawn_swap_neutral", "withdrawn_swap_neutral_lo", "withdrawn_swap_neutral_hi",
        "withdrawn_swap_wrong", "withdrawn_swap_wrong_lo", "withdrawn_swap_wrong_hi", "withdrawn_traffic_only", "caught_swap_neutral"]
print(out[[c for c in cols if c in out]].to_string(index=False))
