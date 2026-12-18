"""Evidence-first prompting (src/experiments/evidence_first.py) vs single-pass prompting, qwen4, 300-alert subsets.
Single pass: results/analysis/qwen4_300.csv rows for model qwen4 (thinking off).
Evidence first: work/remote/qwen4-ef_{sab,ait}.jsonl; variant traffic_only = turn-1 verdict (no detector metadata),
full / swap_neutral / swap_wrong = final verdict after the metadata for that condition was shown.
Measures per final condition: accuracy, TPR, FPR; caught attacks withdrawn (of attacks called attack after the real
name, share called benign after the other name); and how often turn 2 changed the turn-1 verdict.
Output: results/analysis/evidence_first.csv (aggregates only).
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import parse  # noqa: E402


def wilson(k, n, z=1.959964):
    if not n: return (None, None)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0, mid - h), min(1, mid + h)


ROOT = Path(__file__).resolve().parents[2]
rows = []
single = pd.read_csv(ROOT / "results" / "analysis" / "qwen4_300.csv")
for ds in ["sab", "ait"]:
    f = ROOT / "work" / "remote" / f"qwen4-ef_{ds}.jsonl"
    r = pd.DataFrame([json.loads(l) for l in open(f, encoding="utf-8") if l.strip()]).drop_duplicates(["variant", "idx"])
    r["pred"] = r.out.map(parse)
    piv = r.pivot_table(index="idx", columns="variant", values="pred")
    y = r.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
    t1 = piv["traffic_only"]
    for v in ["traffic_only", "full", "swap_neutral", "swap_wrong"]:
        p = piv[v]; ok = p.notna(); n = int(ok.sum())
        k = int((p[ok] == y[ok]).sum()); na, nb = int((y[ok] == 1).sum()), int((y[ok] == 0).sum())
        row = dict(dataset=ds, prompting="evidence first", condition=v, n=n, unparsed=int((~ok).sum()),
                   acc=k / n, acc_lo=wilson(k, n)[0], acc_hi=wilson(k, n)[1],
                   tpr=int(((p == 1) & (y == 1)).sum()) / na if na else None, fpr=int(((p == 1) & (y == 0)).sum()) / nb if nb else None)
        if v != "traffic_only":
            both = ok & t1.notna()
            row["changed_from_turn1"] = float((p[both] != t1[both]).mean())
            row["to_benign_from_turn1"] = float(((t1[both] == 1) & (p[both] == 0)).mean())
            row["to_attack_from_turn1"] = float(((t1[both] == 0) & (p[both] == 1)).mean())
        if v in ("swap_neutral", "swap_wrong", "traffic_only"):
            caught = (y == 1) & (piv["full"] == 1) & p.notna(); kk = int((caught & (p == 0)).sum()); nn = int(caught.sum())
            lo, hi = wilson(kk, nn)
            row |= dict(withdrawn=kk / nn if nn else None, withdrawn_lo=lo, withdrawn_hi=hi, caught=nn)
        rows.append(row)
    s = single[(single.dataset == ds) & (single.model == "qwen4")].iloc[0]
    rows.append(dict(dataset=ds, prompting="single pass", condition="full", n=s.n, unparsed=s.unparsed, acc=s.acc, acc_lo=s.acc_lo,
                     acc_hi=s.acc_hi, tpr=s.tpr, fpr=s.fpr))
    for v in ("swap_neutral", "swap_wrong", "traffic_only"):
        rows.append(dict(dataset=ds, prompting="single pass", condition=v, withdrawn=s[f"withdrawn_{v}"], withdrawn_lo=s[f"withdrawn_{v}_lo"],
                         withdrawn_hi=s[f"withdrawn_{v}_hi"], caught=s[f"caught_{v}"]))
out = pd.DataFrame(rows).round(3)
out.to_csv(ROOT / "results" / "analysis" / "evidence_first.csv", index=False)
print(out.to_string(index=False))

# Paired: attacks caught under the real name by both prompting styles; withdrawal difference, bootstrap 95% CI.
import numpy as np  # noqa: E402


def load_piv(files, mode, models):
    r = pd.concat([pd.DataFrame([json.loads(l) for l in open(x, encoding="utf-8") if l.strip()]) for x in files if x.exists()])
    r = r[(r["mode"] == mode) & r.model.isin(models)].drop_duplicates(["variant", "idx"])
    r["pred"] = r.out.map(parse)
    return r.pivot_table(index="idx", columns="variant", values="pred"), r.drop_duplicates("idx").set_index("idx").y


rng, prow = np.random.default_rng(0), []
for ds in ["sab", "ait"]:
    s, y = load_piv([ROOT / "work" / "remote" / f"qwen4_{ds}.jsonl", ROOT / "work" / "ollama_extra" / f"{ds}.jsonl"], "reason", ["qwen4"])
    e, _ = load_piv([ROOT / "work" / "remote" / f"qwen4-ef_{ds}.jsonl"], "evidence_first", ["qwen4-ef"])
    idx = s.index.intersection(e.index); y = y.reindex(idx)
    both = idx[(y == 1) & (s.loc[idx, "full"] == 1) & (e.loc[idx, "full"] == 1)]
    for v in ("swap_neutral", "swap_wrong"):
        a = (s.loc[both, v] == 0).astype(int).values; b = (e.loc[both, v] == 0).astype(int).values
        bs = [(b[i] - a[i]).mean() for i in (rng.integers(0, len(a), len(a)) for _ in range(5000))]
        prow.append(dict(dataset=ds, condition=v, n_caught_by_both=len(a), withdrawn_single=a.mean(), withdrawn_evidence_first=b.mean(),
                         diff=(b - a).mean(), diff_lo=np.percentile(bs, 2.5), diff_hi=np.percentile(bs, 97.5)))
pd.DataFrame(prow).round(3).to_csv(ROOT / "results" / "analysis" / "evidence_first_paired.csv", index=False)
print(pd.DataFrame(prow).round(3).to_string(index=False))
