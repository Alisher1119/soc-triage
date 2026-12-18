"""Numbers the paper draft needs but results/ did not hold (paper/open_questions.md, section A).
Analysis only (runs/ read-only, notebook data loaded without running any model). Outputs in results/analysis/:
  paper_dataset_sizes.csv   - dataset sizes before sampling (A1)
  paper_n_caught.csv        - withdrawal denominators per model / mode / condition / subset, incl. per AIT sensor (A2, A3)
  paper_machine_ci.csv      - cross-machine agreement with Wilson CIs (A7)
  paper_rule_fusion.csv     - evidence + rule-prior fusion on held-out seen rules, per fine-tuning run (A6)
  paper_train_loss.csv      - final training loss per fine-tuning run (A10)
"""
import glob
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]; OUT = ROOT / "results" / "analysis"
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from percache import COND, load, paired  # noqa: E402


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, mid - h), min(1, mid + h)


# A1 dataset sizes
from common import notebook_context  # noqa: E402
g = notebook_context(ait=True)
sab, ait = g["sab"], g["ait"]
sizes = [dict(dataset="SecAlertBench", stage="processed release", alerts=len(sab), attacks=int(sab.y.sum()), rules=sab.rule_name.nunique()),
         dict(dataset="SecAlertBench", stage="LLM sample", alerts=len(g["samp"]), attacks=int(g["samp"].y.sum()), rules=g["samp"].rule_name.nunique()),
         dict(dataset="SecAlertBench", stage="300 subset", alerts=len(g["SUB"]), attacks=int(g["SUB"].y.sum()), rules=g["SUB"].rule_name.nunique()),
         dict(dataset="AIT-ADS", stage="LLM sample", alerts=len(ait), attacks=int(ait.y.sum()), rules=ait.name.nunique()),
         dict(dataset="AIT-ADS", stage="300 subset", alerts=len(g["ait_sub"]), attacks=int(g["ait_sub"].y.sum()), rules=g["ait_sub"].name.nunique())]
for k in ["lab", "labelled", "ait_all", "bl"]:
    if k in g and hasattr(g[k], "y"):
        x = g[k]; sizes.append(dict(dataset="AIT-ADS", stage=f"labelled pool ({k})", alerts=len(x), attacks=int(x.y.sum()),
                                    rules=(x.name if "name" in x else x.rule_name).nunique()))
pd.DataFrame(sizes).to_csv(OUT / "paper_dataset_sizes.csv", index=False)
print(pd.DataFrame(sizes).to_string(index=False))

# A2/A3 n caught
rows = []
for ds in ["sab", "ait"]:
    c, _, _ = load(ds)
    for sub300 in [False, True]:
        for (m, mode) in c[["model", "mode"]].drop_duplicates().itertuples(index=False):
            for v, name in COND.items():
                if v == "full": continue
                p = paired(c, m, mode, v, sub300)
                if p is None or not len(p): continue
                groups = [("all", p)]
                if ds == "ait":
                    src = c.drop_duplicates("idx").set_index("idx")["source"]
                    groups += [(s, p[src.reindex(p.index).values == s]) for s in ["Wazuh", "Suricata"]]
                for gname, q in groups:
                    caught = (q.y == 1) & (q.f == 1); k = int((caught & (q.s == 0)).sum()); n = int(caught.sum()); lo, hi = wilson(k, n)
                    rows.append(dict(dataset=ds, subset="300" if sub300 else "full", sensor=gname, model=m, mode=mode, condition=name,
                                     n_alerts=len(q), n_caught=n, withdrawn=k / n if n else np.nan, lo=lo, hi=hi))
nc = pd.DataFrame(rows).round(4); nc.to_csv(OUT / "paper_n_caught.csv", index=False)
print(nc[(nc["mode"] == "reason") & (nc.condition == "Neutral name") & (nc.subset == "300")].to_string(index=False))

# A7 machine agreement CIs
mc = pd.read_csv(OUT / "machine_check.csv")
k = (mc.agreement * mc.n).round().astype(int)
mc["agreement_lo"], mc["agreement_hi"] = zip(*[wilson(a, b) for a, b in zip(k, mc.n)])
mc.round(4).to_csv(OUT / "paper_machine_ci.csv", index=False)

# A6 rule-prior fusion rows from the fine-tuning evaluations
ev = pd.concat([pd.read_csv(f) for f in glob.glob(str(ROOT / "results/mitigation/eval_*.csv"))])
fu = ev[ev.method == "evidence+rule prior"]
fu.to_csv(OUT / "paper_rule_fusion.csv", index=False)
print(fu.groupby(["model", "condition"])[["acc", "J", "withdrawn", "fusion_w"]].first().round(3).to_string())

# A10 final training loss (mean of the last 5 logged steps)
tl = []
for f in glob.glob(str(ROOT / "work/mitigation/*/train_log.csv")):
    run = Path(f).parent.name
    if run in ("smoke",) or "lr3e5-s1" in run: continue        # smoke test; lr3e5-s1 stopped by the user before the end
    d = pd.read_csv(f); tl.append(dict(run=run, steps=int(d.step.max()), final_loss_mean_last5=d.loss.tail(5).mean(), final_loss_last=d.loss.iloc[-1]))
pd.DataFrame(tl).round(5).to_csv(OUT / "paper_train_loss.csv", index=False)
print(pd.DataFrame(tl).round(5).to_string(index=False))
