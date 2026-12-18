"""M7: Claude noise floor for "caught attacks withdrawn".

Run 1 = Claude Sonnet 5.5 answers in runs/ (reason mode, 300-alert subsets); run 2 = second sampling of the same requests
(work/claude_resample.jsonl, made by src/analysis/claude_resample.py). No model is called here.
  floor_real_rerun: of attacks called attack in run 1 under the real name, share called benign in run 2 under the real name
  (and the reverse direction, run 2 -> run 1); neutral / no-name withdrawal in run 1 and run 2 on the same caught set.
  diff = neutral withdrawal (run 1) - floor, paired on the same caught attacks: alert-level bootstrap and rule-cluster
  bootstrap (5,000, seed 0).
Output: results/analysis/claude_noise_floor.csv
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from answers300 import DS, ROOT, wilson  # noqa: E402
from percache import load, parse  # noqa: E402

B, M = 5000, "claude-sonnet-5-5"
new = pd.read_json(ROOT / "work" / "claude_resample.jsonl", lines=True)
new["pred2"] = new["out"].map(parse)
new = new.drop_duplicates(["dataset", "variant", "idx"], keep="last")      # retries for unreadable answers come later
rows = []
for ds in DS:
    c, _, _ = load(ds)
    rule = c.drop_duplicates("idx").set_index("idx")["rule_name"]
    c1 = c[(c.model == M) & (c["mode"] == "reason") & c.in300]
    p1 = c1.pivot_table(index="idx", columns="variant", values="pred")
    p2 = new[new.dataset == ds].pivot_table(index="idx", columns="variant", values="pred2")
    y = c1.drop_duplicates("idx").set_index("idx").y
    d = p1.add_suffix("_1").join(p2.add_suffix("_2"), how="inner"); d["y"] = y.reindex(d.index); d["rule"] = rule.reindex(d.index)

    def share(caught_col, to_col):
        m = (d.y == 1) & (d[caught_col] == 1) & d[to_col].notna(); k = int((m & (d[to_col] == 0)).sum()); n = int(m.sum())
        lo, hi = wilson(k, n); return dict(k=k, n=n, share=k / n if n else np.nan, lo=lo, hi=hi)

    out = {"floor_real_run1_to_run2": share("full_1", "full_2"), "floor_real_run2_to_run1": share("full_2", "full_1"),
           "neutral_withdrawn_run1": share("full_1", "swap_neutral_1"), "neutral_withdrawn_run2": share("full_2", "swap_neutral_2"),
           "noname_withdrawn_run1": share("full_1", "traffic_only_1"), "noname_withdrawn_run2": share("full_2", "traffic_only_2"),
           "neutral_run2_vs_real_run1": share("full_1", "swap_neutral_2")}
    # benign side of the floor: benign called attack in run 1, called benign in run 2
    m = (d.y == 0) & (d.full_1 == 1) & d.full_2.notna(); k = int((m & (d.full_2 == 0)).sum()); n = int(m.sum())
    out["floor_benign_flip_run1_to_run2"] = dict(k=k, n=n, share=k / n if n else np.nan, lo=wilson(k, n)[0], hi=wilson(k, n)[1])
    for name, r in out.items(): rows.append(dict(dataset=DS[ds], measure=name, **r))
    # paired diff: neutral (run 1) - real rerun (run 2), same attacks caught in run 1 with both answers present
    jj = d[(d.y == 1) & (d.full_1 == 1) & d.full_2.notna() & d.swap_neutral_1.notna()]
    a, b = (jj.swap_neutral_1 == 0).values.astype(float), (jj.full_2 == 0).values.astype(float)
    ix = np.random.default_rng(0).integers(0, len(jj), (B, len(jj))); di = a[ix].mean(1) - b[ix].mean(1)
    rules = np.array(sorted(d.rule.unique())); rix = {r: i for i, r in enumerate(rules)}
    W = np.random.default_rng(0).multinomial(len(rules), np.full(len(rules), 1 / len(rules)), size=B)
    ri = jj.rule.map(rix).to_numpy(dtype=int); n_r = np.bincount(ri, minlength=len(rules)).astype(float)
    with np.errstate(invalid="ignore", divide="ignore"): dc = (W @ np.bincount(ri, a, len(rules)) - W @ np.bincount(ri, b, len(rules))) / (W @ n_r)
    dc = dc[np.isfinite(dc)]
    rows.append(dict(dataset=DS[ds], measure="diff_neutral_run1_minus_floor", n=len(jj), share=a.mean() - b.mean(),
                     lo=np.percentile(di, 2.5), hi=np.percentile(di, 97.5), cluster_lo=np.percentile(dc, 2.5), cluster_hi=np.percentile(dc, 97.5),
                     n_rules=int((n_r > 0).sum())))
res = pd.DataFrame(rows)
res.round(4).to_csv(ROOT / "results" / "analysis" / "claude_noise_floor.csv", index=False)
print(res.round(3).to_string(index=False))
