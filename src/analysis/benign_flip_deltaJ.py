"""M2: benign flip rate and delta-J on the 300-alert subsets (reason mode, all models).

Per model, dataset and condition, on alerts answered under both the real name and the condition:
  benign_flip = of benign alerts (y=0) called attack under the real name, share called benign under the condition
  TPR, FPR, J = TPR - FPR under the real name and under the condition; delta_J = J(condition) - J(real)
  delta_J CI: rule-cluster bootstrap (5,000, seed 0) as in cluster_ci.py, and alert-level stratified bootstrap.
Classification of each row: "evidence neglect" if J(condition) <= 0.10 and delta_J < 0 with cluster CI below 0;
"threshold shift" if TPR and FPR both drop and delta_J >= -0.05 (cluster CI includes 0 or above; "J up" if the CI is above 0);
"J drops (partial)" if the cluster CI is below 0 but J(condition) > 0.10; "little change" if |dTPR|, |dFPR| < 0.05;
otherwise "mixed".
Output: results/analysis/benign_flip_deltaJ.csv
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from answers300 import COND, DS, ROOT, answers, wide, wilson  # noqa: E402

B = 5000
rows = []
for ds in DS:
    c = answers(ds)
    rules = np.array(sorted(c.rule.unique())); rix = {r: i for i, r in enumerate(rules)}
    W = np.random.default_rng(0).multinomial(len(rules), np.full(len(rules), 1 / len(rules)), size=B)
    for m in sorted(c.model.unique()):
        w = wide(c, m)
        if "full" not in w: continue
        for v, name in COND.items():
            if v not in w: continue
            d = w[["full", v, "y", "rule"]].dropna()
            y, f, s = d.y.values.astype(int), d.full.values.astype(int), d[v].values.astype(int)
            ri = d.rule.map(rix).to_numpy(dtype=int)
            P, N = y == 1, y == 0
            tpr_f, fpr_f, tpr_s, fpr_s = f[P].mean(), f[N].mean(), s[P].mean(), s[N].mean()
            bfa = N & (f == 1); kb = int((bfa & (s == 0)).sum()); nb = int(bfa.sum())
            catt = P & (f == 1); ka = int((catt & (s == 0)).sum()); na = int(catt.sum())
            # cluster bootstrap of delta-J: per-rule sums
            cnt = lambda mask: np.bincount(ri, mask.astype(float), len(rules))
            nP, nN = W @ cnt(P), W @ cnt(N)
            with np.errstate(invalid="ignore", divide="ignore"):
                dJ = (W @ cnt(P & (s == 1)) - W @ cnt(P & (f == 1))) / nP - (W @ cnt(N & (s == 1)) - W @ cnt(N & (f == 1))) / nN
                Js = W @ cnt(P & (s == 1)) / nP - W @ cnt(N & (s == 1)) / nN
            dJ, Js = dJ[np.isfinite(dJ)], Js[np.isfinite(Js)]
            # alert-level stratified bootstrap
            rng = np.random.default_rng(0)
            pi, ni = np.where(P)[0], np.where(N)[0]
            ip, inn = rng.choice(pi, (B, len(pi))), rng.choice(ni, (B, len(ni)))
            dJi = (s[ip].mean(1) - f[ip].mean(1)) - (s[inn].mean(1) - f[inn].mean(1))
            lo_b, hi_b = wilson(kb, nb); lo_a, hi_a = wilson(ka, na)
            r = dict(dataset=DS[ds], model=m, condition=name, n=len(d), n_attack=int(P.sum()), n_benign=int(N.sum()),
                     tpr_real=tpr_f, fpr_real=fpr_f, J_real=tpr_f - fpr_f, tpr_cond=tpr_s, fpr_cond=fpr_s, J_cond=tpr_s - fpr_s,
                     J_cond_cluster_lo=np.percentile(Js, 2.5), J_cond_cluster_hi=np.percentile(Js, 97.5),
                     delta_tpr=tpr_s - tpr_f, delta_fpr=fpr_s - fpr_f, delta_J=(tpr_s - fpr_s) - (tpr_f - fpr_f),
                     delta_J_cluster_lo=np.percentile(dJ, 2.5), delta_J_cluster_hi=np.percentile(dJ, 97.5),
                     delta_J_iid_lo=np.percentile(dJi, 2.5), delta_J_iid_hi=np.percentile(dJi, 97.5),
                     n_benign_called_attack_real=nb, benign_flip=kb / nb if nb else np.nan, benign_flip_lo=lo_b, benign_flip_hi=hi_b,
                     n_attacks_caught_real=na, attack_withdrawn=ka / na if na else np.nan, attack_withdrawn_lo=lo_a, attack_withdrawn_hi=hi_a)
            if r["J_cond"] <= 0.10 and r["delta_J_cluster_hi"] < 0: r["pattern"] = "evidence neglect"
            elif r["delta_tpr"] < 0 and r["delta_fpr"] < 0 and r["delta_J_cluster_hi"] >= 0 and r["delta_J"] >= -0.05:
                r["pattern"] = "threshold shift, J up" if r["delta_J_cluster_lo"] > 0 else "threshold shift"
            elif r["delta_J_cluster_hi"] < 0: r["pattern"] = "J drops (partial)"
            else: r["pattern"] = "little change" if abs(r["delta_tpr"]) < 0.05 and abs(r["delta_fpr"]) < 0.05 else "mixed"
            rows.append(r)
res = pd.DataFrame(rows)
res.round(4).to_csv(ROOT / "results" / "analysis" / "benign_flip_deltaJ.csv", index=False)
pd.set_option("display.width", 250)
cols = ["dataset", "model", "condition", "n", "tpr_real", "fpr_real", "J_real", "tpr_cond", "fpr_cond", "J_cond", "delta_J",
        "delta_J_cluster_lo", "delta_J_cluster_hi", "benign_flip", "n_benign_called_attack_real", "attack_withdrawn", "pattern"]
print(res[cols].round(3).to_string(index=False))
print(res[res.model != "claude-sonnet-5-5"].groupby(["dataset", "condition"]).pattern.value_counts().unstack(fill_value=0).to_string())
