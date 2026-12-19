"""Fuse the fine-tuned LLM's P(attack) with a TF-IDF + logistic-regression evidence classifier.

TF-IDF (char 2-5 grams, as in the notebook baseline) is trained on the evidence text only
(`t_traffic`) of the same 2,150 SecAlertBench training alerts used for CRT ("same data"),
and, as a second variant, on all 6,667 training-rule alerts ("all train").
Fusion: logit p = logit p_llm(condition) + w * logit p_tfidf; the TF-IDF score never sees the rule
name, so it is the same in every condition. w is fit (grid 0..3, accuracy) on a random half of the
SecAlertBench unseen-rule alerts under "No rule name"; results are reported on the other half,
on the seen-rule set and on AIT-ADS 300 (other dataset, TF-IDF and w transferred unchanged).
Inputs: work/mitigation/scores_<model>.csv. Output: results/analysis/crt_tfidf_fusion.csv (aggregates only).
"""
import glob
import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import CONDS, WORK, cap_per_rule, notebook_context, sab_split  # noqa: E402

g = notebook_context(ait=True)
train, _, _ = sab_split(g)
train_same = cap_per_rule(train, n=40)
sets = {k: v for k, v in json.load(open(WORK / "eval_sets.json", encoding="utf-8")).items() if k != "train_rules"}


def text_of(s, idx):
    return g["ait"].loc[idx, "evidence"] if s.startswith("ait") else g["sab"].loc[idx, "t_traffic"]


def tfidf(tr):
    pipe = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), max_features=200_000, sublinear_tf=True),
                         LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced"))
    return pipe.fit(tr["t_traffic"].astype(str), tr["y"])


tf_p = {}
for tname, tr in {"same data": train_same, "all train": train}.items():
    pipe = tfidf(tr)
    for s, idxs in sets.items():
        tf_p[(tname, s)] = pd.Series(pipe.predict_proba([str(text_of(s, i)) for i in idxs])[:, 1], index=idxs)

lg = lambda p: np.log(np.clip(p, 1e-4, 1 - 1e-4) / (1 - np.clip(p, 1e-4, 1 - 1e-4)))
ids = np.array(sorted(sets["sab_unseen"])); rng = np.random.default_rng(0)
fit = set(rng.choice(ids, len(ids) // 2, replace=False))


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, mid - h), min(1, mid + h)


def summarise(sc, model, method, tname, w):
    out = []
    for s, d in sc.groupby("set"):
        piv = d.pivot_table(index="idx", columns="variant", values="pred"); y = d.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
        for v, name in CONDS.items():
            pr, f = piv[v], piv["full"]; a_, b_ = y == 1, y == 0
            caught = a_ & (f == 1); k = int((caught & (pr == 0)).sum()); nc = int(caught.sum())
            acc = (pr == y).mean(); alo, ahi = wilson(int((pr == y).sum()), len(pr)); lo, hi = wilson(k, nc)
            out.append(dict(model=model, method=method, tfidf_train=tname, w=w, set=s, condition=name, n=len(pr),
                            tpr=pr[a_].mean(), fpr=pr[b_].mean(), acc=acc, acc_lo=alo, acc_hi=ahi,
                            withdrawn=k / nc if nc else np.nan, withdrawn_lo=lo, withdrawn_hi=hi))
    return out


res = []
files = sorted(f for f in glob.glob(str(WORK / "scores_*.csv")) if not Path(f).stem.startswith("scores_nv_") and "smoke" not in Path(f).stem)
for fpath in files:
    model = Path(fpath).stem.replace("scores_", "")
    sc = pd.read_csv(fpath, encoding="utf-8-sig")
    sc = sc[~((sc.set == "sab_unseen") & sc.idx.isin(fit))].assign(set=lambda d: d.set.replace({"sab_unseen": "sab_unseen_heldout"}))
    res += summarise(sc.assign(pred=(sc.p >= .5).astype(int)), model, "LLM alone", "", np.nan)
    for tname in ["same data", "all train"]:
        full = pd.read_csv(fpath, encoding="utf-8-sig")
        full["lp_tf"] = [lg(tf_p[(tname, s)][i]) for s, i in zip(full.set, full.idx)]
        f = full[(full.set == "sab_unseen") & full.idx.isin(fit) & (full.variant == "traffic_only")]
        ws = np.linspace(0, 3, 31)
        w = float(ws[int(np.argmax([(((lg(f.p.values) + w_ * f.lp_tf.values) >= 0) == f.y.values).mean() for w_ in ws]))])
        ev = full[~((full.set == "sab_unseen") & full.idx.isin(fit))].assign(set=lambda d: d.set.replace({"sab_unseen": "sab_unseen_heldout"}))
        ev["pred"] = ((lg(ev.p.values) + w * ev.lp_tf.values) >= 0).astype(int)
        res += summarise(ev, model, "LLM + TF-IDF", tname, w)
# TF-IDF alone (name-free, so one row per set)
for tname in ["same data", "all train"]:
    for s, idxs in sets.items():
        p = tf_p[(tname, s)]; keep = [i for i in idxs if not (s == "sab_unseen" and i in fit)]
        y = (g["ait"] if s.startswith("ait") else g["sab"]).loc[keep, "y"].values; pr = (p[keep].values >= .5).astype(int)
        lo, hi = wilson(int((pr == y).sum()), len(y))
        res.append(dict(model="tfidf", method="TF-IDF alone", tfidf_train=tname, set=s.replace("sab_unseen", "sab_unseen_heldout"),
                        condition="(no name used)", n=len(y), tpr=pr[y == 1].mean(), fpr=pr[y == 0].mean(),
                        acc=(pr == y).mean(), acc_lo=lo, acc_hi=hi))
out = pd.DataFrame(res).round(4)
out.to_csv(ROOT / "results" / "analysis" / "crt_tfidf_fusion.csv", index=False)
print(out[out.condition.isin(["Real rule name", "Neutral name", "(no name used)"])]
      .pivot_table(index=["method", "tfidf_train", "model"], columns=["set", "condition"], values="acc").round(3).to_string())
print(out[out.condition == "Neutral name"].pivot_table(index=["method", "tfidf_train", "model"], columns="set", values="withdrawn").round(3).to_string())
print(out.groupby(["model", "tfidf_train"]).w.first().dropna().to_string())
