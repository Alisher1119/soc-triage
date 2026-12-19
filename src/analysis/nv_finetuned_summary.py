"""Neutral-name variants on base and fine-tuned models (review item M4: do fine-tuned models ignore neutral
names they never saw in training?).
Input: results/mitigation/eval_nv_<tag>.csv from src/mitigation/eval_neutral_variants.py (label mode, P(Attack) >= 0.5, as eval_cf.py).
Output:
  results/analysis/nv_finetuned_per_model.csv  one row per model x set x condition (withdrawn with Wilson CI, n caught)
  results/analysis/nv_finetuned_summary.csv    seed mean, min, max per family x set x condition
Families: Phi-4-mini / Qwen3-4B x {base, CRT (name swaps), real names only}.
Conditions: swap_neutral = the neutral block used in CRT training; neutral_n1..n3 = three unseen wordings of the whole
block; neutral_name = unseen neutral name with real severity/category; neutral_sev = real name with neutral severity/category.
"""
import re
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
IN = ROOT / "results" / "mitigation"
OUT = ROOT / "results" / "analysis"

FAMILY = [  # (regex on tag, model, training, seed)
    (r"^phi4mini-base$", "Phi-4-mini", "base", 0),
    (r"^phi4mini-crt-s(\d)$", "Phi-4-mini", "CRT (name swaps)", None),
    (r"^phi4mini-real-s(\d)$", "Phi-4-mini", "Real names only", None),
    (r"^base$", "Qwen3-4B", "base", 0),
    (r"^qwen3-4b-crt$", "Qwen3-4B", "CRT (name swaps)", 0),
    (r"^qwen3-4b-crt-s(\d)$", "Qwen3-4B", "CRT (name swaps)", None),
    (r"^qwen3-4b-real-s(\d)$", "Qwen3-4B", "Real names only", None),
    (r"^qwen3-4b-crtv2-s(\d)$", "Qwen3-4B", "CRT v2 (training-rule pool)", None),
    (r"^phi4mini-crtv2-s(\d)$", "Phi-4-mini", "CRT v2 (training-rule pool)", None),
]
COND = {"swap_neutral": "Neutral block seen in training", "neutral_n1": "Unseen wording 1", "neutral_n2": "Unseen wording 2",
        "neutral_n3": "Unseen wording 3", "neutral_name": "Unseen name only", "neutral_sev": "Unseen severity/category only"}


def classify(tag):
    for rx, model, train, seed in FAMILY:
        m = re.match(rx, tag)
        if m:
            return model, train, seed if seed is not None else int(m.group(1))
    return None


rows = []
for f in sorted(IN.glob("eval_nv_*.csv")):
    tag = f.stem[len("eval_nv_"):]
    c = classify(tag)
    if c is None:
        print("skip", tag); continue
    d = pd.read_csv(f)
    d = d[d["set"].isin(["sab_unseen", "ait_300"]) & d["condition"].isin(COND)]
    for _, r in d.iterrows():
        rows.append(dict(model=c[0], training=c[1], seed=c[2], tag=tag, set=r["set"], condition=r["condition"],
                         condition_label=COND[r["condition"]], caught=r["caught"], withdrawn=r["withdrawn"],
                         withdrawn_lo=r["withdrawn_lo"], withdrawn_hi=r["withdrawn_hi"], acc=r["acc"]))
per = pd.DataFrame(rows).sort_values(["model", "training", "set", "condition", "seed"])
per.round(4).to_csv(OUT / "nv_finetuned_per_model.csv", index=False)
g = per.groupby(["model", "training", "set", "condition", "condition_label"])
summ = g.agg(n_seeds=("seed", "nunique"), withdrawn_mean=("withdrawn", "mean"), withdrawn_min=("withdrawn", "min"),
             withdrawn_max=("withdrawn", "max"), caught_mean=("caught", "mean")).reset_index()
summ.round(3).to_csv(OUT / "nv_finetuned_summary.csv", index=False)
with pd.option_context("display.width", 200, "display.max_rows", 200):
    print(summ.round(3).to_string(index=False))
