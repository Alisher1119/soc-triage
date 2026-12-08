"""Shared setup for the counterfactual fine-tuning study (Cue-Robust Triage, part 1).

Executes the notebook's own setup code (config, SecAlertBench load, prompts; AIT-ADS data prep up to its
section 5) with every run flag off, so prompts, samples and conditions are byte-identical to the main
experiment. Nothing here calls a model, writes to runs/ or rewrites results/.
"""
import json
import os
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / "work" / "mitigation"          # git-ignored: training data, adapters, per-alert scores
RES = ROOT / "results" / "mitigation"         # aggregate tables only
WORK.mkdir(parents=True, exist_ok=True); RES.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("RESEARCH", str(ROOT.parent))

CONDS = {"full": "Real rule name", "swap_neutral": "Neutral name", "swap_wrong": "Other rule name", "traffic_only": "No rule name"}
SPLIT_SEED = 0


def notebook_context(ait=True):
    nb = json.load(open(ROOT / "src" / "soc_triage.ipynb", encoding="utf-8"))
    src = lambda i: "".join(nb["cells"][i]["source"])
    g = {"__name__": "nb"}
    exec(src(1), g)
    for k in ["RUN_LLM", "RUN_GUARD", "RUN_PROMPT2", "RUN_SIZE", "RUN_API", "AUTO_PULL"]: g[k] = False
    g["RUN_AIT"] = ait
    exec(src(3), g)                    # SecAlertBench
    c9 = src(9); exec(c9[: c9.index("models, size_models, failed")], g)   # prompts, parse, samp, SUB; no runs, no writes
    g["api_ok"] = False
    if ait:
        c15 = src(15); exec(c15[: c15.index("# 5)")], g)   # AIT-ADS data prep, functions, AIT_SYSTEM; no runs, no writes
    return g


def sab_split(g):
    """Rule-level split of the whole SecAlertBench: 70% of rules for training, 30% unseen.
    Evaluation = alerts of the main 1,000-alert sample (samp): unseen-rule part and seen-rule part.
    Training = alerts of training rules that are not in samp."""
    sab, samp = g["sab"], g["samp"]
    tr_idx, te_idx = next(GroupShuffleSplit(1, test_size=0.3, random_state=SPLIT_SEED).split(sab, groups=sab["rule_name"]))
    train_rules = set(sab.iloc[tr_idx]["rule_name"])
    in_samp = sab.index.isin(samp.index)
    train = sab[(~in_samp) & sab["rule_name"].isin(train_rules)]
    test_alerts = cap_per_rule(sab[~sab["rule_name"].isin(train_rules)], n=20)      # every alert of a held-out rule is unseen
    eval_unseen = pd.concat([d.sample(min(250, len(d)), random_state=0) for _, d in test_alerts.groupby("y")]).sort_index()
    eval_seen = samp[samp["rule_name"].isin(train_rules)]
    return train, eval_unseen, eval_seen


def cap_per_rule(df, n=40, seed=0):
    """At most n alerts per rule and class, so a few big rules do not dominate training."""
    return (df.sample(frac=1, random_state=seed).groupby(["rule_name", "y"]).head(n)).sort_index()


def messages(g, rec, idx, variant, dataset="sab", mode="label"):
    if dataset == "sab":
        system, user = g["system_for"](mode), g["prompt"](rec, idx, variant)
    else:
        system, user = g["system_for"](mode, g["AIT_SYSTEM"]), g["ait_prompt"](rec, idx, variant)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def prompt_text(tok, msgs):
    return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)


TARGET = {1: '{"label": "Attack"}', 0: '{"label": "Non-Attack"}'}
PREFIX = '{"label": "'
