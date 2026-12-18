"""Answers on the 300-alert subsets, reason mode, all models, combined exactly as in qwen4_compare.py:
runs/ (via percache.load), work/remote/qwen4*_{ds}.jsonl and work/ollama_extra/{ds}.jsonl; mode == "reason";
duplicates on (model, variant, idx) dropped keeping runs/ first. Adds the detection rule of each alert from runs/.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import load, parse  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DS = {"sab": "SecAlertBench", "ait": "AIT-ADS"}
COND = {"swap_neutral": "Neutral name", "swap_wrong": "Other rule name", "traffic_only": "No rule name"}


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0.0, mid - h), min(1.0, mid + h)


def answers(ds):
    c, _, subset = load(ds)
    rule = c.drop_duplicates("idx").set_index("idx")["rule_name"]
    c = c[c.in300 & (c["mode"] == "reason")]
    files = sorted((ROOT / "work" / "remote").glob(f"qwen4*_{ds}.jsonl")) + sorted((ROOT / "work" / "ollama_extra").glob(f"{ds}.jsonl"))
    for f in files:
        r = pd.DataFrame([json.loads(l) for l in open(f, encoding="utf-8") if l.strip()])
        r["pred"] = r.out.map(parse); r = r[r["mode"] == "reason"] if "mode" in r else r
        c = pd.concat([c, r[r.idx.isin(subset)]], ignore_index=True)
    c = c.drop_duplicates(["model", "variant", "idx"], keep="first")
    c = c[["model", "variant", "idx", "y", "pred"]].copy()
    c["rule"] = c.idx.map(rule)
    assert c.rule.notna().all()
    return c


def wide(c, model):
    """idx x variant predictions for one model, plus y and rule."""
    d = c[c.model == model]
    piv = d.pivot_table(index="idx", columns="variant", values="pred")
    meta = c.drop_duplicates("idx").set_index("idx")[["y", "rule"]]
    return piv.join(meta, how="left")
