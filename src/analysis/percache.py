"""Per-alert verdicts rebuilt from runs/ (read-only), with the notebook's own parse and last-line-wins rule.

The sample indices are not stored in runs/, so they are recovered from the answers themselves:
  sample = alerts answered in reason mode, real rule name, by all four main local models;
  subset = alerts answered in reason mode, real rule name, by claude-sonnet-5-5.
check() compares the rebuild against results/*_llm_paper_table*.csv; use only if it matches.
"""
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
RUNS, RES = ROOT / "runs", ROOT / "results"
CACHE = {"sab": RUNS / "llm_cache_v3.jsonl", "ait": RUNS / "ait_cache.jsonl"}
MAIN = ["qwen3:4b", "gemma3:4b", "llama3.2:3b", "phi4-mini"]
COND = {"full": "Real rule name", "swap_wrong": "Other rule name", "swap_neutral": "Neutral name", "traffic_only": "No rule name"}


def parse(text):  # copy of the notebook's parse()
    t = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    try:
        lab = json.loads(t).get("label")
    except Exception:
        m = re.search(r'"label"\s*:\s*"(Non-Attack|Attack)"', t); lab = m.group(1) if m else t.strip()
    return {"Attack": 1, "Non-Attack": 0}.get(lab)


def load(ds):
    done = {}
    with open(CACHE[ds], encoding="utf-8") as f:
        for line in f:
            if line.strip():
                j = json.loads(line); done[(j["model"], j["mode"], j["variant"], j["idx"])] = j
    c = pd.DataFrame(list(done.values()))
    c["pred"] = c["out"].map(parse)
    full = c[(c["mode"] == "reason") & (c["variant"] == "full")]
    sample = set.intersection(*[set(full[full.model == m].idx) for m in MAIN])
    subset = set(full[full.model == "claude-sonnet-5-5"].idx)
    c = c[c.idx.isin(sample)].copy()
    c["in300"] = c.idx.isin(subset)
    return c, sample, subset


def paired(c, model, mode, cond_variant, sub300=False):
    """One row per alert answered under both the real rule name and cond_variant: y, f (real), s (condition)."""
    d = c[(c.model == model) & (c["mode"] == mode)]
    if sub300: d = d[d.in300]
    piv = d.pivot_table(index="idx", columns="variant", values="pred")
    if "full" not in piv or cond_variant not in piv: return None
    y = d.drop_duplicates("idx").set_index("idx")["y"]
    p = pd.DataFrame({"f": piv["full"], "s": piv[cond_variant]}).dropna()
    p["y"] = y.reindex(p.index).values
    return p.astype(int)


def check(ds):
    c, sample, subset = load(ds)
    out = []
    for which, f in [("all", f"{ds}_llm_paper_table.csv"), ("300", f"{ds}_llm_paper_table_300.csv")]:
        t = pd.read_csv(RES / f)
        for _, r in t.iterrows():
            v = {n: k for k, n in COND.items()}[r.condition]
            p = paired(c, r.model, r["mode"], v, which == "300")
            if p is None: out.append((which, r.model, r["mode"], r.condition, "missing")); continue
            tpr = p.s[p.y == 1].mean(); n = len(p)
            if n != r.n or abs(tpr - r.attacks_caught) > 1e-3: out.append((which, r.model, r["mode"], r.condition, n, r.n, tpr, r.attacks_caught))
    return len(sample), len(subset), out


if __name__ == "__main__":
    for ds in ["sab", "ait"]:
        ns, n3, bad = check(ds)
        print(ds, "sample", ns, "subset", n3, "mismatches", len(bad)); [print("  ", b) for b in bad[:10]]
