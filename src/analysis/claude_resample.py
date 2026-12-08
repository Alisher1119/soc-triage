"""Claude sampling noise (Q1 step D): ask Claude Sonnet 5.5 a second time on the same 300-alert subsets
(real name, neutral name, no name; reason mode), with exactly the notebook's request (system prompt, JSON_ONLY,
max_tokens 500, default sampling), then compare with the first answers in runs/.

Public benchmark data only (allowed by CLAUDE.md, 2026-12-08). Needs ANTHROPIC_API_KEY set in the shell.
Answers: work/claude_resample.jsonl (git-ignored). Summary: results/analysis/claude_resample.csv.
Usage: python claude_resample.py [--budget 3000000]
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from percache import load, paired  # noqa: E402
from common import notebook_context  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("--budget", type=int, default=3_000_000); a = ap.parse_args()
key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
if not key: sys.exit("ANTHROPIC_API_KEY is not set: set it in this shell and rerun.")
import anthropic  # noqa: E402

g = notebook_context(ait=True)
client = anthropic.Anthropic(api_key=key, max_retries=5)
MODEL = g["API_MODEL"]
JSON_ONLY = '\nAnswer with one JSON object and nothing else: {"reason": "<one short sentence>", "label": "Attack" or "Non-Attack"}'
out_f = ROOT / "work" / "claude_resample.jsonl"; out_f.parent.mkdir(exist_ok=True)
have = set()
if out_f.exists():
    for line in out_f.read_text(encoding="utf-8").splitlines():
        j = json.loads(line)
        if g["parse"](j["out"]) is not None: have.add((j["dataset"], j["variant"], j["idx"]))
jobs = [("sab", g["SUB"], g["prompt"], g["SYSTEM"]), ("ait", g["ait_sub"], g["ait_prompt"], g["AIT_SYSTEM"])]
tok_in = 0
with open(out_f, "a", encoding="utf-8") as f:
    for ds, sample, prompt_fn, system in jobs:
        for v in ["full", "swap_neutral", "traffic_only"]:
            for idx, rec in sample.iterrows():
                if (ds, v, int(idx)) in have: continue
                if tok_in > a.budget: sys.exit(f"token budget reached ({tok_in}); rerun to continue")
                t0 = time.time()
                r = client.messages.create(model=MODEL, max_tokens=500, system=system + g["EXTRA"]["reason"] + JSON_ONLY,
                                           messages=[{"role": "user", "content": prompt_fn(rec, idx, v)}])
                out = "".join(b.text for b in r.content if b.type == "text"); tok_in += r.usage.input_tokens
                f.write(json.dumps(dict(dataset=ds, variant=v, idx=int(idx), y=int(rec["y"]), out=out, sec=time.time() - t0,
                                        stop_reason=r.stop_reason), ensure_ascii=False) + "\n"); f.flush()
            print(ds, v, "done; input tokens so far", tok_in, flush=True)

new = pd.read_json(out_f, lines=True); new["pred2"] = new["out"].map(g["parse"])
rows = []
for ds in ["sab", "ait"]:
    c, _, _ = load(ds); c1 = c[(c.model == MODEL) & (c["mode"] == "reason")][["variant", "idx", "pred"]]
    m = new[new.dataset == ds].merge(c1, on=["variant", "idx"]).dropna(subset=["pred", "pred2"])
    for v, d in m.groupby("variant"):
        rows.append(dict(dataset=ds, variant=v, n=len(d), same_verdict=(d.pred == d.pred2).mean(),
                         acc_run1=(d.pred == d.y).mean(), acc_run2=(d.pred2 == d.y).mean()))
    for run, col in [("run1", "pred"), ("run2", "pred2")]:
        p = m[m.y == 1].pivot_table(index="idx", columns="variant", values=col).dropna()
        for v in ["swap_neutral", "traffic_only"]:
            caught = p["full"] == 1
            rows.append(dict(dataset=ds, variant=f"withdrawn_{v}_{run}", n=int(caught.sum()),
                             same_verdict=float((p.loc[caught, v] == 0).mean())))
res = pd.DataFrame(rows); res.round(4).to_csv(ROOT / "results" / "analysis" / "claude_resample.csv", index=False)
print(res.round(3).to_string(index=False))
