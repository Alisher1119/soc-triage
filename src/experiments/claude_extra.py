"""Extra conditions for Claude on the 300-alert subsets, with exactly the notebook's request (system prompt + reason
instruction + JSON_ONLY, max_tokens 500, default sampling; same as src/analysis/claude_resample.py).
Public benchmark data only (allowed by CLAUDE.md, 2026-12-08). Needs ANTHROPIC_API_KEY in the environment.
Answers go to work/ollama_extra/<dataset>.jsonl in the runs/ record format (host "api"), next to the local models' extras.
Usage: python claude_extra.py --variants swap_wrong [--budget 3000000]
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import notebook_context  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("--variants", default="swap_wrong"); ap.add_argument("--budget", type=int, default=3_000_000)
a = ap.parse_args()
key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
if not key: sys.exit("ANTHROPIC_API_KEY is not set")
import anthropic  # noqa: E402

g = notebook_context(ait=True)
client = anthropic.Anthropic(api_key=key, max_retries=5)
MODEL = g["API_MODEL"]
JSON_ONLY = '\nAnswer with one JSON object and nothing else: {"reason": "<one short sentence>", "label": "Attack" or "Non-Attack"}'
OUT = ROOT / "work" / "ollama_extra"; OUT.mkdir(parents=True, exist_ok=True)
tok_in = tok_out = 0
for ds, sample, prompt_fn, system, extra in [
        ("sab", g["SUB"], g["prompt"], g["SYSTEM"], lambda r: {"rule_name": r["rule_name"]}),
        ("ait", g["ait_sub"], g["ait_prompt"], g["AIT_SYSTEM"], lambda r: {"rule_name": r["name"], "source": r["source"], "scenario": r["scenario"]})]:
    path = OUT / f"{ds}.jsonl"
    have = set()
    if path.exists():
        for j in map(json.loads, open(path, encoding="utf-8")):
            if j["model"] == MODEL and g["parse"](j["out"]) is not None: have.add((j["variant"], j["idx"]))
    with path.open("a", encoding="utf-8") as f:
        for v in a.variants.split(","):
            for idx, rec in sample.iterrows():
                if (v, int(idx)) in have: continue
                if tok_in > a.budget: sys.exit(f"token budget reached ({tok_in}); rerun to continue")
                t0 = time.time()
                r = client.messages.create(model=MODEL, max_tokens=500, system=system + g["EXTRA"]["reason"] + JSON_ONLY,
                                           messages=[{"role": "user", "content": prompt_fn(rec, idx, v)}])
                out = "".join(b.text for b in r.content if b.type == "text"); tok_in += r.usage.input_tokens; tok_out += r.usage.output_tokens
                j = dict(model=MODEL, mode="reason", variant=v, idx=int(idx), y=int(rec["y"]), out=out, sec=time.time() - t0,
                         short=0, host="api", stop_reason=r.stop_reason, **extra(rec))
                f.write(json.dumps(j, ensure_ascii=False) + "\n"); f.flush()
            print(ds, v, "done; tokens in/out so far", tok_in, tok_out, flush=True)
print("done")
