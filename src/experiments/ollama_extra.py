"""Extra conditions for local Ollama models on the 300-alert subsets, with the notebook's own ask(), prompts and
system text (loaded via src/mitigation/common.notebook_context; the notebook itself is not run and runs/ is not touched).
Answers go to work/ollama_extra/<dataset>.jsonl in the runs/ record format, so analysis can merge them with runs/.
Usage: python ollama_extra.py --models qwen3:8b,qwen3:14b --variants swap_wrong [--datasets sab,ait] [--mode reason]
"""
import argparse
import json
import socket
import sys
from pathlib import Path

from tqdm import tqdm

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import notebook_context  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--models", required=True); ap.add_argument("--variants", default="swap_wrong")
ap.add_argument("--datasets", default="sab,ait"); ap.add_argument("--mode", default="reason")
a = ap.parse_args()
g = notebook_context(ait="ait" in a.datasets)
OUT = ROOT / "work" / "ollama_extra"; OUT.mkdir(parents=True, exist_ok=True)
host = g.get("HOST", socket.gethostname())
for ds in a.datasets.split(","):
    if ds == "sab":
        sample, prompt_fn, system, extra = g["SUB"], g["prompt"], None, (lambda r: {"rule_name": r["rule_name"]})
    else:
        sample, prompt_fn, system = g["ait_sub"], g["ait_prompt"], g["AIT_SYSTEM"]
        extra = lambda r: {"rule_name": r["name"], "source": r["source"], "scenario": r["scenario"]}
    path = OUT / f"{ds}.jsonl"
    done = {(j["model"], j["mode"], j["variant"], j["idx"]) for j in map(json.loads, open(path, encoding="utf-8"))} if path.exists() else set()
    with path.open("a", encoding="utf-8") as f:
        for m in a.models.split(","):
            for v in a.variants.split(","):
                todo = [(i, r) for i, r in sample.iterrows() if (m, a.mode, v, int(i)) not in done]
                for idx, rec in tqdm(todo, desc=f"{ds} {m} {v}", disable=not todo):
                    short = 0
                    try: out, sec = g["ask"](m, prompt_fn(rec, idx, v), a.mode, system)
                    except RuntimeError:
                        try: out, sec = g["ask"](m, prompt_fn(rec, idx, v, 400), a.mode, system); short = 1
                        except RuntimeError as e: print("skipped", m, v, idx, str(e)[:120]); continue
                    j = dict(model=m, mode=a.mode, variant=v, idx=int(idx), y=int(rec["y"]), out=out, sec=sec, short=short, host=host, **extra(rec))
                    f.write(json.dumps(j, ensure_ascii=False) + "\n"); f.flush()
print("done")
