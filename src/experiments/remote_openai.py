"""Ask a model behind an OpenAI-compatible endpoint (e.g. SGLang, vLLM) the same questions as the notebook's
size-curve / hosted-model runs: 300-alert subsets of SecAlertBench and AIT-ADS, reason mode,
conditions full / swap_neutral / traffic_only. Prompts, system text, schema and parser are the notebook's own
(loaded via src/mitigation/common.notebook_context), so answers are comparable with runs/*.jsonl.
Only public benchmark alerts are sent. Answers are cached (git-ignored) in work/remote/<model>_<dataset>.jsonl.
Usage: python remote_openai.py --url http://HOST:PORT/v1 --model qwen4 [--datasets sab,ait] [--limit N] [--workers 8]
"""
import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import notebook_context  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--model", required=True)
ap.add_argument("--datasets", default="sab,ait")
ap.add_argument("--variants", default="full,swap_neutral,traffic_only")
ap.add_argument("--mode", default="reason")
ap.add_argument("--limit", type=int, default=0)
ap.add_argument("--workers", type=int, default=8)
ap.add_argument("--max-tokens", type=int, default=0, help="0 = notebook budget (x20 when thinking)")
ap.add_argument("--no-think", action="store_true", help="pass chat_template_kwargs enable_thinking=False")
a = ap.parse_args()

g = notebook_context(ait="ait" in a.datasets)
OUT = ROOT / "work" / "remote"; OUT.mkdir(parents=True, exist_ok=True)
NAME = a.model + ("" if a.no_think else "-think")   # cache and model label: thinking runs kept apart
lock = threading.Lock()


def ask(user, system):
    body = {"model": a.model, "temperature": 0, "seed": 0, "max_tokens": a.max_tokens or g["NPRED"][a.mode] * (1 if a.no_think else 20),
            "messages": [{"role": "system", "content": g["system_for"](a.mode, system)}, {"role": "user", "content": user}],
            "response_format": {"type": "json_schema", "json_schema": {"name": "verdict", "schema": g["SCHEMAS"][a.mode]}}}
    if a.no_think: body["chat_template_kwargs"] = {"enable_thinking": False}
    for attempt in range(5):
        try:
            t = time.time(); r = requests.post(a.url.rstrip("/") + "/chat/completions", json=body, timeout=900)
            if r.status_code == 200:
                m = r.json()["choices"][0]["message"]
                return m.get("content") or "", time.time() - t, m.get("reasoning_content") or ""
            err = f"{r.status_code}: {r.text[:300]}"
        except requests.exceptions.RequestException as e:
            err = str(e)[:300]
        time.sleep(10 * (attempt + 1))
    raise RuntimeError(err)


for ds in a.datasets.split(","):
    if ds == "sab":
        sample, prompt_fn, system, extra = g["SUB"], g["prompt"], None, (lambda r: {"rule_name": r["rule_name"]})
    else:
        sample, prompt_fn, system = g["ait_sub"], g["ait_prompt"], g["AIT_SYSTEM"]
        extra = lambda r: {"rule_name": r["name"], "source": r["source"], "scenario": r["scenario"]}
    if a.limit: sample = sample.head(a.limit)
    path = OUT / f"{NAME}_{ds}.jsonl"
    done = set()
    if path.exists():
        for line in path.open(encoding="utf-8"):
            j = json.loads(line); done.add((j["mode"], j["variant"], j["idx"]))
    jobs = [(v, idx, rec) for v in a.variants.split(",") for idx, rec in sample.iterrows() if (a.mode, v, int(idx)) not in done]
    print(ds, "to do:", len(jobs), flush=True)

    def work(job):
        v, idx, rec = job
        try: out, sec, think = ask(prompt_fn(rec, idx, v), system)
        except RuntimeError as e: print("failed", ds, v, idx, str(e)[:150], flush=True); return
        j = dict(model=NAME, mode=a.mode, variant=v, idx=int(idx), y=int(rec["y"]), out=out, sec=sec, short=0,
                 host="remote-" + a.model, think_chars=len(think), **extra(rec))
        with lock, path.open("a", encoding="utf-8") as f: f.write(json.dumps(j, ensure_ascii=False) + "\n")

    n = 0
    with ThreadPoolExecutor(a.workers) as ex:
        for _ in ex.map(work, jobs):
            n += 1
            if n % 100 == 0: print(ds, n, "/", len(jobs), flush=True)
    print(ds, "done", flush=True)
