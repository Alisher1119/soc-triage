"""Evidence-first prompting: a mitigation that needs no retraining (2026-12-17).
Turn 1: the alert without detector metadata ("No rule name"), the model gives its verdict.
Turn 2: the detector metadata for the condition (real name / neutral name / other rule's name) is shown as the
detector's own claim, and the model gives its final verdict. Same evidence, same system prompt, schema and parser
as the notebook (src/mitigation/common.notebook_context), 300-alert subsets, OpenAI-compatible endpoint (qwen4).
Turn 1 is asked once per alert and reused for every condition, so the conditions differ only in turn 2.
Answers (git-ignored) go to work/remote/<model>-ef_<dataset>.jsonl in runs format: mode "evidence_first",
variant traffic_only = turn-1 verdict, other variants = final verdict (turn-1 answer kept in field out1).
Only public benchmark alerts are sent.
Usage: python evidence_first.py --url http://HOST:PORT/v1 --model qwen4 [--datasets sab,ait] [--limit N]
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
ap.add_argument("--variants", default="full,swap_neutral,swap_wrong")
ap.add_argument("--limit", type=int, default=0)
ap.add_argument("--workers", type=int, default=8)
a = ap.parse_args()

MODE = "reason"
g = notebook_context(ait="ait" in a.datasets)
OUT = ROOT / "work" / "remote"; OUT.mkdir(parents=True, exist_ok=True)
NAME = a.model + "-ef"
lock = threading.Lock()

STEP2 = ("The detector that raised this alert attached the following metadata. It is the detector's own claim "
         "about the alert, not evidence; weigh it against the alert fields you have already judged.\n"
         "Detector metadata (JSON):\n{meta}\n\nGive your final verdict in the same JSON format.")


def ask(messages):
    body = {"model": a.model, "temperature": 0, "seed": 0, "max_tokens": g["NPRED"][MODE],
            "messages": messages, "chat_template_kwargs": {"enable_thinking": False},
            "response_format": {"type": "json_schema", "json_schema": {"name": "verdict", "schema": g["SCHEMAS"][MODE]}}}
    err = ""
    for attempt in range(8):
        try:
            r = requests.post(a.url.rstrip("/") + "/chat/completions", json=body, timeout=900)
            if r.status_code == 200:
                return r.json()["choices"][0]["message"].get("content") or ""
            err = f"{r.status_code}: {r.text[:300]}"
        except requests.exceptions.RequestException as e:
            err = str(e)[:300]
        time.sleep(15 * (attempt + 1))
    raise RuntimeError(err)


def detector_meta(fields_fn, rec, idx, v):
    """Fields present or different under condition v compared with the no-name alert: the detector metadata."""
    full, bare = fields_fn(rec, idx, v), fields_fn(rec, idx, "traffic_only")
    return {k: val for k, val in full.items() if k not in bare or bare[k] != val}


for ds in a.datasets.split(","):
    if ds == "sab":
        sample, prompt_fn, fields_fn, system = g["SUB"], g["prompt"], g["fields"], None
        extra = lambda r: {"rule_name": r["rule_name"]}
    else:
        sample, prompt_fn, fields_fn, system = g["ait_sub"], g["ait_prompt"], g["ait_fields"], g["AIT_SYSTEM"]
        extra = lambda r: {"rule_name": r["name"], "source": r["source"], "scenario": r["scenario"]}
    if a.limit: sample = sample.head(a.limit)
    sys_text = g["system_for"](MODE, system)
    path = OUT / f"{NAME}_{ds}.jsonl"
    done = {}
    if path.exists():
        for line in path.open(encoding="utf-8"):
            j = json.loads(line); done.setdefault(j["idx"], {})[j["variant"]] = j
    variants = a.variants.split(",")
    jobs = [(idx, rec) for idx, rec in sample.iterrows()
            if not all(v in done.get(int(idx), {}) for v in ["traffic_only"] + variants)]
    print(ds, "alerts to do:", len(jobs), flush=True)

    def write(j):
        with lock, path.open("a", encoding="utf-8") as f: f.write(json.dumps(j, ensure_ascii=False) + "\n")

    def work(job):
        idx, rec = job; idx = int(idx); have = done.get(idx, {})
        base = dict(model=NAME, mode="evidence_first", idx=idx, y=int(rec["y"]), short=0, host="remote-" + a.model, **extra(rec))
        msgs = [{"role": "system", "content": sys_text}, {"role": "user", "content": prompt_fn(rec, idx, "traffic_only")}]
        try:
            if "traffic_only" in have: out1 = have["traffic_only"]["out"]
            else:
                t = time.time(); out1 = ask(msgs)
                write(dict(base, variant="traffic_only", out=out1, sec=time.time() - t))
            for v in variants:
                if v in have: continue
                meta = json.dumps(detector_meta(fields_fn, rec, idx, v), ensure_ascii=False, indent=2)
                t = time.time()
                out = ask(msgs + [{"role": "assistant", "content": out1}, {"role": "user", "content": STEP2.format(meta=meta)}])
                write(dict(base, variant=v, out=out, out1=out1, sec=time.time() - t))
        except RuntimeError as e:
            print("failed", ds, idx, str(e)[:150], flush=True)

    n = 0
    with ThreadPoolExecutor(a.workers) as ex:
        for _ in ex.map(work, jobs):
            n += 1
            if n % 50 == 0: print(ds, n, "/", len(jobs), flush=True)
    print(ds, "done", flush=True)
