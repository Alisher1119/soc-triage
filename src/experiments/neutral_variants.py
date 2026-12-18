"""Several neutral detector-metadata variants (review item M1, 2026-12-17).
The main "Neutral name" condition uses one fixed neutral block per dataset (per sensor on AIT-ADS), and it also lowers
severity/level and drops the ATT&CK mapping. This script asks the same questions with other neutral blocks:
  n1-n3  other neutral wordings (whole block neutral, like the original)
  name   only the rule name/description/signature neutral; severity, level, category, groups and ATT&CK kept real
  sev    real rule name/description/signature; only severity/level/category/groups neutral and ATT&CK removed
Everything else (system prompt, schema, parser, field order, 300-alert subsets, reason mode, temperature 0) is the
notebook's own (src/mitigation/common.notebook_context). Variant names in the output: neutral_n1, ..., neutral_sev.
Real-name answers are not repeated: the analysis pairs these with the existing "full" answers (runs/, work/remote/).
Backends: --url (OpenAI-compatible, e.g. the in-house qwen4 server; thinking off) or Ollama via the notebook's ask().
Only public benchmark alerts are sent. Answers: work/neutral_variants/<model>_<dataset>.jsonl (git-ignored).
Usage: python neutral_variants.py --models qwen4 --url http://HOST:PORT/v1
       python neutral_variants.py --models qwen3:4b,gemma3:4b       (Ollama)
       python neutral_variants.py --print-variants                  (show the variant metadata, no model calls)
"""
import argparse
import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import notebook_context  # noqa: E402

# SecAlertBench: Chinese rule names and categories (as in the dataset); META = rule_name, attack_type, kill_chain_all
SAB_INFO = "信息事件"                                     # "informational event" (category of the original neutral block)
SAB = {
    "n1": {"rule_name": "正常网页浏览请求", "attack_type": SAB_INFO, "kill_chain_all": ""},   # "normal web browsing request"
    "n2": {"rule_name": "健康检查探测", "attack_type": SAB_INFO, "kill_chain_all": ""},       # "health-check probe"
    "n3": {"rule_name": "Routine HTTP access record", "attack_type": "Informational event", "kill_chain_all": ""},  # English
}
SAB_NAME = "常规HTTP访问记录"                             # the original neutral rule name ("routine HTTP access record")

# AIT-ADS: per sensor; the original neutral block is AIT_NEUTRAL in the notebook (cell 15)
AIT = {
    "n1": {"Wazuh": "System audit: expected activity logged", "Suricata": "Policy: normal protocol traffic observed"},
    "n2": {"Wazuh": "Heartbeat: periodic agent status message", "Suricata": "Info: periodic keep-alive traffic"},
    "n3": {"Wazuh": "Scheduled maintenance task completed", "Suricata": "Software update check traffic"},
}
VARIANTS = ["n1", "n2", "n3", "name", "sev"]


def sab_meta(g, rec, v):
    real = {c: rec[c] for c in g["META"]}
    if v in SAB: return dict(SAB[v])
    if v == "name": return {**real, "rule_name": SAB_NAME}
    if v == "sev": return {**real, "attack_type": SAB_INFO, "kill_chain_all": ""}
    raise ValueError(v)


def ait_meta(g, rec, v):
    real, neu = dict(rec["meta"]), g["AIT_NEUTRAL"][rec["source"]]
    if v in AIT:
        text = AIT[v][rec["source"]]
        m = {**neu, "rule_description": text}
        if "signature" in m: m["signature"] = text
        return m
    if v == "name":                                   # name-like fields neutral, everything else real
        m = {**real, "rule_description": neu["rule_description"]}
        if "signature" in m: m["signature"] = neu["signature"]
        return m
    if v == "sev":                                    # severity-like fields neutral, ATT&CK dropped, name real
        m = {k: val for k, val in real.items() if k != "rule_mitre"}
        for k in ("rule_level", "rule_groups", "category", "severity"):
            if k in m or k in ("rule_level", "rule_groups"): m[k] = neu.get(k, m.get(k))
        return m
    raise ValueError(v)


def build_prompt(g, ds, rec, v):
    if ds == "sab":
        traffic = {c: rec[c] for c in g["TRAFFIC"]}
        f = {**sab_meta(g, rec, v), **traffic}
        return "Alert fields (JSON):\n" + json.dumps({k: g["_cut"](val, g["MAX_FIELD_CHARS"]) for k, val in f.items()}, ensure_ascii=False, indent=2)
    f = {"detector": ait_meta(g, rec, v), "evidence": rec["evidence"]}
    return "Alert (JSON):\n" + json.dumps(g["_cut_obj"](f, g["MAX_FIELD_CHARS"]), ensure_ascii=False, indent=2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=""); ap.add_argument("--url", default="")
    ap.add_argument("--datasets", default="sab,ait"); ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--workers", type=int, default=8); ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--print-variants", action="store_true")
    a = ap.parse_args()
    g = notebook_context(ait="ait" in a.datasets)
    if a.print_variants:
        for ds, sample in (("sab", g["SUB"]), ("ait", g["ait_sub"])):
            for src in ([None] if ds == "sab" else ["Wazuh", "Suricata"]):
                rec_i, rec = next((i, r) for i, r in sample.iterrows() if src is None or r["source"] == src)
                for v in a.variants.split(","):
                    m = sab_meta(g, rec, v) if ds == "sab" else ait_meta(g, rec, v)
                    print(ds, src or "", v, "keys:", sorted(m), "| neutral fields:",
                          {k: m[k] for k in m if ds == "sab" and v in SAB or k in ("rule_level", "severity", "category")})
        return
    mode = "reason"
    OUT = ROOT / "work" / "neutral_variants"; OUT.mkdir(parents=True, exist_ok=True)
    lock = threading.Lock()

    def ask_remote(model, user, system):
        body = {"model": model, "temperature": 0, "seed": 0, "max_tokens": g["NPRED"][mode],
                "messages": [{"role": "system", "content": g["system_for"](mode, system)}, {"role": "user", "content": user}],
                "response_format": {"type": "json_schema", "json_schema": {"name": "verdict", "schema": g["SCHEMAS"][mode]}},
                "chat_template_kwargs": {"enable_thinking": False}}
        err = ""
        for attempt in range(8):
            try:
                t = time.time(); r = requests.post(a.url.rstrip("/") + "/chat/completions", json=body, timeout=900)
                if r.status_code == 200: return r.json()["choices"][0]["message"].get("content") or "", time.time() - t
                err = f"{r.status_code}: {r.text[:200]}"
            except requests.exceptions.RequestException as e:
                err = str(e)[:200]
            time.sleep(15 * (attempt + 1))
        raise RuntimeError(err)

    for model in a.models.split(","):
        for ds in a.datasets.split(","):
            if ds == "sab":
                sample, system, extra = g["SUB"], None, (lambda r: {"rule_name": r["rule_name"]})
            else:
                sample, system = g["ait_sub"], g["AIT_SYSTEM"]
                extra = lambda r: {"rule_name": r["name"], "source": r["source"], "scenario": r["scenario"]}
            if a.limit: sample = sample.head(a.limit)
            path = OUT / f"{model.replace(':', '_')}_{ds}.jsonl"
            done = {(j["variant"], j["idx"]) for j in map(json.loads, open(path, encoding="utf-8"))} if path.exists() else set()
            jobs = [(v, i, r) for v in a.variants.split(",") for i, r in sample.iterrows() if ("neutral_" + v, int(i)) not in done]
            print(model, ds, "to do:", len(jobs), flush=True)

            def work(job):
                v, idx, rec = job
                user = build_prompt(g, ds, rec, v)
                try:
                    out, sec = ask_remote(model, user, system) if a.url else g["ask"](model, user, mode, system)
                except RuntimeError as e:
                    print("failed", model, ds, v, idx, str(e)[:120], flush=True); return
                j = dict(model=model, mode=mode, variant="neutral_" + v, idx=int(idx), y=int(rec["y"]), out=out, sec=sec, short=0,
                         host=("remote-" + model) if a.url else g.get("HOST", socket.gethostname()), **extra(rec))
                with lock, path.open("a", encoding="utf-8") as f: f.write(json.dumps(j, ensure_ascii=False) + "\n")

            n = 0
            with ThreadPoolExecutor(a.workers if a.url else 1) as ex:
                for _ in ex.map(work, jobs):
                    n += 1
                    if n % 250 == 0: print(model, ds, n, "/", len(jobs), flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()
