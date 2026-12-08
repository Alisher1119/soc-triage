"""Cross-machine agreement check (SecAlertBench). The cached answers of the four small models were produced on other
machines (Qwen/Gemma untagged, Llama/Phi on s1-Z790-AORUS-ELITE-AX). This script re-asks 200 alerts (100 attack,
100 benign, from the 300 subset) on this machine with exactly the notebook's prompts and settings (it executes the
notebook's own setup cells, with every run flag off), in reason mode, real rule name and neutral name, and compares
the verdicts with the cache.

Model answers go to results/analysis/machine_check_cache.jsonl (git-ignored; never to runs/).
Summary: results/analysis/machine_check.csv. Needs RESEARCH=E:\\research and a running Ollama.
"""
import json
import os
import socket
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
from percache import load  # noqa: E402

os.environ.setdefault("RESEARCH", str(ROOT.parent))
nb = json.load(open(ROOT / "src" / "soc_triage.ipynb", encoding="utf-8"))
g = {"__name__": "nb"}
exec("".join(nb["cells"][1]["source"]), g)                      # config
for k in ["RUN_LLM", "RUN_GUARD", "RUN_PROMPT2", "RUN_SIZE", "RUN_API", "RUN_AIT", "AUTO_PULL"]: g[k] = False
exec("".join(nb["cells"][3]["source"]), g)                      # SecAlertBench load
c9 = "".join(nb["cells"][9]["source"]); exec(c9[: c9.index("models, size_models, failed")], g)   # prompts, parse, samp, SUB; no runs, no writes
ask, prompt, parse, SUB = g["ask"], g["prompt"], g["parse"], g["SUB"]

MODELS = ["qwen3:4b", "gemma3:4b", "llama3.2:3b", "phi4-mini"]
pick = pd.concat([grp.head(100) for _, grp in SUB.groupby("y")])
out_f = ROOT / "results" / "analysis" / "machine_check_cache.jsonl"
done = set()
if out_f.exists():
    for line in out_f.read_text(encoding="utf-8").splitlines():
        j = json.loads(line); done.add((j["model"], j["variant"], j["idx"]))
host = socket.gethostname()
with open(out_f, "a", encoding="utf-8") as f:
    for m in MODELS:
        for v in ["full", "swap_neutral"]:
            for idx, rec in pick.iterrows():
                if (m, v, int(idx)) in done: continue
                out, sec = ask(m, prompt(rec, idx, v), "reason")
                f.write(json.dumps({"model": m, "mode": "reason", "variant": v, "idx": int(idx), "y": int(rec["y"]),
                                    "out": out, "sec": sec, "host": host}, ensure_ascii=False) + "\n"); f.flush()
        print("done", m, flush=True)

new = pd.read_json(out_f, lines=True); new["pred_new"] = new["out"].map(parse)
c, _, _ = load("sab")
old = c[c["mode"] == "reason"][["model", "variant", "idx", "pred", "host"]].rename(columns={"pred": "pred_old", "host": "host_old"})
m = new.merge(old, on=["model", "variant", "idx"])
rows = []
for (model, v), d in m.groupby(["model", "variant"]):
    d = d.dropna(subset=["pred_new", "pred_old"])
    rows.append(dict(model=model, variant=v, n=len(d), old_host=d.host_old.fillna("untagged").iloc[0], new_host=host,
                     agreement=(d.pred_new == d.pred_old).mean(),
                     said_attack_old=d.pred_old.mean(), said_attack_new=d.pred_new.mean()))
# does the anchoring measure change? withdrawal on the 100 attacks, old vs new answers
for model, d in m[m.y == 1].groupby("model"):
    for src in ["old", "new"]:
        p = d.pivot_table(index="idx", columns="variant", values=f"pred_{src}").dropna()
        caught = p["full"] == 1
        rows.append(dict(model=model, variant=f"withdrawn_neutral_{src}", n=int(caught.sum()),
                         agreement=float((p.loc[caught, "swap_neutral"] == 0).mean()) if caught.any() else None))
res = pd.DataFrame(rows); res.round(3).to_csv(ROOT / "results" / "analysis" / "machine_check.csv", index=False)
print(res.round(3).to_string(index=False))
