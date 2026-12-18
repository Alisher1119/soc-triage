"""Base and fine-tuned models under the new neutral-metadata variants (review items M1/M4, 2026-12-17).
CRT training used the notebook's own neutral block, which is also the SecAlertBench test's "Neutral name". This checks
whether the fine-tuned models also ignore neutral metadata they never saw in training: wordings n1-n3, name-only and
severity-only blocks from src/experiments/neutral_variants.py. Same scoring as eval_cf.py (label mode, P(Attack) from
the next token after the forced prefix). The real-name score is taken from the existing work/mitigation/scores_<tag>.csv.
Usage: python eval_neutral_variants.py --base microsoft/Phi-4-mini-instruct --adapter phi4mini-crt-s0
Outputs: work/mitigation/scores_nv_<tag>.csv (per alert, git-ignored); results/mitigation/eval_nv_<tag>.csv (aggregate)
"""
import os
os.environ.setdefault("HF_HOME", "E:/research/.shared/hf")
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent)); sys.path.insert(0, str(ROOT / "src" / "experiments"))
from common import PREFIX, RES, WORK, notebook_context, prompt_text  # noqa: E402
import neutral_variants as nv  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--base", default="Qwen/Qwen3-4B")
ap.add_argument("--adapter", default="")
ap.add_argument("--tag", default="")
ap.add_argument("--sets", default="sab_unseen,ait_300")
ap.add_argument("--limit", type=int, default=0)
a = ap.parse_args()
tag = a.tag or a.adapter or "base"

g = notebook_context(ait=True)
sets = json.load(open(WORK / "eval_sets.json", encoding="utf-8"))
tok = AutoTokenizer.from_pretrained(a.base)
model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16, device_map="cuda", use_kernels=False)
if a.adapter:
    from peft import PeftModel
    model = PeftModel.from_pretrained(model, WORK / a.adapter)
model.eval()
att = tok("Attack", add_special_tokens=False)["input_ids"][0]
non = tok("Non", add_special_tokens=False)["input_ids"][0]


@torch.no_grad()
def p_attack(msgs):
    ids = tok(prompt_text(tok, msgs) + PREFIX, add_special_tokens=False, return_tensors="pt")["input_ids"].cuda()
    lp = torch.log_softmax(model(input_ids=ids, logits_to_keep=1).logits[0, -1].float(), -1)
    return float(torch.sigmoid(lp[att] - lp[non]))


rows = []
for s in a.sets.split(","):
    ds = "ait" if s.startswith("ait") else "sab"
    frame = g["ait"] if ds == "ait" else g["sab"]
    system = g["system_for"]("label", g["AIT_SYSTEM"] if ds == "ait" else None)
    idxs = sets[s][: a.limit or None]
    for n, idx in enumerate(idxs):
        rec = frame.loc[idx]
        for v in nv.VARIANTS:
            msgs = [{"role": "system", "content": system}, {"role": "user", "content": nv.build_prompt(g, ds, rec, v)}]
            rows.append(dict(set=s, idx=idx, y=int(rec["y"]), variant="neutral_" + v, p=p_attack(msgs)))
        if n % 100 == 0: print(s, n, "/", len(idxs), flush=True)
sc = pd.DataFrame(rows); sc.to_csv(WORK / f"scores_nv_{tag}.csv", index=False, encoding="utf-8-sig")

# aggregate against the existing real-name and original-neutral scores of the same model
old = pd.read_csv(WORK / f"scores_{tag}.csv")
old = old[old.variant.isin(["full", "swap_neutral"])][["set", "idx", "y", "variant", "p"]]
allsc = pd.concat([old, sc], ignore_index=True)


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return max(0, mid - h), min(1, mid + h)


res = []
for s, d in allsc.groupby("set"):
    piv = d.pivot_table(index="idx", columns="variant", values="p") >= 0.5   # same threshold as eval_cf.py (bf16 scores can tie at exactly 0.5)
    y = d.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
    caught = (y == 1) & piv["full"]
    for v in [c for c in piv.columns if c != "full"]:
        k, n = int((caught & ~piv[v]).sum()), int(caught.sum()); lo, hi = wilson(k, n)
        res.append(dict(model=tag, set=s, condition=v, n=len(piv), tpr=piv[v][y == 1].mean(), fpr=piv[v][y == 0].mean(),
                        acc=(piv[v] == (y == 1)).mean(), withdrawn=k / n if n else np.nan, withdrawn_lo=lo, withdrawn_hi=hi, caught=n))
pd.DataFrame(res).round(4).to_csv(RES / f"eval_nv_{tag}.csv", index=False)
print(pd.DataFrame(res).round(3).to_string(index=False))
