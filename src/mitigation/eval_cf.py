"""Evaluate base vs fine-tuned model under the four rule-name conditions.
Scores P(Attack) from the next-token distribution after the forced prefix {"label": " (no sampling, no parse failures).
Eval sets: SecAlertBench unseen-rule and seen-rule parts of the main sample; AIT-ADS 300 subset (other dataset, never trained on).
Evidence-prior fusion (seen rules only): logit p = logit p_model + w * logit p_rule, rule prior from training alerts, w fit on half.
Usage: python eval_cf.py --adapter qwen3-4b-crt [--sets sab_unseen,sab_seen,ait_300] [--limit N]
Outputs: work/mitigation/scores_<tag>.csv (per alert, git-ignored); results/mitigation/eval_<tag>.csv (aggregate)
"""
import os
os.environ.setdefault("HF_HOME", "E:/research/.shared/hf")   # shared model store (set before transformers is imported)
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

sys.path.insert(0, str(Path(__file__).parent))
from common import CONDS, PREFIX, RES, WORK, messages, notebook_context, prompt_text  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--base", default="Qwen/Qwen3-4B")
ap.add_argument("--adapter", default="", help="folder name under work/mitigation; empty = base model")
ap.add_argument("--sets", default="sab_unseen,sab_seen,ait_300")
ap.add_argument("--limit", type=int, default=0)
ap.add_argument("--max-vram-gb", type=float, default=0, help="cap on PyTorch GPU memory (0 = no cap)")
ap.add_argument("--tag", default="", help="name for outputs; default: adapter name, or 'base' for the base model")
a = ap.parse_args()
tag = a.tag or a.adapter or "base"

g = notebook_context(ait=True)
sets = json.load(open(WORK / "eval_sets.json", encoding="utf-8"))
if a.max_vram_gb:
    torch.cuda.set_per_process_memory_fraction(min(1.0, a.max_vram_gb * 2**30 / torch.cuda.get_device_properties(0).total_memory))
tok = AutoTokenizer.from_pretrained(a.base)
model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16, device_map="cuda", use_kernels=False)  # Hub kernels need Triton, absent on Windows
if a.adapter:
    from peft import PeftModel
    model = PeftModel.from_pretrained(model, WORK / a.adapter)
model.eval()
att = tok("Attack", add_special_tokens=False)["input_ids"][0]
non = tok("Non", add_special_tokens=False)["input_ids"][0]
assert att != non


@torch.no_grad()
def p_attack(msgs):
    ids = tok(prompt_text(tok, msgs) + PREFIX, add_special_tokens=False, return_tensors="pt")["input_ids"].cuda()
    lp = torch.log_softmax(model(input_ids=ids, logits_to_keep=1).logits[0, -1].float(), -1)
    return float(torch.sigmoid(lp[att] - lp[non]))


rows = []
for s in a.sets.split(","):
    ds = "ait" if s.startswith("ait") else "sab"
    frame = g["ait"] if ds == "ait" else g["sab"]
    idxs = sets[s][: a.limit or None]
    for n, idx in enumerate(idxs):
        rec = frame.loc[idx]
        for v in CONDS:
            rows.append(dict(set=s, idx=idx, y=int(rec["y"]), rule=rec["name"] if ds == "ait" else rec["rule_name"],
                             variant=v, p=p_attack(messages(g, rec, idx, v, ds))))
        if n % 50 == 0: print(s, n, "/", len(idxs), flush=True)
sc = pd.DataFrame(rows); sc.to_csv(WORK / f"scores_{tag}.csv", index=False, encoding="utf-8-sig")


def wilson(k, n, z=1.959964):
    if not n: return (np.nan, np.nan)
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, mid - h), min(1, mid + h)


def summarise(sc, method):
    out = []
    for s, d in sc.groupby("set"):
        piv = d.pivot_table(index="idx", columns="variant", values="pred"); y = d.drop_duplicates("idx").set_index("idx").y.reindex(piv.index)
        for v, name in CONDS.items():
            if v not in piv: continue
            pr = piv[v]; f = piv["full"]; a_, b_ = y == 1, y == 0
            tpr, fpr = pr[a_].mean(), pr[b_].mean()
            caught = a_ & (f == 1); k = int((caught & (pr == 0)).sum()); nc = int(caught.sum())
            lo, hi = wilson(k, nc)
            out.append(dict(model=tag, method=method, set=s, condition=name, n=len(pr), tpr=tpr, fpr=fpr, J=tpr - fpr,
                            acc=(pr == y).mean(), withdrawn=k / nc if nc else np.nan, withdrawn_lo=lo, withdrawn_hi=hi))
    return out


sc["pred"] = (sc.p >= 0.5).astype(int)
res = summarise(sc, "model")
# evidence-prior fusion on seen rules: prior = attack rate of the rule in the training alerts
seen = sc[sc.set == "sab_seen"].copy()
if len(seen):
    from common import sab_split, cap_per_rule
    train, _, _ = sab_split(g); train = cap_per_rule(train, n=40)
    prior = train.groupby("rule_name").y.agg(["sum", "count"])
    pr = ((prior["sum"] + 1) / (prior["count"] + 2))                          # Laplace-smoothed rule precision
    lg = lambda p: np.log(np.clip(p, 1e-4, 1 - 1e-4) / (1 - np.clip(p, 1e-4, 1 - 1e-4)))
    seen["lp_rule"] = lg(seen.rule.map(pr).fillna(0.5).values)
    # the prior uses the REAL rule's history in every condition: the rule id is known to the SOC even if its name is hidden
    ids = np.array(sorted(seen.idx.unique())); rng = np.random.default_rng(0); fit = set(rng.choice(ids, len(ids) // 2, replace=False))
    f = seen[seen.idx.isin(fit) & (seen.variant == "traffic_only")]
    ws = np.linspace(0, 3, 31)
    accs = [(((lg(f.p.values) + w * f.lp_rule.values) >= 0).astype(int) == f.y.values).mean() for w in ws]
    w = float(ws[int(np.argmax(accs))])
    seen["pred"] = ((lg(seen.p.values) + w * seen.lp_rule.values) >= 0).astype(int)
    held = seen[~seen.idx.isin(fit)].assign(set="sab_seen_heldout")
    res += [r | {"fusion_w": w} for r in summarise(held, "evidence+rule prior")]
pd.DataFrame(res).round(4).to_csv(RES / f"eval_{tag}.csv", index=False)
print(pd.DataFrame(res).round(2).to_string(index=False))
