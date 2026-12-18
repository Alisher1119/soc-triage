"""How many alerts did the prompt limits cut, and does anchoring hold on the uncut ones? (review item, 2026-12-18)
Two limits in the notebook: (1) every field is cut to MAX_FIELD_CHARS = 1,500 characters (AIT-ADS lists to 20 items);
(2) Ollama ran with num_ctx = 4,096 tokens, so a prompt longer than 4,096 minus the answer budget (200 tokens in
reason mode) lost text. Token counts use the Qwen3 tokenizer (system + user message, chat template); other model families
tokenize differently, so the overflow count is an estimate. No model is called.
Output: results/analysis/truncation_check.csv (counts per dataset sample) and truncation_withdrawal.csv
(neutral-name withdrawal, reason mode: all caught attacks; those whose prompts fit the context; those with no field cut either).
"""
import contextlib
import io
import json
import sys
from pathlib import Path

import pandas as pd
from transformers import AutoTokenizer

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import notebook_context  # noqa: E402

with contextlib.redirect_stdout(io.StringIO()):
    g = notebook_context(ait=True)
tok = AutoTokenizer.from_pretrained("Qwen/Qwen3-4B")
CTX, NPRED, MAXC = 4096, g["NPRED"]["reason"], g["MAX_FIELD_CHARS"]
VARS = ["full", "swap_neutral"]


def long_any(o):
    if isinstance(o, dict): return any(long_any(v) for v in o.values())
    if isinstance(o, list): return len(o) > 20 or any(long_any(v) for v in o)
    return o is not None and len(str(o)) > MAXC


def ntok(system, user):
    text = tok.apply_chat_template([{"role": "system", "content": system}, {"role": "user", "content": user}],
                                   tokenize=False, add_generation_prompt=True, enable_thinking=False)
    return len(tok(text, add_special_tokens=False)["input_ids"])


rows, per_alert = [], {}
for ds, frame, sample in [("SecAlertBench", g["sab"], "samp"), ("AIT-ADS", g["ait"], "ait")]:
    df = g[sample]
    system = g["system_for"]("reason", g["AIT_SYSTEM"] if ds == "AIT-ADS" else None)
    for idx, rec in df.iterrows():
        if ds == "SecAlertBench":
            cut = long_any(g["fields"](rec, idx, "full")); toks = {v: ntok(system, g["prompt"](rec, idx, v)) for v in VARS}
        else:
            cut = long_any(g["ait_fields"](rec, idx, "full")); toks = {v: ntok(system, g["ait_prompt"](rec, idx, v)) for v in VARS}
        over = any(t + NPRED > CTX for t in toks.values())
        per_alert[(ds, int(idx))] = (over, cut)
        rows.append(dict(dataset=ds, idx=int(idx), y=int(rec["y"]), in_300=idx in g["SUB" if ds == "SecAlertBench" else "ait_sub"].index,
                         field_cut=cut, tokens_full=toks["full"], tokens_neutral=toks["swap_neutral"], over_context=over))
d = pd.DataFrame(rows)
summ = []
for (ds, sub), x in [((ds, "1,000 sample"), x) for ds, x in d.groupby("dataset")] + [((ds, "300 subset"), x[x.in_300]) for ds, x in d.groupby("dataset")]:
    summ.append(dict(dataset=ds, sample=sub, n=len(x), field_cut=int(x.field_cut.sum()), over_context=int(x.over_context.sum()),
                     over_context_attacks=int((x.over_context & (x.y == 1)).sum()), tokens_median=int(x.tokens_full.median()),
                     tokens_max=int(x.tokens_full.max())))
summ = pd.DataFrame(summ); summ.to_csv(ROOT / "results" / "analysis" / "truncation_check.csv", index=False)
print(summ.to_string(index=False))

wrows = []
for ds, path in [("SecAlertBench", "runs/llm_cache_v3.jsonl"), ("AIT-ADS", "runs/ait_cache.jsonl")]:
    c = pd.DataFrame(map(json.loads, open(ROOT / path, encoding="utf-8")))
    c = c[(c["mode"] == "reason") & c.variant.isin(VARS)].drop_duplicates(["model", "variant", "idx"], keep="last")
    c["pred"] = c.out.map(g["parse"])
    for m, x in c.groupby("model"):
        p = x.pivot(index="idx", columns="variant", values="pred").dropna()
        if not set(VARS) <= set(p.columns): continue
        y = x.drop_duplicates("idx").set_index("idx").y.reindex(p.index)
        caught = (y == 1) & (p["full"] == 1)
        fit = pd.Series([not per_alert.get((ds, int(i)), (False, False))[0] for i in p.index], index=p.index)
        uncut = pd.Series([not any(per_alert.get((ds, int(i)), (False, False))) for i in p.index], index=p.index)
        for lab, mask in [("all caught", caught), ("caught, prompts fit", caught & fit), ("caught, nothing cut", caught & uncut)]:
            n = int(mask.sum()); k = int((mask & (p["swap_neutral"] == 0)).sum())
            wrows.append(dict(dataset=ds, model=m, subset=lab, caught=n, withdrawn=round(k / n, 3) if n else None))
w = pd.DataFrame(wrows); w.to_csv(ROOT / "results" / "analysis" / "truncation_withdrawal.csv", index=False)
print(w.pivot_table(index=["dataset", "model"], columns="subset", values=["withdrawn", "caught"]).to_string())
