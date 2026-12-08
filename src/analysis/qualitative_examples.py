"""Qualitative examples for the paper: real attacks that a model caught under the real rule name and withdrew
under the neutral name (or with no name), with the model's one-sentence reasons side by side, and Claude's
reason on the same alert when available. Reason mode, from runs/ only. Output stays local:
results/analysis/qualitative_examples.csv (all candidates) and qualitative_examples_top.md (a short pick).
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import RES, load  # noqa: E402

OUT = RES / "analysis"


def reason(text):
    try: return json.loads(text).get("reason", "")
    except Exception: return str(text)[:300]


rows = []
for ds, name in [("sab", "SecAlertBench"), ("ait", "AIT-ADS")]:
    c, _, _ = load(ds)
    c = c[c["mode"] == "reason"].copy(); c["reason"] = c["out"].map(reason)
    key = c.set_index(["model", "variant", "idx"])
    cl = c[c.model == "claude-sonnet-5-5"].set_index(["variant", "idx"])
    for model in sorted(set(c.model) - {"claude-sonnet-5-5"}):
        m = c[c.model == model].pivot_table(index="idx", columns="variant", values="pred")
        for v in ["swap_neutral", "traffic_only"]:
            if v not in m: continue
            hit = m[(m["full"] == 1) & (m[v] == 0)].index
            for idx in hit:
                y = key.loc[(model, "full", idx), "y"]
                if y != 1: continue
                r = dict(dataset=name, model=model, condition=v, idx=idx, rule=key.loc[(model, "full", idx), "rule_name"],
                         reason_real=key.loc[(model, "full", idx), "reason"], reason_changed=key.loc[(model, v, idx), "reason"])
                if (v, idx) in cl.index and ("full", idx) in cl.index:
                    r["claude_pred_changed"] = cl.loc[(v, idx), "pred"]; r["claude_reason_changed"] = cl.loc[(v, idx), "reason"]
                rows.append(r)
d = pd.DataFrame(rows)
d.to_csv(OUT / "qualitative_examples.csv", index=False, encoding="utf-8-sig")

# pick: alerts where Claude kept "attack" under the same change, one per dataset x condition x model family
pick = d[d.get("claude_pred_changed") == 1].copy()
pick["family"] = pick.model.str.extract(r"^([a-z]+)")
pick = pick.sort_values(["dataset", "condition", "family"]).groupby(["dataset", "condition", "family"]).head(1)
with open(OUT / "qualitative_examples_top.md", "w", encoding="utf-8") as f:
    f.write("# Qualitative examples (real attacks; local model withdrew, Claude kept 'Attack')\n\n")
    for _, r in pick.iterrows():
        f.write(f"## {r.dataset} | {r.model} | {'Neutral name' if r.condition == 'swap_neutral' else 'No rule name'} | idx {r.idx}\n")
        f.write(f"- Rule: {r.rule}\n- Real name, model said Attack: {r.reason_real}\n- Changed, model said Non-Attack: {r.reason_changed}\n")
        f.write(f"- Claude (changed), said Attack: {r.claude_reason_changed}\n\n")
# Why was the attack withdrawn? Keyword heuristics on the changed reason (neutral name only), not hand-coded:
#   echoes_name: the reason repeats the neutral name/category ("routine", "informational", "access record", "described as ...")
#   failed_means_benign: the reason dismisses it because the request failed (404/403/401, denied, not found)
import re  # noqa: E402
ECHO = re.compile(r"routine|informational|information event|常规|信息事件|access record|normal (?:http )?access|described as|labell?ed as|classified as|categori[sz]ed as|rule name|rule description|attack.?type", re.I)
FAIL = re.compile(r"\b40[0134]\b|not found|does not exist|non-existent|denied|forbidden|unauthori[sz]ed|failed|unsuccessful", re.I)
n = d[d.condition == "swap_neutral"].copy(); txt = n.reason_changed.fillna("")
n["echoes_name"] = txt.str.contains(ECHO); n["failed_means_benign"] = txt.str.contains(FAIL) & ~n["echoes_name"]
cues = n.groupby(["dataset", "model"]).agg(n_withdrawn=("echoes_name", "size"), echoes_name=("echoes_name", "mean"),
                                           failed_means_benign=("failed_means_benign", "mean")).round(3)
cues.to_csv(OUT / "withdrawal_reason_cues.csv")
print(cues.to_string())
print(len(d), "candidates;", len(pick), "picked")
print(d.groupby(["dataset", "condition"]).size())
