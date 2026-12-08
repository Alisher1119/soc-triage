"""Build the counterfactual training set: every training alert under four rule-name conditions, same label.
Output (git-ignored): work/mitigation/train.jsonl, eval_sets.json; summary printed.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from common import CONDS, TARGET, WORK, cap_per_rule, messages, notebook_context, sab_split  # noqa: E402

g = notebook_context(ait=True)
train, eval_unseen, eval_seen = sab_split(g)
train = cap_per_rule(train, n=40)
print("train alerts", len(train), "rules", train.rule_name.nunique(), "attack share", round(train.y.mean(), 3))
print("eval unseen-rule alerts", len(eval_unseen), "rules", eval_unseen.rule_name.nunique(),
      "| eval seen-rule alerts", len(eval_seen))

n = 0
with open(WORK / "train.jsonl", "w", encoding="utf-8") as f:
    for idx, rec in train.iterrows():
        for v in CONDS:                                   # real, neutral, other rule, none: label never changes
            f.write(json.dumps({"idx": int(idx), "variant": v, "y": int(rec["y"]),
                                "messages": messages(g, rec, idx, v), "target": TARGET[int(rec["y"])]},
                               ensure_ascii=False) + "\n"); n += 1
json.dump({"sab_unseen": [int(i) for i in eval_unseen.index], "sab_seen": [int(i) for i in eval_seen.index],
           "ait_300": [int(i) for i in g["ait_sub"].index], "train_rules": sorted(set(train.rule_name))},
          open(WORK / "eval_sets.json", "w", encoding="utf-8"), ensure_ascii=False)
print("training examples", n)
