"""M6: classical TF-IDF + logistic regression baselines with network identifiers masked, and the duplicate-check anomaly.

Reproduces the notebook's baselines (section 2 for SecAlertBench, section 4 step 6 for AIT-ADS: same feature texts,
same tfidf_lr, same splits: StratifiedShuffleSplit "random" and GroupShuffleSplit by rule "unseen_rules", test 0.3,
seeds 0-9), then reruns lr_traffic and lr_all with addresses and identifiers replaced by placeholder tokens:
  IPv4 -> IPV4, IPv6 -> IPV6, MAC -> MACADDR, FQDN/hostname -> HOSTNAME (regex, file extensions excluded, plus the
  structured host fields: SecAlertBench `host`, `xff`; AIT-ADS evidence `host`), hex IDs >= 8 chars -> HEXID,
  numbers >= 6 digits -> NUMID.
Nothing here calls a model, writes to runs/ or edits the notebook (its code is executed read-only via
src/mitigation/common.notebook_context).
Outputs (aggregates only): results/analysis/baselines_masked.csv, results/analysis/duplicate_check_mix.csv
"""
import re
import sys
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit, GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src" / "mitigation"))
from common import notebook_context  # noqa: E402

OUT = ROOT / "results" / "analysis"

FILE_EXT = r"(?:php\d?|js|html?|aspx?|jsp|css|png|jpe?g|gif|txt|xml|json|cgi|do|action|ico|svg|zip|gz|tar|log|conf|sh|py|pl|ini|bak|sql|exe|dll|jar|war|cfm|shtml|swf|pdf|doc|docx|xls|xlsx|rar|7z|md|yml|yaml|env|git|htaccess|lock|map|woff2?|ttf|eot|mp4|mp3|bin|db|mdb|old|tmp|inc|cfg|properties)"
_H = r"[0-9a-fA-F]{1,4}"
DOTTED = re.compile(r"(?<![\w.-])[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+(?![\w-])")
EXT = re.compile(FILE_EXT + "$", re.I)


def _host(m):
    t = m.group(0); last = t.rsplit(".", 1)[1]
    if not last[0].isalpha() or len(last) < 2 or EXT.match(last): return t      # versions, file names
    return " HOSTNAME "


PATTERNS = [
    (re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"), " MACADDR "),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), " IPV4 "),
    (re.compile(rf"(?<![\w:])(?:(?:{_H}:){{7}}{_H}|(?:{_H}:){{1,6}}:(?:{_H}(?::{_H}){{0,5}})?|::(?:{_H}:){{0,6}}{_H})(?![\w:])"), " IPV6 "),
    (DOTTED, _host),
    (re.compile(r"\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,}\b"), " HEXID "),
    (re.compile(r"\b\d{6,}\b"), " NUMID "),
]


def mask(t):
    for p, r in PATTERNS: t = p.sub(r, t)
    return t


if __name__ == "__main__" and "--test" in sys.argv:
    for t in ["GET http://www.evil-site.com/index.php?x=1 from 10.1.2.3", "fe80::1ff:fe23:4567:890a and 2001:db8::1", "time 12:34:56",
              "jquery.min.js v1.2.3 mail.cup.com", "aa:bb:cc:dd:ee:ff id=deadbeef1234 n=1234567 port 8080"]:
        print(mask(t))
    sys.exit()


g = notebook_context(ait=True)
nb = json.load(open(ROOT / "src" / "soc_triage.ipynb", encoding="utf-8"))
exec("".join(nb["cells"][5]["source"]).split("rows = []")[0], g)      # imports, metrics, rule_prior, tfidf_lr (no runs)
tfidf_lr, metrics, SEEDS = g["tfidf_lr"], g["metrics"], g["SEEDS"]


def run(df, name):
    rows = []
    for seed in SEEDS:
        splits = {"random": next(StratifiedShuffleSplit(1, test_size=0.3, random_state=seed).split(df, df["y"])),
                  "unseen_rules": next(GroupShuffleSplit(1, test_size=0.3, random_state=seed).split(df, groups=df["rule_name"]))}
        for sname, (a, b) in splits.items():
            tr, te = df.iloc[a], df.iloc[b]
            if tr["y"].nunique() < 2 or te["y"].nunique() < 2: continue
            for col in ["t_traffic", "t_all", "m_traffic", "m_all"]:
                pred, s = tfidf_lr(tr, te, col)
                rows.append(dict(dataset=name, split=sname, feature=col.split("_")[1], masked=col.startswith("m_"), seed=seed,
                                 n_test=len(te), **metrics(te["y"].values, pred, s)))
        print(name, "seed", seed, "done", flush=True)
    return rows


# ---- SecAlertBench: rebuild traffic text with host/xff masked, then regex mask ----
sab = g["sab"].copy()
TRAFFIC, META, to_text = g["TRAFFIC"], g["META"], g["to_text"]
ms = sab.copy()
for c in ["host", "xff"]:
    ms[c] = np.where(sab[c].fillna("").astype(str).str.len() > 0, "HOSTNAME", "")
ms_traffic = to_text(ms, TRAFFIC).map(mask)
sab["m_traffic"] = ms_traffic
sab["m_all"] = sab["t_meta"] + "\n" + ms_traffic

# ---- AIT-ADS baseline sample (bl) as in the notebook, step 6 ----
bl = g["bl"].copy()
bl["rule_name"] = bl["name"]
bl["t_meta"] = bl["meta"].map(lambda m: json.dumps(m, ensure_ascii=False))
bl["t_traffic"] = bl["evidence"].map(lambda e: json.dumps(e, ensure_ascii=False))
bl["t_all"] = bl["t_meta"] + "\n" + bl["t_traffic"]
bl["m_traffic"] = bl["evidence"].map(lambda e: mask(json.dumps({k: ("HOSTNAME" if k == "host" else v) for k, v in e.items()}, ensure_ascii=False)))
bl["m_all"] = bl["t_meta"] + "\n" + bl["m_traffic"]

# how much was masked (token counts), for the report
cnt = {}
for name, df in [("sab", sab), ("ait", bl)]:
    txt = " ".join(df["m_traffic"])
    cnt[name] = {k: txt.count(k) for k in ["IPV4", "IPV6", "MACADDR", "HOSTNAME", "HEXID", "NUMID"]}
print("placeholders inserted:", cnt)

rows = run(sab, "sab") + run(bl, "ait")
per = pd.DataFrame(rows)
summ = per.groupby(["dataset", "split", "feature", "masked"])[["acc", "tpr", "fpr", "f1", "auc"]].agg(["mean", "std"])
summ.columns = [f"{a}_{b}" for a, b in summ.columns]
summ = summ.reset_index()
summ["n_seeds"] = per.groupby(["dataset", "split", "feature", "masked"]).size().values

# check the unmasked reproduction against the stored notebook summaries
stored = {}
for ds, f in [("sab", "sab_baselines_summary.csv"), ("ait", "ait_baselines_summary.csv")]:
    s = pd.read_csv(ROOT / "results" / f, header=[0, 1], index_col=[0, 1])
    for (split, model), r in s.iterrows():
        stored[(ds, split, model.replace("lr_", ""))] = r[("acc", "mean")], r[("auc", "mean")]
summ["stored_acc_mean"] = [stored.get((r.dataset, r.split, r.feature), (np.nan,))[0] if not r.masked else np.nan for r in summ.itertuples()]
summ["stored_auc_mean"] = [stored.get((r.dataset, r.split, r.feature), (np.nan, np.nan))[1] if not r.masked else np.nan for r in summ.itertuples()]
summ["repro_ok"] = [(abs(r.acc_mean - r.stored_acc_mean) <= 0.005) if not r.masked else np.nan for r in summ.itertuples()]
summ.round(4).to_csv(OUT / "baselines_masked.csv", index=False)
print(summ.round(3).to_string(index=False))

# ---- duplicate check (notebook cell 7) with class mix per part ----
norm = lambda df: (df["method"].astype(str) + " " + df["uri"].astype(str) + " " + df["parameter"].astype(str) + " " + df["req_body"].astype(str)).str.replace(r"\d+", "0", regex=True)
sab["req_key"] = norm(sab)
key_y = sab.groupby("req_key")["y"].agg(["mean", "size"])
rows = []
for seed in SEEDS:
    a, b = next(StratifiedShuffleSplit(1, test_size=0.3, random_state=seed).split(sab, sab["y"]))
    tr, te = sab.iloc[a], sab.iloc[b]
    seen = te["req_key"].isin(set(tr["req_key"])).values
    tr_y = tr.groupby("req_key")["y"].mean()
    pred, s = tfidf_lr(tr, te, "t_traffic")
    for part, m in {"seen_request": seen, "new_request": ~seen}.items():
        t = te[m]; mixed = t["req_key"].map(tr_y).between(0.001, 0.999) if part == "seen_request" else pd.Series(False, index=t.index)
        rows.append(dict(seed=seed, part=part, n=int(m.sum()), n_attack=int(t.y.sum()), n_benign=int((t.y == 0).sum()),
                         attack_share=t.y.mean(), n_rules=t.rule_name.nunique(),
                         share_key_mixed_label_in_train=float(mixed.mean()),
                         acc_on_mixed_key=float((pred[m][mixed.values] == t.y.values[mixed.values]).mean()) if mixed.any() else np.nan,
                         acc_on_pure_key=float((pred[m][~mixed.values] == t.y.values[~mixed.values]).mean()),
                         **metrics(t.y.values, pred[m], s[m])))
dup = pd.DataFrame(rows)
dup_s = dup.drop(columns="seed").groupby("part").mean().round(4).reset_index()
dup_s.to_csv(OUT / "duplicate_check_mix.csv", index=False)
print(dup_s.to_string(index=False))
