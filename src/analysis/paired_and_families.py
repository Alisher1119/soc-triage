"""(2) Paired bootstrap CIs for condition-vs-real-name differences, and Claude-vs-local differences on the 300 subset.
(6) Caught attacks withdrawn by attack family (from rule names) and by rule.

Input: runs/ only (read-only), via percache.py, which reproduces the paper tables exactly.
Outputs in results/analysis/:
  paired_condition_diffs.csv   per dataset/subset/model/mode/condition: change vs real name in TPR, FPR, J, accuracy, 95% CI
  claude_vs_local_withdrawal.csv  300 subset: withdrawal(local) - withdrawal(Claude), same alerts, 95% CI
  withdrawal_by_family.csv     reason mode: withdrawal per attack family, Wilson CI
  withdrawal_by_rule.csv       reason mode: per rule with >= 10 caught attacks
Bootstrap: 2000 resamples, stratified by class (attacks and benign resampled separately), percentile CI, seed 0.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).parent))
from percache import COND, RES, load, paired  # noqa: E402

OUT = RES / "analysis"; OUT.mkdir(parents=True, exist_ok=True)
B, RNG = 2000, np.random.default_rng(0)
DS = {"sab": "SecAlertBench", "ait": "AIT-ADS"}


def wilson(k, n, z=1.959964):
    if not n: return np.nan, np.nan
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, mid - half), min(1, mid + half)


def stats(y, f, s):
    """Rows = resamples. Returns dict of (condition - real) for TPR, FPR, J, accuracy."""
    a, b = (y == 1), (y == 0)
    tpr = lambda v: (v * a).sum(-1) / a.sum(-1)
    fpr = lambda v: (v * b).sum(-1) / b.sum(-1)
    acc = lambda v: (v == y).mean(-1)
    return {"d_tpr": tpr(s) - tpr(f), "d_fpr": fpr(s) - fpr(f),
            "d_J": (tpr(s) - fpr(s)) - (tpr(f) - fpr(f)), "d_acc": acc(s) - acc(f)}


def boot_idx(y):
    pos, neg = np.where(y == 1)[0], np.where(y == 0)[0]
    return np.concatenate([RNG.choice(pos, (B, len(pos))), RNG.choice(neg, (B, len(neg)))], axis=1)


# ---------------- (2a) condition vs real name, paired on the same alerts ----------------
rows, caches = [], {}
for ds in DS:
    c, _, _ = load(ds); caches[ds] = c
    for sub300 in (False, True):
        for (model, mode), _ in c.groupby(["model", "mode"]):
            for v, name in COND.items():
                if v == "full": continue
                p = paired(c, model, mode, v, sub300)
                if p is None or len(p) < 50: continue
                y, f, s = p.y.values, p.f.values, p.s.values
                if v not in c[(c.model == model) & (c["mode"] == mode)].variant.unique(): continue
                point = {k: float(x[0]) for k, x in stats(y[None], f[None], s[None]).items()}
                ix = boot_idx(y); bs = stats(y[ix], f[ix], s[ix])
                r = dict(dataset=DS[ds], subset="300" if sub300 else "all", model=model, mode=mode, condition=name, n=len(p))
                for k in point:
                    r[k] = point[k]; r[k + "_lo"], r[k + "_hi"] = np.percentile(bs[k], [2.5, 97.5])
                rows.append(r)
pc = pd.DataFrame(rows)
# keep the full-sample rows for main models, the 300 rows for everything (like the paper tables)
pc.round(4).to_csv(OUT / "paired_condition_diffs.csv", index=False)

# ---------------- (2b) Claude vs each local model, same 300 alerts ----------------
rows = []
for ds, c in caches.items():
    for v in ["swap_neutral", "traffic_only"]:
        cl = paired(c, "claude-sonnet-5-5", "reason", v, True)
        for model in sorted(set(c[c.in300].model) - {"claude-sonnet-5-5"}):
            lo = paired(c, model, "reason", v, True)
            if lo is None: continue
            j = cl.add_suffix("_c").join(lo.add_suffix("_l"), how="inner")
            caught = (j.y_c == 1) & (j.f_c == 1) & (j.f_l == 1)   # attacks both caught under the real name
            jj = j[caught]
            wc, wl = (jj.s_c == 0).values.astype(float), (jj.s_l == 0).values.astype(float)
            ix = RNG.integers(0, len(jj), (B, len(jj)))
            d = wl[ix].mean(1) - wc[ix].mean(1)
            rows.append(dict(dataset=DS[ds], condition=COND[v], local_model=model, n_attacks_caught_by_both=len(jj),
                             withdrawn_local=wl.mean(), withdrawn_claude=wc.mean(), diff=wl.mean() - wc.mean(),
                             diff_lo=np.percentile(d, 2.5), diff_hi=np.percentile(d, 97.5)))
pd.DataFrame(rows).round(4).to_csv(OUT / "claude_vs_local_withdrawal.csv", index=False)

# ---------------- (6) withdrawal by attack family and by rule ----------------
SAB_FAM = [("Path traversal / file read", ["穿越", "敏感文件", "读取", "文件读取"]),
           ("Scanning / probing", ["探测", "扫描", "Nmap", "nmap"]),
           ("Command / code execution", ["命令执行", "命令注入", "代码执行", "Shellshock", "远程执行", "RCE"]),
           ("SQL injection / XSS", ["SQL", "XSS", "跨站"]),
           ("Auth / weak password / unauthorised", ["弱口令", "未授权", "认证绕过", "权限绕过", "登录"]),
           ("File upload", ["上传"]),
           ("Other known-vulnerability exploit", ["CVE", "漏洞"])]
AIT_FAM = [("Network scan (Nmap UA)", ["Nmap"]),
           ("DNS to .biz (exfiltration)", ["DNS Query"]),
           ("TLS/SMTP/HTTP protocol anomaly", ["SURICATA TLS", "SURICATA SMTP", "SURICATA HTTP"]),
           ("Login / sudo / UID change", ["PAM", "sudo", "UID"]),
           ("Web probing / attack (Wazuh)", ["Web server", "web server", "Apache", "Suspicious URL", "web attack", "CMS"])]


def family(name, fams):
    for f, keys in fams:
        if any(k in str(name) for k in keys): return f
    return "Other"


fam_rows, rule_rows = [], []
for ds, c in caches.items():
    fams = SAB_FAM if ds == "sab" else AIT_FAM
    rn = c.drop_duplicates("idx").set_index("idx")
    for sub300 in (False, True):
        for model in sorted(c.model.unique()):
            for v in ["swap_neutral", "traffic_only", "swap_wrong"]:
                p = paired(c, model, "reason", v, sub300)
                if p is None: continue
                if not sub300 and len(p) < 900: continue          # larger models only have the 300 subset
                p = p[(p.y == 1) & (p.f == 1)].copy()
                p["rule"] = rn.rule_name.reindex(p.index).values
                p["family"] = p.rule.map(lambda r: family(r, fams))
                if ds == "ait": p["source"] = rn.source.reindex(p.index).values
                for fam, g in p.groupby("family"):
                    k, n = int((g.s == 0).sum()), len(g); lo, hi = wilson(k, n)
                    fam_rows.append(dict(dataset=DS[ds], subset="300" if sub300 else "all", model=model, condition=COND[v], family=fam,
                                         n_caught=n, withdrawn=k / n, lo=lo, hi=hi))
                if not sub300 or model == "claude-sonnet-5-5":
                    for rule, g in p.groupby("rule"):
                        if len(g) < 10: continue
                        k, n = int((g.s == 0).sum()), len(g); lo, hi = wilson(k, n)
                        rule_rows.append(dict(dataset=DS[ds], subset="300" if sub300 else "all", model=model, condition=COND[v],
                                              family=family(rule, fams), rule=rule, n_caught=n, withdrawn=k / n, lo=lo, hi=hi))
fam = pd.DataFrame(fam_rows); fam.round(4).to_csv(OUT / "withdrawal_by_family.csv", index=False, encoding="utf-8-sig")
pd.DataFrame(rule_rows).round(4).to_csv(OUT / "withdrawal_by_rule.csv", index=False, encoding="utf-8-sig")
print("done:", len(pc), "paired rows,", len(fam), "family rows,", len(rule_rows), "rule rows")
