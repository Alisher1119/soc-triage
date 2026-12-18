"""GUIDE (Microsoft, CDLA-Permissive-2.0): how much of the SOC analysts' verdict is predicted by the detector's identity
alone, compared with the alert's evidence?

Unit: alert (1.27M in GUIDE_Train). Label: IncidentGrade (TruePositive / BenignPositive / FalsePositive), given per incident.
Feature sets (LightGBM, multiclass):
  detector  = DetectorId and AlertTitle (out-of-fold target encoding fitted on training orgs), Category
  evidence  = per-alert counts of evidence entity types and roles, product verdicts on the evidence (LastVerdict),
              SuspicionLevel, threat family present, number of evidence rows, OS family
  both      = detector + evidence
ActionGrouped / ActionGranular (remediation taken) are left out: they are partly a consequence of the verdict.
Split: organisations held out (GroupShuffleSplit by OrgId, 70/30, 3 seeds), so a detector's history must transfer across orgs.
Also: entropy of the verdict with and without knowing the detector, and detector purity.
Output: results/analysis/guide_detector_prior.csv, results/analysis/guide_detector_purity.csv
"""
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[2]
SRC, OUT = ROOT / "data" / "guide" / "GUIDE_Train.csv", ROOT / "results" / "analysis"
t0 = time.time()
cols = ["OrgId", "IncidentId", "AlertId", "DetectorId", "AlertTitle", "Category", "IncidentGrade",
        "EntityType", "EvidenceRole", "LastVerdict", "SuspicionLevel", "ThreatFamily", "OSFamily"]
d = pd.read_csv(SRC, usecols=cols, dtype=str)
d = d[d.IncidentGrade.notna()]
print("rows", len(d), round(time.time() - t0), "s", flush=True)

# --- one row per alert ------------------------------------------------------------------------
first = d.drop_duplicates("AlertId").set_index("AlertId")[["OrgId", "IncidentId", "DetectorId", "AlertTitle", "Category", "IncidentGrade"]]
ev = [pd.crosstab(d.AlertId, d[c].fillna("na")).add_prefix(f"{c}=") for c in ["EntityType", "EvidenceRole", "LastVerdict", "SuspicionLevel", "OSFamily"]]
evid = pd.concat(ev, axis=1)
evid["n_evidence"] = d.groupby("AlertId").size()
evid["threat_family_rows"] = d.ThreatFamily.notna().groupby(d.AlertId).sum()
A = first.join(evid).reset_index()
GR = {"TruePositive": 0, "BenignPositive": 1, "FalsePositive": 2}
A["y"] = A.IncidentGrade.map(GR)
EVID = list(evid.columns)
print("alerts", len(A), "evidence features", len(EVID), round(time.time() - t0), "s", flush=True)


# --- descriptive: how much does the detector settle the verdict? -------------------------------
def H(p):
    p = p[p > 0]; return float(-(p * np.log2(p)).sum())


h_y = H(A.y.value_counts(normalize=True).values)
pur = A.groupby("DetectorId").y.agg(n="size", purity=lambda s: s.value_counts(normalize=True).iloc[0],
                                    h=lambda s: H(s.value_counts(normalize=True).values))
h_y_det = float((pur.n * pur.h).sum() / pur.n.sum())
share_pure90 = float(pur.n[pur.purity >= 0.9].sum() / pur.n.sum())
pur.sort_values("n", ascending=False).head(200).round(4).to_csv(OUT / "guide_detector_purity.csv")
print(f"H(verdict)={h_y:.3f} bits, H(verdict|detector)={h_y_det:.3f} bits; alerts from detectors with >=90% one verdict: {share_pure90:.3f}", flush=True)


def target_encode(tr, te, col, k=20):
    """Smoothed per-class rate of col, fitted on tr only (5-fold out-of-fold inside tr)."""
    prior = np.bincount(tr.y, minlength=3) / len(tr)
    def fit(src):
        g = pd.crosstab(src[col], src.y).reindex(columns=[0, 1, 2], fill_value=0)
        n = g.sum(1).values[:, None]
        return pd.DataFrame((g.values + k * prior) / (n + k), index=g.index, columns=[f"{col}_p{c}" for c in range(3)])
    out_tr = pd.DataFrame(index=tr.index, columns=[f"{col}_p{c}" for c in range(3)], dtype=float)
    folds = np.random.default_rng(0).integers(0, 5, len(tr))
    for f in range(5):
        enc = fit(tr[folds != f]); m = tr[folds == f]
        out_tr.loc[m.index] = enc.reindex(m[col]).fillna(dict(zip(enc.columns, prior))).values
    enc = fit(tr)
    out_te = pd.DataFrame(enc.reindex(te[col]).fillna(dict(zip(enc.columns, prior))).values, index=te.index, columns=enc.columns)
    return out_tr, out_te


rows = []
for seed in range(3):
    tri, tei = next(GroupShuffleSplit(1, test_size=0.3, random_state=seed).split(A, groups=A.OrgId))
    tr, te = A.iloc[tri], A.iloc[tei]
    seen = te.DetectorId.isin(set(tr.DetectorId)).mean()
    enc_tr, enc_te = zip(*[target_encode(tr, te, c) for c in ["DetectorId", "AlertTitle"]])
    Dtr = pd.concat(list(enc_tr) + [tr.Category.astype("category").cat.codes.rename("cat")], axis=1).astype(float)
    cats = pd.Categorical(te.Category, categories=tr.Category.astype("category").cat.categories).codes
    Dte = pd.concat(list(enc_te) + [pd.Series(cats, index=te.index, name="cat")], axis=1).astype(float)
    sets = {"detector": (Dtr, Dte), "evidence": (tr[EVID].astype(float), te[EVID].astype(float)),
            "both": (pd.concat([Dtr, tr[EVID].astype(float)], axis=1), pd.concat([Dte, te[EVID].astype(float)], axis=1))}
    for name, (Xtr, Xte) in sets.items():
        m = lgb.LGBMClassifier(n_estimators=300, learning_rate=0.1, num_leaves=63, subsample=0.8, subsample_freq=1,
                               colsample_bytree=0.8, random_state=seed, verbose=-1)
        m.fit(Xtr, tr.y); p = m.predict_proba(Xte); pred = p.argmax(1)
        rows.append(dict(seed=seed, features=name, n_train=len(tr), n_test=len(te), test_orgs=te.OrgId.nunique(),
                         test_detector_seen_in_train=round(seen, 4), acc=accuracy_score(te.y, pred),
                         macro_f1=f1_score(te.y, pred, average="macro"), auc_tp=roc_auc_score(te.y == 0, p[:, 0])))
        print(rows[-1], round(time.time() - t0), "s", flush=True)

res = pd.DataFrame(rows)
res["H_verdict_bits"], res["H_verdict_given_detector_bits"], res["share_alerts_detector_purity_ge_0.9"] = h_y, h_y_det, share_pure90
res.round(4).to_csv(OUT / "guide_detector_prior.csv", index=False)
print(res.groupby("features")[["acc", "macro_f1", "auc_tp"]].agg(["mean", "min", "max"]).round(3).to_string())
