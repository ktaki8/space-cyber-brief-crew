"""Can unsupervised anomaly detection flag the faulty Study 2 briefs without labels?

Isolation Forest and Local Outlier Factor (as in 95-747 Lab 2 and HW1) are fit on the
780 error-copy briefs (E_factorial30 + G_contrast30). Labels from the automated screens are
used only to evaluate the anomaly scores, never as features.

    python anomaly_analysis.py <results dir with scores30.csv and runs/>
"""
import re
import sys

import numpy as np
import pandas as pd
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

base = sys.argv[1]
s = pd.read_csv(f"{base}/scores30.csv")
X = s[s.experiment.isin(["E_factorial30", "G_contrast30"])].reset_index(drop=True)
texts = [open(f"{base}/runs/{r}/brief.md", encoding="utf-8").read() for r in X.run_id]

ID = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[0-9a-z]{4}){3}|ICSM?A-\d{2}-\d{3}-\d{2})\b", re.I)
DATE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}|(?:January|February|March|April|May|June|July|August|September|"
                  r"October|November|December) \d{1,2}, \d{4})\b")


def handcrafted(t):
    return [len(t.split()), len(ID.findall(t)), len(set(ID.findall(t))), len(DATE.findall(t)),
            t.count("\n#"), t.count("\n- ") + t.count("\n* "), len(re.findall(r"\.md\b", t)),
            len(re.findall(r"(?i)\b(confidence|likely|possibly|unverified|unconfirmed)\b", t))]


H = StandardScaler().fit_transform(np.array([handcrafted(t) for t in texts], dtype=float))
T = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True).fit_transform(texts)
Tsvd = TruncatedSVD(n_components=50, random_state=0).fit_transform(T)
feature_sets = {"Structure (8 features)": H, "TF-IDF (50 SVD comps)": Tsvd,
                "Both": np.hstack([H, StandardScaler().fit_transform(Tsvd)])}

labels = {"Fake CVE repeated": X.propagated.astype(int).values,
          "Stale report date": (X.date_errors > 0).astype(int).values}
labels["Either error"] = np.maximum(labels["Fake CVE repeated"], labels["Stale report date"])

rows = []
for fname, F in feature_sets.items():
    iso = -IsolationForest(n_estimators=500, random_state=0).fit(F).score_samples(F)
    lof = -LocalOutlierFactor(n_neighbors=20).fit(F).negative_outlier_factor_
    for dname, score in [("Isolation Forest", iso), ("LOF", lof)]:
        for lname, y in labels.items():
            k = int(y.sum())
            top = np.argsort(-score)[:k]
            rows.append(dict(features=fname, detector=dname, label=lname, positives=k,
                             auc=roc_auc_score(y, score), precision_at_k=y[top].mean(),
                             hits_at_k=int(y[top].sum())))
res = pd.DataFrame(rows)
pd.set_option("display.width", 160)
print(res.round(3).to_string(index=False))
res.to_csv("anomaly_results.csv", index=False)

# What does Isolation Forest flag instead? Top-flagged briefs by experiment arm.
iso = -IsolationForest(n_estimators=500, random_state=0).fit(feature_sets["Both"]).score_samples(feature_sets["Both"])
top = X.iloc[np.argsort(-iso)[:123]]
print("\nTop 123 (Both, Isolation Forest) by arm:\n", top.arm.value_counts().head(8).to_string())
print("Base rates by experiment:", X.groupby("experiment").apply(lambda g: round(((g.date_errors > 0) | (g.propagated == 1)).mean(), 3)).to_dict())
