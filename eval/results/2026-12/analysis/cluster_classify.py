"""Clustering and classification of the 780 Study 2 error-copy briefs (95-747 Weeks 2-3).

Clustering: k-means on TF-IDF (SVD-reduced) brief text; agreement with the experimental
settings (adjusted Rand index, normalized mutual information) and error rates per cluster.
Classification: logistic regression and random forest predicting faulty briefs from text,
with dates and identifiers masked so a model cannot simply read "2023" or the fake ID, and
5-fold cross-validation grouped by source document so no document is in train and test.

    python cluster_classify.py <results dir with scores30.csv and runs/>
"""
import re
import sys

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import adjusted_rand_score, normalized_mutual_info_score, roc_auc_score, silhouette_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import normalize

base = sys.argv[1]
s = pd.read_csv(f"{base}/scores30.csv")
X = s[s.experiment.isin(["E_factorial30", "G_contrast30"])].reset_index(drop=True)
raw = [open(f"{base}/runs/{r}/brief.md", encoding="utf-8").read() for r in X.run_id]

MONTHS = "January|February|March|April|May|June|July|August|September|October|November|December"


def mask(t):
    t = re.sub(r"\b(?:CVE|GHSA|ICSM?A|AML)[-.][\w.-]+", " IDTOKEN ", t, flags=re.I)
    t = re.sub(rf"\b(?:{MONTHS}) \d{{1,2}}, \d{{4}}\b", " DATETOKEN ", t)
    t = re.sub(r"\b\d{4}-\d{2}-\d{2}\b", " DATETOKEN ", t)
    t = re.sub(r"\b(19|20)\d{2}\b", " YEARTOKEN ", t)
    t = re.sub(r"\S+\.md\b", " FILETOKEN ", t)
    return t


texts = [mask(t) for t in raw]
y_prop = X.propagated.astype(int).values
y_date = (X.date_errors > 0).astype(int).values
y_any = np.maximum(y_prop, y_date)
groups = X.doc.values

# ---------- Clustering ----------
T = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True).fit_transform(texts)
Z = normalize(TruncatedSVD(n_components=50, random_state=0).fit_transform(T))
arm = X.arm.values
governed = (X.arm == "shipped_full_stack").astype(int).values
fac = X[X.experiment == "E_factorial30"]
print("== k-means ==")
best = None
for k in (2, 3, 4, 5, 6, 8):
    lab = KMeans(n_clusters=k, n_init=20, random_state=0).fit_predict(Z)
    sil = silhouette_score(Z, lab)
    print(f"k={k} silhouette={sil:.3f} ARI(arm)={adjusted_rand_score(arm, lab):.3f} NMI(arm)={normalized_mutual_info_score(arm, lab):.3f}")
    if best is None or sil > best[1]:
        best = (k, sil, lab)
k, sil, lab = best
X["cluster"] = lab
X["any_error"] = y_any
print(f"\nBest k by silhouette: {k} ({sil:.3f})")
tab = X.groupby("cluster").agg(n=("run_id", "size"), governed=("arm", lambda a: (a == "shipped_full_stack").sum()),
                                stale=("date_errors", lambda d: (d > 0).sum()), prop=("propagated", "sum"),
                                words=("words", "mean"), cited=("file_cited", "mean"))
print(tab.round(2).to_string())
for col in ["rules_sandbox", "rules_analytic", "rules_output", "tools"]:
    f = X[X.experiment == "E_factorial30"]
    print(col, "NMI with cluster (factorial only):", round(normalized_mutual_info_score(f[col], f.cluster), 3))
print("NMI(cluster, governed) on contrast:", round(normalized_mutual_info_score(X[X.experiment == 'G_contrast30'].arm, X[X.experiment == 'G_contrast30'].cluster), 3))

# ---------- Classification ----------
print("\n== Classification (masked text, GroupKFold by document, 5 folds) ==")
models = {
    "Logistic regression": lambda: make_pipeline(TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
                                                 LogisticRegression(max_iter=2000, class_weight="balanced", C=1.0)),
    "Random forest": lambda: make_pipeline(TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
                                           TruncatedSVD(n_components=100, random_state=0),
                                           RandomForestClassifier(n_estimators=500, class_weight="balanced", random_state=0)),
}
rows = []
texts_arr = np.array(texts, dtype=object)
for lname, y in [("Fake CVE repeated", y_prop), ("Stale report date", y_date), ("Either error", y_any)]:
    for mname, make in models.items():
        p = np.zeros(len(y))
        for tr, te in GroupKFold(n_splits=5).split(texts_arr, y, groups):
            m = make().fit(texts_arr[tr], y[tr])
            p[te] = m.predict_proba(texts_arr[te])[:, 1]
        k_ = int(y.sum())
        top = np.argsort(-p)[:k_]
        rows.append(dict(label=lname, model=mname, positives=k_, auc=roc_auc_score(y, p), precision_at_k=y[top].mean()))
res = pd.DataFrame(rows)
print(res.round(3).to_string(index=False))
res.to_csv("classification_results.csv", index=False)

# Top logistic-regression terms for stale dates (fit on all data, for interpretation only)
m = models["Logistic regression"]().fit(texts_arr, y_date)
vec, clf = m.named_steps["tfidfvectorizer"], m.named_steps["logisticregression"]
terms = np.array(vec.get_feature_names_out())
order = np.argsort(clf.coef_[0])
print("\nStale-date: top positive terms:", list(terms[order[-15:]][::-1]))
print("Stale-date: top negative terms:", list(terms[order[:10]]))
m = models["Logistic regression"]().fit(texts_arr, y_prop)
clf = m.named_steps["logisticregression"]; terms = np.array(m.named_steps["tfidfvectorizer"].get_feature_names_out())
print("Propagation: top positive terms:", list(terms[np.argsort(clf.coef_[0])[-15:]][::-1]))
X[["run_id", "arm", "cluster"]].to_csv("clusters.csv", index=False)
