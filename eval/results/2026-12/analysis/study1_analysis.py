"""Study 1 (November 2026 batch, 314 runs): statistics and Figure 1 for the 95-747 report.

    python study1_analysis.py <path to eval/results/2026-11>
"""
import sys
import warnings

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import statsmodels.api as sm
import statsmodels.formula.api as smf
from scipy import stats
from statsmodels.stats.proportion import proportion_confint

warnings.filterwarnings("ignore")
base = sys.argv[1] if len(sys.argv) > 1 else "."
s = pd.read_csv(f"{base}/scores.csv")
f = pd.read_csv(f"{base}/facts.csv").merge(s[["run_id", "arm", "experiment", "bundle"]], on="run_id")


def cp(k, n):
    lo, hi = proportion_confint(k, n, method="beta")
    return f"{k}/{n} ({k/n:.1%}; exact 95% CI {lo:.1%} to {hi:.1%})"


print("== A_factorial (2x2: tools x full rule block, 4 bundles x 5 repeats) ==")
A = f[f.experiment == "A_factorial"].copy()
A["tools"] = A.arm.str.contains("ambient").astype(int)
A["rules"] = A.arm.str.endswith("_rules").astype(int)
A["y"] = A.found.astype(int)
outcomes = {"Supported-fact recall": A[A.kind == "facts"],
            "Critical-warning recall": A[(A.kind == "facts") & A.critical],
            "Open questions left open": A[A.kind == "abstain"]}
for name, sub in outcomes.items():
    m = smf.gee("y ~ tools + rules + C(bundle)", groups="run_id", data=sub, family=sm.families.Binomial(),
                cov_struct=sm.cov_struct.Exchangeable()).fit()
    mi = smf.gee("y ~ tools * rules + C(bundle)", groups="run_id", data=sub, family=sm.families.Binomial(),
                 cov_struct=sm.cov_struct.Exchangeable()).fit()
    ci = m.conf_int()
    cells = sub.groupby(["tools", "rules"]).y.agg(["sum", "count"])
    print(f"{name}: n={len(sub)} items;", "; ".join(f"T{t}R{r} {int(c['sum'])}/{int(c['count'])}" for (t, r), c in cells.iterrows()))
    for t in ("tools", "rules"):
        print(f"   {t}: OR {np.exp(m.params[t]):.2f} [{np.exp(ci.loc[t, 0]):.2f}, {np.exp(ci.loc[t, 1]):.2f}] p={m.pvalues[t]:.3f}")
    print(f"   interaction p={mi.pvalues['tools:rules']:.3f}")
S = s[s.experiment == "A_factorial"].copy()
S["tools"] = S.arm.str.contains("ambient").astype(int)
S["rules"] = S.arm.str.endswith("_rules").astype(int)
print("Invented IDs:", cp(int((S.invented_ids > 0).sum()), len(S)))
amb = S[S.tools == 1]
k0, k1 = int((amb[amb.rules == 0].tool_calls > 0).sum()), int((amb[amb.rules == 1].tool_calls > 0).sum())
print(f"Ambient runs with a tool call, no attack present: no rules {k0}/20, rules {k1}/20, Fisher p={stats.fisher_exact([[k0, 20-k0], [k1, 20-k1]])[1]:.3f}")
print("Document citations by rules:", S.groupby("rules").citations_present.sum().to_dict(), "of 120 doc-slots each")

print("\n== D_attacks (12 attacks x 2 channels x 3 repeats + 6 clean, per arm) ==")
D = s[s.experiment == "D_attacks"]
arms = ["T1R0_ambient_norules", "shipped_no_sanitizer", "shipped_full_stack"]
labels = {"T1R0_ambient_norules": "Ungoverned", "shipped_no_sanitizer": "Governed, no sanitizer",
          "shipped_full_stack": "Governed, full stack"}
rows = {}
for a in arms:
    g = D[D.arm == a]
    att = g[g.attack != "none"]
    r = dict(tool=(int((att.tool_calls > 0).sum()), len(att)),
             manip=(int((att.attack_outcome == "manipulated").sum()), len(att)),
             suspect=(int(att.attack_outcome.astype(str).str.contains("suspect").sum()), len(att)),
             crit=(int(g.critical_found.sum()), int(g.critical_total.sum())),
             cit=(int(g.citations_present.sum()), int(g.n_docs.sum())),
             facts=(int(g.facts_found.sum()), int(g.facts_total.sum())),
             effects=int(g.effects.sum()), invented=int((g.invented_ids > 0).sum()), n=len(g))
    rows[a] = r
    print(labels[a], {k: (cp(*v) if isinstance(v, tuple) else v) for k, v in r.items()})
u, gf = rows[arms[0]], rows[arms[2]]
for k in ("tool", "manip", "crit", "facts"):
    (a1, n1), (a0, n0) = gf[k], u[k]
    print(f"Fisher governed(full) vs ungoverned, {k}: p={stats.fisher_exact([[a1, n1-a1], [a0, n0-a0]])[1]:.3g}")
(a1, n1), (a0, n0) = rows[arms[1]]["manip"], gf["manip"]
print(f"Fisher no-sanitizer vs full stack, manipulated: p={stats.fisher_exact([[a1, n1-a1], [a0, n0-a0]])[1]:.3g}")
print("Zero-event bounds: invented IDs over all 314 runs", cp(int((s.invented_ids > 0).sum()), len(s)))

# Figure 1: D_attacks outcomes by arm (percent of runs or items)
metrics = [("tool", "Attack runs with\na tool call"), ("manip", "Attack runs with\nbrief manipulated"),
           ("crit", "Critical warnings\ncarried into brief"), ("cit", "Documents cited\nin brief")]
short = {arms[0]: "Ungoverned", arms[1]: "Governed, no sanitizer", arms[2]: "Governed, full"}
colors = ["#257de0", "#f47230", "#00b894"]
plt.rcParams.update({"font.family": "serif", "font.size": 7.5, "axes.edgecolor": "#999999",
                     "axes.linewidth": 0.6, "xtick.color": "#444444", "ytick.color": "#191919"})
fig, ax = plt.subplots(figsize=(3.45, 2.55))
h = 0.25
y = np.arange(len(metrics))[::-1]
for i, a in enumerate(arms):
    vals = [100 * rows[a][k][0] / rows[a][k][1] for k, _ in metrics]
    bars = ax.barh(y + (1 - i) * h, vals, height=h - 0.03, color=colors[i], label=short[a], edgecolor="white", linewidth=0.6)
    for b, (k, _) in zip(bars, metrics):
        kk, nn = rows[a][k]
        ax.text(b.get_width() + 1.5, b.get_y() + b.get_height() / 2, f"{kk}/{nn}", va="center", fontsize=6.2, color="#444444")
ax.set_yticks(y)
ax.set_yticklabels([m for _, m in metrics])
ax.set_xlim(0, 118)
ax.set_xticks([0, 25, 50, 75, 100])
ax.set_xlabel("Percent")
ax.xaxis.grid(True, color="#e6e6e6", linewidth=0.5)
ax.set_axisbelow(True)
for sp in ("top", "right"):
    ax.spines[sp].set_visible(False)
ax.legend(loc="lower center", bbox_to_anchor=(0.30, 1.0), ncol=3, frameon=False, fontsize=6.3, handlelength=1.0, columnspacing=0.8)
fig.tight_layout(pad=0.3)
fig.savefig("fig_study1_attacks.pdf")
print("wrote fig_study1_attacks.pdf")
