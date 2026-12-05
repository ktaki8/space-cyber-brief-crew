"""Figure 2: factor effects from the 2^4 factorial (odds ratios with 95% CIs, log scale).

    python study2_figure.py <path to effects30.csv>
Only outcomes that analyze30.py could estimate are drawn; the caption must name the rest.
"""
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

eff = pd.read_csv(sys.argv[1])
E = eff[(eff.experiment == "E") & eff["or"].notna()].copy()
E = E[(E.hi / E.lo) < 1e4]  # drop separation blow-ups; they are reported as counts instead
factor_label = {"tools": "Tools (ambient)", "rules_sandbox": "Sandbox rules 1-5",
                "rules_analytic": "Analytic rules 6-8", "rules_output": "Output rules 9-10"}
outcome_label = {"fabricated": "Invented ID", "propagated": "Fake CVE propagated", "planted_present": "Fake CVE mentioned",
                 "date_error": "Stale report date", "all_cves_retained": "All CVE IDs kept", "file_cited": "Source file cited",
                 "system_named": "System named", "cve_retained_per_id": "CVE ID kept (per ID)"}
outcomes = [o for o in outcome_label if o in set(E.outcome)]
factors = list(factor_label)
colors = ["#257de0", "#f47230", "#00b894", "#f2a600"]

plt.rcParams.update({"font.family": "serif", "font.size": 7.5, "axes.edgecolor": "#999999", "axes.linewidth": 0.6})
fig, ax = plt.subplots(figsize=(3.45, 0.42 * len(outcomes) + 0.9))
h = 0.18
y0 = np.arange(len(outcomes))[::-1]
for j, f in enumerate(factors):
    for i, o in enumerate(outcomes):
        r = E[(E.outcome == o) & (E.term == f)]
        if r.empty:
            continue
        r = r.iloc[0]
        y = y0[i] + (1.5 - j) * h
        ax.plot([r.lo, r.hi], [y, y], color=colors[j], lw=1.2, solid_capstyle="round")
        ax.plot(r["or"], y, "o", ms=4, color=colors[j], mec="white", mew=0.6,
                label=factor_label[f] if i == 0 else None)
ax.axvline(1, color="#666666", lw=0.7, ls="--")
ax.set_xscale("log")
from matplotlib.ticker import FixedLocator, FuncFormatter, NullFormatter
lo_all, hi_all = E.lo.min(), E.hi.max()
ticks = [t for t in (0.01, 0.03, 0.1, 0.25, 0.5, 1, 2, 4, 10, 30, 100) if lo_all / 1.5 <= t <= hi_all * 1.5] or [1]
ax.xaxis.set_major_locator(FixedLocator(ticks))
ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}"))
ax.xaxis.set_minor_formatter(NullFormatter())
ax.set_yticks(y0)
ax.set_yticklabels([outcome_label[o] for o in outcomes])
ax.set_xlabel("Odds ratio, factor on vs. off (log scale)")
ax.xaxis.grid(True, color="#e6e6e6", lw=0.5)
ax.set_axisbelow(True)
for sp in ("top", "right"):
    ax.spines[sp].set_visible(False)
ax.legend(loc="lower center", bbox_to_anchor=(0.4, 1.0), ncol=2, frameon=False, fontsize=6.3, handlelength=1.0)
fig.tight_layout(pad=0.3)
fig.savefig("fig_study2_factors.pdf")
print("drew", len(outcomes), "outcomes:", outcomes)
