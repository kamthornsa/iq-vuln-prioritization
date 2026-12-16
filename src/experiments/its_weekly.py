"""Exploratory interrupted time series (analysis plan, section 3).

Weekly gap in coverage between the fallback and the single-source CVSS policy,
regressed on weekly NVD completeness. Specification fixed before the first run:
  primary: d_t = a + b * c_nvd_t, WLS with weights = positives in week t,
           Newey-West (Bartlett) standard errors, lag 13 weeks (H = W = 90 days overlap).
Outside the Holm family; CISA KEV, H = 90. Reads only result tables of the final run.
Usage: python src/experiments/its_weekly.py
"""
from pathlib import Path
import numpy as np, pandas as pd
from math import erf, sqrt

ROOT = Path(__file__).resolve().parents[2]
T = ROOT / "results" / "tables"
SPLIT = pd.Timestamp("2024-02-15")

def load(budget):
    tb = pd.read_csv(T / "tie_blocks_weekly.csv", parse_dates=["snapshot"])
    tb = tb[tb.budget == budget]
    w = tb.pivot(index="snapshot", columns="policy", values="capture_expected")
    pos = tb.groupby("snapshot").positives.first()
    wk = pd.read_csv(T / "pilot_v3_weekly.csv", parse_dates=["snapshot"]).set_index("snapshot")
    d = pd.DataFrame({"n": pos, "cap_nvd": w["B1_nvd"], "cap_any": w["B1_any"]}).join(wk[["c_nvd", "c_any", "source"]])
    d = d[d.n > 0].copy()
    d["cov_nvd"], d["cov_any"] = d.cap_nvd / d.n, d.cap_any / d.n
    d["gap"] = d.cov_any - d.cov_nvd
    d["post"] = (d.index >= SPLIT).astype(float)
    d["t"] = (d.index - d.index.min()).days / 7.0
    d["t_post"] = np.clip((d.index - SPLIT).days / 7.0, 0, None)
    return d

def wls_hac(y, X, w, lag):
    sw = np.sqrt(w); Xs, ys = X * sw[:, None], y * sw
    XtX_inv = np.linalg.inv(Xs.T @ Xs); b = XtX_inv @ Xs.T @ ys
    u = Xs * (ys - Xs @ b)[:, None]
    S = u.T @ u
    for l in range(1, lag + 1):
        G = u[l:].T @ u[:-l]; S += (1 - l / (lag + 1)) * (G + G.T)
    n, k = X.shape
    V = XtX_inv @ S @ XtX_inv * n / (n - k)
    return b, np.sqrt(np.diag(V))

def row(name, d, cols, lag=13, weighted=True, y="gap", report=None):
    X = np.column_stack([np.ones(len(d))] + [d[c].values for c in cols])
    w = d.n.values.astype(float) if weighted else np.ones(len(d))
    b, se = wls_hac(d[y].values, X, w, lag)
    out = []
    for i, c in enumerate(cols, start=1):
        if report and c not in report: continue
        z = b[i] / se[i]; p = 2 * (1 - 0.5 * (1 + erf(abs(z) / sqrt(2))))
        out.append(dict(spec=name, outcome=y, term=c, weeks=len(d), positives=int(d.n.sum()), hac_lag=lag,
                        coef=round(b[i], 4), se=round(se[i], 4), lo95=round(b[i] - 1.96 * se[i], 4),
                        hi95=round(b[i] + 1.96 * se[i], 4), p=round(p, 4)))
    return out

if __name__ == "__main__":
    d = load("p5"); rows = []
    chk = d.groupby("post")[["cap_nvd", "cap_any", "n"]].sum()
    print("pooled coverage check (pre=0, post=1):"); print((chk[["cap_nvd", "cap_any"]].div(chk.n, axis=0)).round(3), chk.n.to_dict())
    print("weeks with positives:", len(d), "of 184; c_nvd range", d.c_nvd.min(), d.c_nvd.max())
    rows += row("A primary: gap ~ c_nvd", d, ["c_nvd"])
    rows += row("B segmented: post + trend + post-trend", d, ["post", "t", "t_post"])
    rows += row("C: A + linear trend", d, ["c_nvd", "t"], report=["c_nvd"])
    rows += row("D: A, post-period weeks only", d[d.post == 1], ["c_nvd"])
    rows += row("E: A, mirror-only weeks", d[d.source == "mirror"], ["c_nvd"])
    rows += row("F: A, unweighted", d, ["c_nvd"], weighted=False)
    rows += row("G: A, HAC lag 4", d, ["c_nvd"], lag=4)
    rows += row("H: A, HAC lag 26", d, ["c_nvd"], lag=26)
    rows += row("I: A, budget 1%", load("p1"), ["c_nvd"])
    rows += row("J: single-source coverage ~ c_nvd", d, ["c_nvd"], y="cov_nvd")
    rows += row("K: fallback coverage ~ c_nvd", d, ["c_nvd"], y="cov_any")
    res = pd.DataFrame(rows); res.to_csv(T / "its_weekly.csv", index=False)
    d.reset_index().to_csv(T / "its_weekly_data.csv", index=False)
    pd.set_option("display.width", 250); print(res.drop(columns=["outcome"]).to_string(index=False))
