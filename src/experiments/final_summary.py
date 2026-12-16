"""Summary of the primary tests T1 to T7 from the bootstrap replicates written by run_final.py: estimate, 95% interval, p-value and Holm-adjusted p-value.

p-value: twice the share of replicates whose sign is opposite to the pre-specified direction, with one added to numerator and denominator so that it is never zero.
Output: results/tables/final_primary_tests.csv (primary outcome), plus rows for VulnCheck KEV for T1 to T3 (robustness check, outside the Holm family)
Usage:  python3 src/experiments/final_summary.py
"""
import csv, pathlib, re
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]; D = ROOT / "data/interim/final"
top = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[0]
g = lambda k: re.search(rf"^\s*{k}:\s*([^\s#]+)", top, re.M).group(1)
H, P, ALPHA = "H" + g("horizon_H_days"), "p" + g("budget_pct_primary"), float(g("alpha"))
Z = {n: np.load(D / f"{n}.npz") for n in ("preext_kev", "preext_vulncheck", "did_kev", "did_vulncheck", "robust", "sim") if (D / f"{n}.npz").exists()}
def one(f, key): return float(Z[f]["pt|" + key]), Z[f]["bs|" + key]
def diff(f, k1, k2): (p1, b1), (p2, b2) = one(f, k1), one(f, k2); return p1 - p2, b1 - b2
V3, V4 = "post_v2023.03.01", "post_v2025.03.14"
T = [("T1", "P2", "B1_any - B1_nvd in the post-period", +1, lambda lab="kev": one("preext_" + lab, f"{H}|{P}|diff_any_minus_nvd|post")),
     ("T2", "P2", "(B1_any - B1_nvd): post minus pre", +1, lambda lab="kev": one("preext_" + lab, f"{H}|{P}|diff_any_minus_nvd|post_minus_pre")),
     ("T3", "P2", "DiD of B1_nc (no CNA score vs CNA score)", -1, lambda lab="kev": one("did_" + lab, f"B1_nc|{P}|DiD")),
     ("T4", "P7", "effect of an NVD score on EPSS top-5% membership under model v2023.03.01 (exploited CVEs excluded)", +1, lambda: one("robust", f"excl_ever_exploited|{V3}|all")),
     ("T5", "P7", "T4 under model v2023.03.01 minus model v2025.03.14", +1, lambda: diff("robust", f"excl_ever_exploited|{V3}|all", f"excl_ever_exploited|{V4}|all")),
     ("T6", "P5", "regret of real missingness minus random missingness at the same rate (simulation over the whole period)", +1, lambda: one("sim", f"all|{P}|nvd_rand-nvd_real")),
     ("T7", "P1", "regret of missing NVD scores minus regret of values seen at decision time (simulation over the whole period)", +1, lambda: one("sim", f"all|{P}|val_real-nvd_real"))]
def stat(pt, bs, sign):
    bs = bs[~np.isnan(bs)]; lo, hi = np.percentile(bs, [2.5, 97.5]); opp = int((bs * sign <= 0).sum())
    return pt, lo, hi, min(1.0, 2 * (opp + 1) / (len(bs) + 1)), len(bs)
rows = []
for code, prop, what, sign, fn in T:
    try: rows.append([code, prop, what, "> 0" if sign > 0 else "< 0", *stat(*fn(), sign)])
    except KeyError as e: rows.append([code, prop, what, "> 0" if sign > 0 else "< 0", None, None, None, None, 0]); print("no result for", code, e)
ok = [r for r in rows if r[7] is not None]; m = len(rows); order = sorted(ok, key=lambda r: r[7]); run = 0.0
for i, r in enumerate(order): run = max(run, min(1.0, (m - i) * r[7])); r.append(run)      # Holm: always multiply by the number of tests in the family (7)
with open(ROOT / "results/tables/final_primary_tests.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["test", "proposition", "label", "what", "expected", "estimate", "ci_lo", "ci_hi", "p_boot", "p_holm", "pass_holm", "n_boot"])
    for r in rows:
        if r[4] is None: w.writerow([r[0], r[1], "primary", r[2], r[3]] + [""] * 7); continue
        w.writerow([r[0], r[1], "primary", r[2], r[3], round(r[4], 4), round(r[5], 4), round(r[6], 4), "%.4f" % r[7], "%.4f" % r[9], int(r[9] < ALPHA), r[8]])
        print(r[0], "%+.4f [%+.4f, %+.4f]  p=%.4f  holm=%.4f  %s" % (r[4], r[5], r[6], r[7], r[9], "pass" if r[9] < ALPHA else "fail"))
    for code, prop, what, sign, fn in T[:3]:
        if "preext_vulncheck" in Z and "did_vulncheck" in Z:
            pt, lo, hi, p, n = stat(*fn("vulncheck"), sign)
            w.writerow([code, prop, "vulncheck (robustness)", what, "> 0" if sign > 0 else "< 0", round(pt, 4), round(lo, 4), round(hi, 4), "%.4f" % p, "", "", n])
            print(code, "VulnCheck %+.4f [%+.4f, %+.4f]  p=%.4f" % (pt, lo, hi, p))
