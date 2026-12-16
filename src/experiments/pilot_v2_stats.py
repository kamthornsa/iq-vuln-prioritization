"""Pilot version 2, step B (pilot phase; not used for the results in the article): coverage, regret and differences between policies, with intervals from a cluster bootstrap over CVEs.

Input:   data/interim/pilot_v2_pairs.csv (from pilot_v2_build.py)
Periods: pre (< split), y2024 (split to end of 2024), y2025, y2026, post (everything from the split)
Output:  results/tables/pilot_v2_policies.csv
Usage:   python3 src/experiments/pilot_v2_stats.py --split 2024-02-15 --boot 2000 --seed 20261214
"""
import argparse, collections, csv, pathlib, random
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split"); ap.add_argument("--boot", type=int); ap.add_argument("--seed", type=int); a = ap.parse_args()
rows = list(csv.DictReader(open(ROOT / "data/interim/pilot_v2_pairs.csv", encoding="utf-8")))
KL = [c for c in rows[0] if c[0] in "kp" and c[1:].replace(".", "").isdigit()]
pairs = collections.defaultdict(dict)   # (t, cve, H) -> {policy: row}
for r in rows: pairs[(r["snapshot"], r["cve"], r["H"])][r["policy"]] = r
def period(t):
    if t < a.split: return "pre"
    return "y" + t[:4]
def ci(P, fn):
    by = collections.defaultdict(list)
    for key in P: by[key[1]].append(key)
    ids = sorted(by); rng = random.Random(a.seed); v = []
    for _ in range(a.boot):
        S = [k for _ in ids for k in by[ids[rng.randrange(len(ids))]]]
        v.append(fn(S))
    v.sort(); return round(v[int(.025 * len(v))], 4), round(v[int(.975 * len(v)) - 1], 4)
mean = lambda P, pol, kl: sum(float(pairs[k][pol][kl]) for k in P) / len(P)
out = ROOT / "results/tables/pilot_v2_policies.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["period", "H", "k", "pos_pairs", "pos_unique_cve", "measure", "value", "lo", "hi", "pos_share_without_score"])
    for pn in ("pre", "y2024", "y2025", "y2026", "post"):
        for H in sorted({k[2] for k in pairs}, key=int):
            P = [k for k in pairs if k[2] == H and (period(k[0]) == pn or (pn == "post" and k[0] >= a.split))]
            if not P: continue
            nu = len({k[1] for k in P})
            for kl in KL:
                M = [("cov_B1_nvd", lambda S: mean(S, "B1_nvd", kl), "B1_nvd"), ("cov_B1_any", lambda S: mean(S, "B1_any", kl), "B1_any"),
                     ("cov_B2_epss", lambda S: mean(S, "B2_epss", kl), "B2_epss"),
                     ("regret_B1_nvd", lambda S: mean(S, "B1_nvd_ref", kl) - mean(S, "B1_nvd", kl), None),
                     ("regret_B1_any", lambda S: mean(S, "B1_any_ref", kl) - mean(S, "B1_any", kl), None),
                     ("diff_any_minus_nvd", lambda S: mean(S, "B1_any", kl) - mean(S, "B1_nvd", kl), None),
                     ("diff_epss_minus_any", lambda S: mean(S, "B2_epss", kl) - mean(S, "B1_any", kl), None)]
                for name, fn, pol in M:
                    lo, hi = ci(P, fn)
                    miss = round(sum(pairs[k][pol]["has_score"] == "0" for k in P) / len(P), 4) if pol else ""
                    w.writerow([pn, H, kl, len(P), nu, name, round(fn(P), 4), lo, hi, miss])
print("pairs", len(pairs), "k labels", KL)
