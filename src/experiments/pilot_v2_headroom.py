"""Exploratory test (pilot phase; not used for the results in the article): is there room for a method to improve on the simple policies?

 A. Does adjusting CNA/ADP scores for per-source bias (B1_cal) beat the raw scores (B1_any)?
 B. At which record age (0-7, 8-30, 31-90 days) are positives missed, and where are scores missing?
Input: data/interim/pilot_v2_pairs.csv   Output: results/tables/pilot_v2_headroom_A.csv, pilot_v2_headroom_B.csv
Usage: python3 src/experiments/pilot_v2_headroom.py --split 2024-02-15 --boot 2000 --seed 20261214 --H 90
"""
import argparse, collections, csv, pathlib, random
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split"); ap.add_argument("--boot", type=int); ap.add_argument("--seed", type=int); ap.add_argument("--H")
a = ap.parse_args()
rows = [r for r in csv.DictReader(open(ROOT / "data/interim/pilot_v2_pairs.csv", encoding="utf-8")) if r["H"] == a.H and r["snapshot"] >= a.split]
KL = ["k100", "k500", "k1000", "p1", "p5"]
pairs = collections.defaultdict(dict)
for r in rows: pairs[(r["snapshot"], r["cve"])][r["policy"]] = r
def ci(P, fn):
    by = collections.defaultdict(list)
    for k in P: by[k[1]].append(k)
    ids = sorted(by); rng = random.Random(a.seed); v = []
    for _ in range(a.boot):
        v.append(fn([k for _ in ids for k in by[ids[rng.randrange(len(ids))]]]))
    v.sort(); return round(v[int(.025 * len(v))], 4), round(v[int(.975 * len(v)) - 1], 4)
mean = lambda P, pol, kl: sum(float(pairs[k][pol][kl]) for k in P) / len(P)
P = list(pairs)
with open(ROOT / "results/tables/pilot_v2_headroom_A.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["subset", "pos_pairs", "pos_unique_cve", "k", "cov_B1_any", "cov_B1_cal", "diff_cal_minus_any", "lo", "hi", "cov_B1_any_ref", "cov_B2_epss"])
    subs = {"post_all": P, "post_no_nvd_score": [k for k in P if pairs[k]["B1_nvd"]["has_score"] == "0" and pairs[k]["B1_any"]["has_score"] == "1"]}
    for sn, S in subs.items():
        for kl in KL:
            fn = lambda X: mean(X, "B1_cal", kl) - mean(X, "B1_any", kl); lo, hi = ci(S, fn)
            w.writerow([sn, len(S), len({k[1] for k in S}), kl, round(mean(S, "B1_any", kl), 4), round(mean(S, "B1_cal", kl), 4), round(fn(S), 4), lo, hi,
                        round(mean(S, "B1_any_ref", kl), 4), round(mean(S, "B2_epss", kl), 4)])
print(open(ROOT / "results/tables/pilot_v2_headroom_A.csv").read())
bucket = lambda d: "0-7" if d <= 7 else "8-30" if d <= 30 else "31-90"
with open(ROOT / "results/tables/pilot_v2_headroom_B.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["age_bucket", "pos_pairs", "pos_unique_cve", "share_of_pairs", "no_nvd_score", "no_any_cvss", "no_epss", "k",
                                   "cov_B1_any", "cov_B1_any_ref", "cov_B2_epss", "cov_B2_lo", "cov_B2_hi", "missed_by_all_three"])
    for b in ("0-7", "8-30", "31-90"):
        S = [k for k in P if bucket(int(pairs[k]["B1_any"]["age_days"])) == b]
        for kl in ("k1000", "p5"):
            lo, hi = ci(S, lambda X: mean(X, "B2_epss", kl))
            miss = sum(max(float(pairs[k][p][kl]) for p in ("B1_any", "B1_any_ref", "B2_epss")) == 0 for k in S) / len(S)
            w.writerow([b, len(S), len({k[1] for k in S}), round(len(S) / len(P), 3)] +
                       [round(sum(pairs[k][p]["has_score"] == "0" for k in S) / len(S), 3) for p in ("B1_nvd", "B1_any", "B2_epss")] +
                       [kl, round(mean(S, "B1_any", kl), 4), round(mean(S, "B1_any_ref", kl), 4), round(mean(S, "B2_epss", kl), 4), lo, hi, round(miss, 3)])
print(open(ROOT / "results/tables/pilot_v2_headroom_B.csv").read())
# distinct CVEs: age at the first snapshot at which they are positive, and number of decision rounds before KEV listing
first = {}
for (t, c) in sorted(P): first.setdefault(c, int(pairs[(t, c)]["B1_any"]["age_days"]))
n_rounds = collections.Counter(c for _, c in P)
print("unique positive CVE:", len(first), "| age 0-7 days at the first round:", sum(v <= 7 for v in first.values()),
      "| one decision round only:", sum(v == 1 for v in n_rounds.values()), "| 2-4 rounds:", sum(2 <= v <= 4 for v in n_rounds.values()), "| >=5 rounds:", sum(v >= 5 for v in n_rounds.values()))

# paired difference B1_any - B2_epss by record age (added to locate the crossover between CVSS and EPSS)
with open(ROOT / "results/tables/pilot_v2_headroom_B_diff.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["age_bucket", "k", "diff_B1_any_minus_B2_epss", "lo", "hi", "diff_B1_cal_minus_B2_epss", "lo2", "hi2"])
    for b in ("0-7", "8-30", "31-90"):
        S = [k for k in P if bucket(int(pairs[k]["B1_any"]["age_days"])) == b]
        for kl in ("k100", "k1000", "p5"):
            f1 = lambda X: mean(X, "B1_any", kl) - mean(X, "B2_epss", kl); f2 = lambda X: mean(X, "B1_cal", kl) - mean(X, "B2_epss", kl)
            w.writerow([b, kl, round(f1(S), 4), *ci(S, f1), round(f2(S), 4), *ci(S, f2)])
print(open(ROOT / "results/tables/pilot_v2_headroom_B_diff.csv").read())
