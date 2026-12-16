"""Pilot 03 (pilot phase; not used for the results in the article): three checks on the reliability of the first pilot results.

 A. How hindsight scores differ from the scores visible before KEV listing, for positives against other CVEs.
 B. Regret with intervals from a cluster bootstrap over CVEs (a positive CVE is resampled with all its weeks),
    compared with the weekly block bootstrap of pilot_b1_b2.py.
 C. Consistency: difference in CVSS between the NVD and other sources, by source, and its size.
Output: results/tables/pilot_check_A_reference.csv, pilot_check_B_cluster_ci.csv, pilot_check_C_delta_by_source.csv

Usage: python3 src/experiments/pilot_checks.py --split 2024-02-15 --boot 2000 --seed 20261214
"""
import argparse, collections, csv, gzip, json, pathlib, random, re, datetime as dt

ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split"); ap.add_argument("--boot", type=int); ap.add_argument("--seed", type=int)
a = ap.parse_args(); SPLIT = dt.date.fromisoformat(a.split)
cfg = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
lst = lambda k: [int(x) for x in re.search(rf"^\s+{k}:\s*\[([^\]]+)\]", cfg, re.M).group(1).split(",")]
HS, KS = lst("horizon_H_days"), lst("budgets_k")
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
ref = {r["cve"]: r for r in csv.DictReader(open(ROOT / "data/interim/nvd_reference.csv", encoding="utf-8"))}
fl = lambda s: float(s) if s else None
T = lambda p: p / "results/tables"

snaps = []
for f in sorted((ROOT / "data/interim/nvd_states").glob("*.csv")):
    snaps.append((dt.date.fromisoformat(f.stem), list(csv.DictReader(open(f, encoding="utf-8")))))

# ---------- A ----------
last_seen = {}   # cve -> latest row in the panel (for positives: the latest before KEV listing)
for t, R in snaps:
    for r in R:
        c = r["cve"]
        if c in kev and kev[c] <= t: continue
        last_seen[c] = r
def cat(obs, rf):
    if obs is None and rf is None: return "none_both"
    if obs is None: return "added_later"
    if rf is None: return "removed_later"
    return "same" if obs == rf else ("ref_higher" if rf > obs else "ref_lower")
rowsA = []
for src, ok, rk in (("nvd", "nvd_cvss3", "nvd_cvss3"), ("any", None, None)):
    for grp in ("positive", "other"):
        cnt = collections.Counter()
        for c, r in last_seen.items():
            if (c in kev) != (grp == "positive"): continue
            q = ref.get(c, {})
            if src == "nvd": o, rf = fl(r["nvd_cvss3"]), fl(q.get("nvd_cvss3", ""))
            else:
                o = fl(r["nvd_cvss3"]) if r["nvd_cvss3"] else fl(r["other_cvss3"])
                rf = fl(q.get("nvd_cvss3", "")) if q.get("nvd_cvss3") else fl(q.get("other_cvss3", ""))
            cnt[cat(o, rf)] += 1
        n = sum(cnt.values())
        rowsA.append([src, grp, n] + [cnt[k] for k in ("same", "ref_higher", "ref_lower", "added_later", "removed_later", "none_both")]
                     + [round((cnt["ref_higher"]) / max(1, cnt["same"] + cnt["ref_higher"] + cnt["ref_lower"]), 3)])
with open(T(ROOT) / "pilot_check_A_reference.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["score_rule", "group", "n_cve", "same", "ref_higher", "ref_lower", "added_later", "removed_later", "none_both", "share_ref_higher_among_scored"]); w.writerows(rowsA)
print(open(T(ROOT) / "pilot_check_A_reference.csv").read())

# ---------- B ----------
POL = ["B1_nvd", "B1_any", "B1_nvd_ref", "B1_any_ref", "B2_epss"]
pairs = []   # (t, cve, H, {pol: {k: inclusion prob}})
for t, R0 in snaps:
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as g:
        epss = {}
        for l in g:
            if l.startswith("CVE-"):
                p = l.split(","); epss[p[0]] = float(p[1])
    R = [r for r in R0 if not (r["cve"] in kev and kev[r["cve"]] <= t)]
    sc = {p: {} for p in POL}
    for r in R:
        c = r["cve"]; q = ref.get(c, {})
        sc["B1_nvd"][c] = fl(r["nvd_cvss3"]); sc["B1_any"][c] = fl(r["nvd_cvss3"]) if r["nvd_cvss3"] else fl(r["other_cvss3"])
        sc["B1_nvd_ref"][c] = fl(q.get("nvd_cvss3", "")); sc["B1_any_ref"][c] = fl(q.get("nvd_cvss3", "")) if q.get("nvd_cvss3") else fl(q.get("other_cvss3", ""))
        sc["B2_epss"][c] = epss.get(c)
    info = {}
    for p in POL:
        cnt = collections.Counter(v for v in sc[p].values() if v is not None); above, cum = {}, 0
        for s in sorted(cnt, reverse=True): above[s] = cum; cum += cnt[s]
        info[p] = (cnt, above)
    for r in R:
        c = r["cve"]
        if c not in kev: continue
        for H in HS:
            if not (t < kev[c] <= t + dt.timedelta(days=H)): continue
            pr = {}
            for p in POL:
                s = sc[p][c]; cnt, above = info[p]
                pr[p] = {k: (0.0 if s is None else max(0.0, min(1.0, (k - above[s]) / cnt[s]))) for k in KS}
            pairs.append((t, c, H, pr))

def stat(P, pol, k, rf=None):
    if not P: return float("nan")
    x = sum(p[3][pol][k] for p in P) / len(P)
    return (sum(p[3][rf][k] for p in P) / len(P) - x) if rf else x
def cluster_ci(P, fn):
    by = collections.defaultdict(list)
    for p in P: by[p[1]].append(p)
    ids = sorted(by); rng = random.Random(a.seed); v = []
    for _ in range(a.boot):
        S = [x for _ in ids for x in by[ids[rng.randrange(len(ids))]]]
        v.append(fn(S))
    v.sort(); return round(v[int(.025 * len(v))], 4), round(v[int(.975 * len(v)) - 1], 4)
with open(T(ROOT) / "pilot_check_B_cluster_ci.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "H", "k", "policy", "pos_pairs", "pos_unique_cve", "coverage", "cov_lo", "cov_hi", "regret_vs_ref", "regret_lo", "regret_hi"])
    for pn in ("pre", "post"):
        for H in HS:
            P = [p for p in pairs if p[2] == H and ((p[0] < SPLIT) == (pn == "pre"))]
            for k in KS:
                for pol in ("B1_nvd", "B1_any", "B2_epss"):
                    lo, hi = cluster_ci(P, lambda S: stat(S, pol, k))
                    row = [pn, H, k, pol, len(P), len({p[1] for p in P}), round(stat(P, pol, k), 4), lo, hi]
                    if pol != "B2_epss":
                        rlo, rhi = cluster_ci(P, lambda S: stat(S, pol, k, pol + "_ref")); row += [round(stat(P, pol, k, pol + "_ref"), 4), rlo, rhi]
                    else: row += ["", "", ""]
                    w.writerow(row)
for r in csv.DictReader(open(T(ROOT) / "pilot_check_B_cluster_ci.csv")):
    if r["H"] == "90" and r["k"] in ("100", "500", "1000"): print(*r.values(), sep=",")

# ---------- C ----------
t0, R = snaps[14]   # a snapshot before the degradation
by = collections.defaultdict(list)
for r in R:
    if r["nvd_cvss3"] and r["other_cvss3"]: by[r["other_cvss3_source"]].append(float(r["other_cvss3"]) - float(r["nvd_cvss3"]))
allv = [d for v in by.values() for d in v]
with open(T(ROOT) / "pilot_check_C_delta_by_source.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["snapshot", "other_source", "n", "share_differs", "share_abs_diff_ge_1", "share_other_higher", "share_other_lower", "mean_diff_other_minus_nvd"])
    for s, v in [("ALL", allv)] + sorted(by.items(), key=lambda x: -len(x[1]))[:12]:
        w.writerow([t0, s, len(v), round(sum(d != 0 for d in v) / len(v), 3), round(sum(abs(d) >= 1 for d in v) / len(v), 3),
                    round(sum(d > 0 for d in v) / len(v), 3), round(sum(d < 0 for d in v) / len(v), 3), round(sum(v) / len(v), 3)])
print(open(T(ROOT) / "pilot_check_C_delta_by_source.csv").read())
ex = [r for r in R if r["nvd_cvss3"] and r["other_cvss3"] and r["nvd_cvss3"] != r["other_cvss3"]]
random.Random(a.seed).shuffle(ex)
for r in ex[:6]: print(r["cve"], "nvd", r["nvd_cvss3"], "other", r["other_cvss3"], r["other_cvss3_source"])
