"""Pilot step 3 (pilot phase; not used for the results in the article): coverage, efficiency and regret of B1 (CVSS) and B2 (EPSS).

  V_t      : CVEs published by the NVD in (t - W, t] and not yet in KEV at t
  y_v(t,H) : 1 if v is added to KEV in (t, t + H]
  policies : rank by score and select the top k; no score = not selected; tied scores = expectation of a random draw within the tie
    B1_nvd      CVSS v3 from the NVD at t
    B1_any      CVSS v3 from the NVD if present, otherwise from another source in the NVD record at t
    B1_nvd_ref  as B1_nvd, with the score at the latest NVD state (hindsight reference, not a feasible policy)
    B1_any_ref  as B1_any, with the score at the latest state
    B2_epss     EPSS at t
    random      expectation of selecting k records at random
  regret   : R = C(B1_x_ref) - C(B1_x)
  95% intervals: block bootstrap over weeks
Output: results/tables/pilot_b1_b2.csv

Usage: python3 src/experiments/pilot_b1_b2.py --split 2024-02-15 --boot 2000 --seed 20261214
"""
import argparse, csv, gzip, json, pathlib, random, re, datetime as dt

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
POL = ["B1_nvd", "B1_any", "B1_nvd_ref", "B1_any_ref", "B2_epss", "random"]

def exp_hits(items, k):
    """items: [(score, y)] for scored records only -> (expected hits in the top k, number selected)"""
    groups = {}
    for s, y in items:
        g = groups.setdefault(s, [0, 0]); g[0] += 1; g[1] += y
    left, hits = k, 0.0
    for s in sorted(groups, reverse=True):
        n, p = groups[s]
        if left <= 0: break
        take = min(n, left); hits += p * take / n; left -= take
    return hits, k - left

weeks = []   # per week: {(pol,H,k): (hits, selected)}, pos[H], n, pos_noscore
for f in sorted((ROOT / "data/interim/nvd_states").glob("*.csv")):
    t = dt.date.fromisoformat(f.stem)
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as g:
        epss = {}
        for l in g:
            if l.startswith("CVE-"):
                p = l.split(","); epss[p[0]] = float(p[1])
    R = [r for r in csv.DictReader(open(f, encoding="utf-8")) if not (r["cve"] in kev and kev[r["cve"]] <= t)]
    wk = dict(t=t, n=len(R), res={}, pos={}, miss={})
    for H in HS:
        y = {r["cve"]: int(r["cve"] in kev and t < kev[r["cve"]] <= t + dt.timedelta(days=H)) for r in R}
        wk["pos"][H] = sum(y.values())
        sc = {"B1_nvd": {}, "B1_any": {}, "B1_nvd_ref": {}, "B1_any_ref": {}, "B2_epss": {}}
        for r in R:
            c = r["cve"]; q = ref.get(c, {})
            sc["B1_nvd"][c] = fl(r["nvd_cvss3"]); sc["B1_any"][c] = fl(r["nvd_cvss3"]) if r["nvd_cvss3"] else fl(r["other_cvss3"])
            sc["B1_nvd_ref"][c] = fl(q.get("nvd_cvss3", "")); sc["B1_any_ref"][c] = fl(q.get("nvd_cvss3", "")) if q.get("nvd_cvss3") else fl(q.get("other_cvss3", ""))
            sc["B2_epss"][c] = epss.get(c)
        for pol, s in sc.items():
            items = [(v, y[c]) for c, v in s.items() if v is not None]
            wk["miss"][(pol, H)] = sum(y[c] for c, v in s.items() if v is None)
            for k in KS: wk["res"][(pol, H, k)] = exp_hits(items, k)
        for k in KS: wk["res"][("random", H, k)] = (wk["pos"][H] * min(k, len(R)) / len(R), min(k, len(R)))
    weeks.append(wk)

def agg(W, pol, H, k):
    pos = sum(w["pos"][H] for w in W); hits = sum(w["res"][(pol, H, k)][0] for w in W); sel = sum(w["res"][(pol, H, k)][1] for w in W)
    return (hits / pos if pos else float("nan")), (hits / sel if sel else float("nan")), hits, pos
def ci(W, fn):
    rng = random.Random(a.seed); v = []
    for _ in range(a.boot):
        S = [W[rng.randrange(len(W))] for _ in W]
        x = fn(S)
        if x == x: v.append(x)
    v.sort(); return (round(v[int(.025 * len(v))], 4), round(v[int(.975 * len(v)) - 1], 4)) if v else ("", "")

periods = {"all": weeks, "pre": [w for w in weeks if w["t"] < SPLIT], "post": [w for w in weeks if w["t"] >= SPLIT]}
out = ROOT / "results/tables/pilot_b1_b2.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["period", "n_weeks", "H", "k", "policy", "pos_pairs", "pos_without_score", "hits", "coverage", "cov_lo", "cov_hi",
                "efficiency", "regret_vs_ref", "regret_lo", "regret_hi"])
    for pn, W in periods.items():
        for H in HS:
            for k in KS:
                for pol in POL:
                    c, e, h, pos = agg(W, pol, H, k); lo, hi = ci(W, lambda S: agg(S, pol, H, k)[0])
                    reg = rlo = rhi = ""
                    if pol in ("B1_nvd", "B1_any"):
                        rf = lambda S: agg(S, pol + "_ref", H, k)[0] - agg(S, pol, H, k)[0]
                        reg = round(rf(W), 4); rlo, rhi = ci(W, rf)
                    miss = sum(x["miss"][(pol, H)] for x in W) if pol != "random" else ""
                    w.writerow([pn, len(W), H, k, pol, pos, miss, round(h, 2), round(c, 4), lo, hi, round(e, 5), reg, rlo, rhi])
print("weeks", len(weeks), "H", HS, "k", KS)
