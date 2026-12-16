"""Pilot 07 (pilot phase; not used for the results in the article): three exploratory tests.

 1. Age-based composite policy (AGE): split the budget k between young CVEs (age <= --young days, ranked by CVSS)
    and older CVEs (ranked by EPSS), compared with EPSS alone.
      AGE_f10/f25/f50   fixed share of the budget for the young group: 10%, 25%, 50% (exploratory values, not tuned)
      AGE_adapt         share = share of positive pairs in the young group, over rounds whose outcome is closed (s + H <= t) only
      AGEcal_*          as above, with B1_cal for the young group
      AGEeps_*          control: same budget split, young group ranked by EPSS
      AGErnd_*          control: same budget split, young group selected at random
    and diff_vs_AGEeps_f25: difference from the control AGEeps_f25 (separates "splitting the budget by age" from "using CVSS for the young group").
    Budget of the young group left unused (too few scored CVEs) goes to the older group.
 2. Placebo for the bias adjustment: B1_const adds one constant to every source (the pooled mean difference), against B1_cal, adjusted per source.
 3. Results by EPSS model version.

Other rules as in pilot_v2_build.py. 95% intervals from a cluster bootstrap over CVEs.
Output: <out>/pilot_v2_combo.csv, pilot_v2_placebo.csv, pilot_v2_by_model.csv, pilot_v2_combo_flog.csv

Usage: python3 src/experiments/pilot_v2_combo.py --split 2024-02-15 --boot 2000 --seed 20261214 --young 7 --pct 1 5
       (--data and --out when the data are not under the repository folder)
"""
import argparse, collections, csv, gzip, json, pathlib, re, datetime as dt
import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[2] if "__file__" in globals() else pathlib.Path(".")
ap = argparse.ArgumentParser()
ap.add_argument("--split"); ap.add_argument("--boot", type=int); ap.add_argument("--seed", type=int)
ap.add_argument("--young", type=int, default=7); ap.add_argument("--pct", type=float, nargs="*", default=[])
ap.add_argument("--min-n", type=int, default=20)
ap.add_argument("--data", default=None); ap.add_argument("--config", default=None); ap.add_argument("--out", default=None)
a = ap.parse_args()
DATA = pathlib.Path(a.data) if a.data else ROOT / "data"
OUT = pathlib.Path(a.out) if a.out else ROOT / "results/tables"
cfg = pathlib.Path(a.config or ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
lst = lambda k: [int(x) for x in re.search(rf"^\s+{k}:\s*\[([^\]]+)\]", cfg, re.M).group(1).split(",")]
HS, KS = lst("horizon_H_days"), lst("budgets_k")
KL = [f"k{k}" for k in KS] + [f"p{p:g}" for p in a.pct]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(DATA / "raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
def scores(r):
    return (first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])), first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])), first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"])))

def ranker(score, members):
    """returns p(c, k) = probability that c is among the top k of members (ties broken at random), and the number of scored members"""
    cnt = collections.Counter(score[c] for c in members if score.get(c) is not None); above, cum = {}, 0
    for s in sorted(cnt, reverse=True): above[s] = cum; cum += cnt[s]
    def p(c, k):
        s = score.get(c)
        return 0.0 if s is None or c not in members_set else max(0.0, min(1.0, (k - above[s]) / cnt[s]))
    members_set = set(members)
    return p, cum

FR = {"f10": 0.10, "f25": 0.25, "f50": 0.50}
hist = collections.defaultdict(dict)                 # source -> {cve: NVD score - source score} from earlier rounds
resolved = {H: [] for H in HS}                        # (date the outcome closes, young group or not) for positive pairs
pairs, flog = [], []
for f in sorted((DATA / "interim/nvd_states_v2").glob("*.csv")):
    t = dt.date.fromisoformat(f.stem); epss, model = {}, ""
    with gzip.open(DATA / f"raw/epss/epss_scores-{t}.csv.gz", "rt") as g:
        for l in g:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.split(","); epss[p[0]] = float(p[1])
    allr = list(csv.DictReader(open(f, encoding="utf-8")))
    R = [r for r in allr if r["vuln_status"] != "Rejected" and not (r["cve"] in kev and kev[r["cve"]] <= t)]
    n = len(R)
    allv = [d for h in hist.values() for d in h.values()]; g_off = sum(allv) / len(allv) if allv else 0.0
    off = lambda src: (sum(hist[src].values()) / len(hist[src])) if len(hist.get(src, ())) >= a.min_n else g_off
    adj = lambda x, o: None if x is None else round(min(10.0, max(0.0, x + o)), 1)
    S = {"B1_nvd": {}, "B1_any": {}, "B1_cal": {}, "B1_const": {}, "B2_epss": {}}; age = {}
    for r in R:
        c = r["cve"]; nvd, cna, adp = scores(r); age[c] = (t - dt.date.fromisoformat(r["published"])).days
        S["B1_nvd"][c] = nvd; S["B1_any"][c] = first(nvd, cna, adp)
        S["B1_cal"][c] = first(nvd, adj(cna, off(r["cna_source"])), adj(adp, off(ADP)))
        S["B1_const"][c] = first(nvd, adj(cna, g_off), adj(adp, g_off)); S["B2_epss"][c] = epss.get(c)
    allc = list(age); young = [c for c in allc if age[c] <= a.young]; old = [c for c in allc if age[c] > a.young]
    rk = {p: ranker(S[p], allc)[0] for p in S}
    ry = {"any": ranker(S["B1_any"], young), "cal": ranker(S["B1_cal"], young), "eps": ranker(S["B2_epss"], young)}
    ro = ranker(S["B2_epss"], old)[0]
    kval = {**{f"k{k}": k for k in KS}, **{f"p{p:g}": max(1, round(n * p / 100)) for p in a.pct}}
    fad = {}
    for H in HS:
        past = [y for d, y in resolved[H] if d <= t]
        fad[H] = (sum(past) / len(past)) if len(past) >= a.min_n else 0.25
    flog.append([t, model, n, len(young), ry["any"][1]] + [round(fad[H], 4) for H in HS])
    for c in allc:
        if c not in kev: continue
        for H in HS:
            if not (t < kev[c] <= t + dt.timedelta(days=H)): continue
            row = dict(t=t.isoformat(), cve=c, H=H, age=age[c], model=model, no_nvd=int(S["B1_nvd"][c] is None), has_any=int(S["B1_any"][c] is not None))
            for kl, k in kval.items():
                for p in S: row[(p, kl)] = rk[p](c, k)
                for src, tag in (("any", "AGE"), ("cal", "AGEcal"), ("eps", "AGEeps")):
                    py, n_scored = ry[src]
                    for fn, fr in {**FR, "adapt": fad[H]}.items():
                        ky = min(round(fr * k), n_scored); ko = k - ky
                        row[(f"{tag}_{fn}", kl)] = py(c, ky) if age[c] <= a.young else ro(c, ko)
                for fn, fr in FR.items():           # control: the young group gets the same budget but is selected at random (no score used)
                    ky = min(round(fr * k), len(young)); ko = k - ky
                    row[(f"AGErnd_{fn}", kl)] = (ky / len(young) if young else 0.0) if age[c] <= a.young else ro(c, ko)
            pairs.append(row)
            resolved[H].append((t + dt.timedelta(days=H), int(age[c] <= a.young)))
    for r in allr:                                    # update the history after the decision at t
        nvd, cna, adp = scores(r)
        if nvd is not None and cna is not None: hist[r["cna_source"]][r["cve"]] = nvd - cna
        if nvd is not None and adp is not None: hist[ADP][r["cve"]] = nvd - adp

POLS = sorted({k[0] for k in pairs[0] if isinstance(k, tuple)})
rng = np.random.default_rng(a.seed)
def est(P, fa, fb=None):
    """mean of fa (or fa - fb) over the pairs in P, with an interval from a cluster bootstrap over CVEs"""
    if not P: return "", "", ""
    ids = {c: i for i, c in enumerate(sorted({p["cve"] for p in P}))}; m = len(ids)
    num = np.zeros(m); cnt = np.zeros(m)
    for p in P:
        i = ids[p["cve"]]; num[i] += p[fa] - (p[fb] if fb else 0.0); cnt[i] += 1
    idx = rng.integers(0, m, size=(a.boot, m)); v = num[idx].sum(1) / cnt[idx].sum(1)
    return round(num.sum() / cnt.sum(), 4), round(float(np.quantile(v, .025)), 4), round(float(np.quantile(v, .975)), 4)
per = lambda p: "pre" if p["t"] < a.split else "y" + p["t"][:4]
bucket = lambda d: "0-7" if d <= 7 else "8-30" if d <= 30 else "31-90"
nun = lambda P: len({p["cve"] for p in P})
OUT.mkdir(parents=True, exist_ok=True)

with open(OUT / "pilot_v2_combo.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "H", "k", "pos_pairs", "pos_unique_cve", "policy", "coverage", "cov_lo", "cov_hi", "diff_vs_B2_epss", "diff_lo", "diff_hi",
                                   "diff_vs_AGEeps_f25", "diff2_lo", "diff2_hi"])
    for pn in ("post", "y2024", "y2025", "y2026"):
        for H in HS:
            P = [p for p in pairs if p["H"] == H and p["t"] >= a.split and (pn == "post" or per(p) == pn)]
            for kl in KL:
                for pol in POLS:
                    w.writerow([pn, H, kl, len(P), nun(P), pol, *est(P, (pol, kl)), *(est(P, (pol, kl), ("B2_epss", kl)) if pol != "B2_epss" else ("", "", "")),
                                *(est(P, (pol, kl), ("AGEeps_f25", kl)) if pol != "AGEeps_f25" else ("", "", ""))])

with open(OUT / "pilot_v2_placebo.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["subset", "H", "k", "pos_pairs", "pos_unique_cve", "cov_B1_any", "cov_B1_const", "cov_B1_cal",
                                   "const_minus_any", "lo1", "hi1", "cal_minus_const", "lo2", "hi2"])
    for H in HS:
        base = [p for p in pairs if p["H"] == H and p["t"] >= a.split]
        for sn, P in (("post_all", base), ("post_no_nvd_score", [p for p in base if p["no_nvd"] and p["has_any"]])):
            for kl in KL:
                w.writerow([sn, H, kl, len(P), nun(P)] + [est(P, (x, kl))[0] for x in ("B1_any", "B1_const", "B1_cal")]
                           + list(est(P, ("B1_const", kl), ("B1_any", kl))) + list(est(P, ("B1_cal", kl), ("B1_const", kl))))

with open(OUT / "pilot_v2_by_model.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["epss_model", "H", "age_bucket", "k", "pos_pairs", "pos_unique_cve", "cov_B1_any", "cov_B2_epss",
                                   "B1_any_minus_B2", "lo1", "hi1", "AGE_f25_minus_B2", "lo2", "hi2"])
    for mdl in sorted({p["model"] for p in pairs}):
        for H in HS:
            base = [p for p in pairs if p["H"] == H and p["t"] >= a.split and p["model"] == mdl]
            for b in ("0-7", "8-30", "31-90", "all"):
                P = [p for p in base if b == "all" or bucket(p["age"]) == b]
                for kl in KL:
                    w.writerow([mdl, H, b, kl, len(P), nun(P), est(P, ("B1_any", kl))[0], est(P, ("B2_epss", kl))[0],
                                *est(P, ("B1_any", kl), ("B2_epss", kl)), *est(P, ("AGE_f25", kl), ("B2_epss", kl))])

with open(OUT / "pilot_v2_combo_flog.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["snapshot", "epss_model", "n_Vt", "n_young", "n_young_with_cvss"] + [f"f_adapt_H{H}" for H in HS]); w.writerows(flog)
print("pairs", len(pairs), "policies", POLS, "k", KL)
