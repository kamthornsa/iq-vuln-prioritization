"""Coverage of the policies before and after the NVD slowdown (tests T1 and T2), with the pre-period extended back to pilot.pre_extension_start.

Input   data/interim/nvd_states_hist  (t < pilot.start; rebuilt from the NVD change history, CNA scores not time-valid)
        data/interim/nvd_states_v2    (t >= pilot.start; from the mirror)
        data/raw/epss, data/raw/kev

Rules: V_t excludes Rejected records and CVEs already in the outcome catalog; rank by one score and select the top k;
no score = not selected; tied scores = expectation of a random draw within the tie; score per source = CVSS v3 if present, otherwise v4.
Policies: B1_nvd, B1_any (NVD -> CNA -> ADP), B2_epss.

Periods: preext (< pilot.start), pre16 (pilot.start up to the split), pre (both), post (from the split).
Intervals: cluster bootstrap over CVEs, all periods resampled together (the post - pre difference uses the same draw).
--drop-cna q: sensitivity check that deletes a share q of CNA scores at random in the preext period only (scores that may not have existed yet at that time).
The file name keeps the prefix "pilot" from the development history; run_final.py calls this script for the final run.

Output: data/interim/pilot_v3_pairs.csv, results/tables/pilot_v3_weekly.csv, results/tables/pilot_v3_policies.csv
Usage:  python3 src/experiments/pilot_v3_preext.py --split 2024-02-15 --boot 2000 --seed 20261214 --pct 1 5
"""
import argparse, collections, csv, gzip, json, pathlib, re, random, datetime as dt
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split", required=True); ap.add_argument("--boot", type=int, default=2000)
ap.add_argument("--seed", type=int, default=20261214); ap.add_argument("--pct", type=float, nargs="*", default=[])
ap.add_argument("--drop-cna", type=float, default=0.0); ap.add_argument("--tag", default=""); ap.add_argument("--dump", default="")   # --dump: save the bootstrap replicates as .npz for the p-values (final_summary.py)
ap.add_argument("--label", choices=["kev", "vulncheck", "union"], default="kev"); a = ap.parse_args()
cfg = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
g = lambda k: re.search(rf"^\s+{k}:\s*([^\s#]+)", cfg, re.M).group(1)
lst = lambda k: [int(x) for x in re.search(rf"^\s+{k}:\s*\[([^\]]+)\]", cfg, re.M).group(1).split(",")]
EXT, START, END = (dt.date.fromisoformat(g(k)) for k in ("pre_extension_start", "start", "end")); SPLIT = dt.date.fromisoformat(a.split)
HS, KS = lst("horizon_H_days"), lst("budgets_k"); KL = [f"k{k}" for k in KS] + [f"p{p:g}" for p in a.pct]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
if a.label != "kev":      # second outcome source: VulnCheck KEV; outcome date = date of the first piece of exploitation evidence
    assert a.tag, "a label other than kev needs --tag, so that the primary results are not overwritten"
    vc = {}
    for r in json.load(open(ROOT / "data/raw/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json", encoding="utf-8")):
        ds = [x["date_added"][:10] for x in r.get("vulncheck_reported_exploitation") or [] if x.get("date_added")] or [r["date_added"][:10]]
        for c in r["cve"]: vc[c] = dt.date.fromisoformat(min(ds))
    kev = vc if a.label == "vulncheck" else {c: min(x for x in (kev.get(c), vc.get(c)) if x) for c in set(kev) | set(vc)}
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
POL = ["B1_nvd", "B1_any", "B2_epss"]; rng = random.Random(a.seed)
period = lambda t: "preext" if t < START else "pre16" if t < SPLIT else "post"

pairs, weekly, t = [], [], EXT
while t <= END:
    src = "history" if t < START else "mirror"
    f = ROOT / ("data/interim/nvd_states_hist" if t < START else "data/interim/nvd_states_v2") / f"{t}.csv"
    epss, model = {}, ""
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as z:
        for l in z:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.split(","); epss[p[0]] = float(p[1])
    R = [r for r in csv.DictReader(open(f, encoding="utf-8")) if r["vuln_status"] != "Rejected" and not (r["cve"] in kev and kev[r["cve"]] <= t)]
    n = len(R); sc = {p: {} for p in POL}; age = {}
    for r in R:
        c = r["cve"]; nvd = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])); cna = first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"]))
        adp = first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
        if src == "history" and a.drop_cna and rng.random() < a.drop_cna: cna = None
        age[c] = (t - dt.date.fromisoformat(r["published"])).days
        sc["B1_nvd"][c] = nvd; sc["B1_any"][c] = first(nvd, cna, adp); sc["B2_epss"][c] = epss.get(c)
    kval = {**{f"k{k}": k for k in KS}, **{f"p{p:g}": max(1, round(n * p / 100)) for p in a.pct}}
    info = {}
    for p in POL:
        cnt = collections.Counter(v for v in sc[p].values() if v is not None); above, cum = {}, 0
        for s in sorted(cnt, reverse=True): above[s] = cum; cum += cnt[s]
        info[p] = (cnt, above)
    npos = collections.Counter()
    for c in sc["B1_nvd"]:
        if c not in kev: continue
        for H in HS:
            if not (t < kev[c] <= t + dt.timedelta(days=H)): continue
            npos[H] += 1
            for p in POL:
                s = sc[p][c]; cnt, above = info[p]
                pairs.append([t.isoformat(), src, c, H, age[c], n, model, p, int(s is not None)] +
                             [0.0 if s is None else round(max(0.0, min(1.0, (kval[kl] - above[s]) / cnt[s])), 6) for kl in KL])
    sh = lambda p: round(sum(v is not None for v in sc[p].values()) / n, 4)
    weekly.append([t.isoformat(), src, period(t), model, n, sh("B1_nvd"), sh("B1_any"), sh("B2_epss")] + [npos[H] for H in HS])
    t += dt.timedelta(days=7)
sfx = a.tag and "_" + a.tag
if not a.tag:
    with open(ROOT / "data/interim/pilot_v3_pairs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["snapshot", "source", "cve", "H", "age_days", "n_Vt", "epss_model", "policy", "has_score"] + KL); w.writerows(pairs)
    with open(ROOT / "results/tables/pilot_v3_weekly.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["snapshot", "source", "period", "epss_model", "n_Vt", "c_nvd", "c_any", "c_epss"] + [f"pos_H{H}" for H in HS]); w.writerows(weekly)

# ---- statistics: sums per CVE, then a bootstrap with weights = number of times each CVE is drawn
PER = ["preext", "pre16", "pre", "post"]; ids = sorted({r[2] for r in pairs}); ix = {c: i for i, c in enumerate(ids)}
S = np.zeros((len(HS), len(PER), len(POL), len(KL), len(ids))); N = np.zeros((len(HS), len(PER), len(ids))); MISS = np.zeros((len(HS), len(PER), len(POL)))
for r in pairs:
    h, pn, p, i = HS.index(r[3]), period(dt.date.fromisoformat(r[0])), POL.index(r[7]), ix[r[2]]
    for q in {pn, "pre" if pn != "post" else "post"}:
        j = PER.index(q); S[h, j, p, :, i] += r[9:]; MISS[h, j, p] += 1 - r[8]
        if p == 0: N[h, j, i] += 1
nrng = np.random.default_rng(a.seed); Wt = nrng.multinomial(len(ids), np.ones(len(ids)) / len(ids), size=a.boot).astype(float)
def cov(h, j, p, k, W=None):
    if W is None: return S[h, j, p, k].sum() / N[h, j].sum()
    return (W @ S[h, j, p, k]) / (W @ N[h, j])
nv, an, ep = 0, 1, 2
MEAS = [("cov_B1_nvd", lambda c: c(nv)), ("cov_B1_any", lambda c: c(an)), ("cov_B2_epss", lambda c: c(ep)),
        ("diff_any_minus_nvd", lambda c: c(an) - c(nv)), ("diff_epss_minus_any", lambda c: c(ep) - c(an)), ("diff_epss_minus_nvd", lambda c: c(ep) - c(nv))]
out = []; DUMP = {}
for h, H in enumerate(HS):
    for k, kl in enumerate(KL):
        for name, fn in MEAS:
            val, bs = {}, {}
            for j, pn in enumerate(PER):
                val[pn] = fn(lambda p: cov(h, j, p, k)); bs[pn] = fn(lambda p: cov(h, j, p, k, Wt))
                lo, hi = np.nanpercentile(bs[pn], [2.5, 97.5])
                out.append([pn, H, kl, int(N[h, j].sum()), int((N[h, j] > 0).sum()), name, round(val[pn], 4), round(lo, 4), round(hi, 4)])
            for x, y in (("post", "pre"), ("post", "preext"), ("pre16", "preext")):
                d = bs[x] - bs[y]; lo, hi = np.nanpercentile(d, [2.5, 97.5])
                out.append([f"{x}_minus_{y}", H, kl, "", "", name, round(val[x] - val[y], 4), round(lo, 4), round(hi, 4)])
            if a.dump and kl[0] == "p":
                for q, pt_, b_ in (("post", val["post"], bs["post"]), ("pre", val["pre"], bs["pre"]), ("post_minus_pre", val["post"] - val["pre"], bs["post"] - bs["pre"])):
                    DUMP[f"bs|H{H}|{kl}|{name}|{q}"] = np.asarray(b_, dtype=np.float64); DUMP[f"pt|H{H}|{kl}|{name}|{q}"] = np.float64(pt_)
if a.dump: np.savez_compressed(a.dump, **DUMP)
with open(ROOT / f"results/tables/pilot_v3_policies{sfx}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "H", "k", "pos_pairs", "pos_unique_cve", "measure", "value", "lo", "hi"]); w.writerows(out)
print("snapshots", len(weekly), collections.Counter(r[2] for r in weekly), "| EPSS models", sorted(collections.Counter(r[3] for r in weekly).items()))
for h, H in enumerate(HS):
    print("H", H, {pn: (int(N[h, j].sum()), int((N[h, j] > 0).sum())) for j, pn in enumerate(PER)},
          "| share of positives without NVD score:", {pn: round(MISS[h, j, nv] / N[h, j].sum(), 3) for j, pn in enumerate(PER)},
          "| without any CVSS:", {pn: round(MISS[h, j, an] / N[h, j].sum(), 3) for j, pn in enumerate(PER)})
