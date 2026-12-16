"""Difference-in-differences (test T3): CVEs that depend on the NVD against CVEs scored by their CNA, before and after the NVD slowdown.

treated   = CVEs without a CNA score at decision time (they depend on an NVD or CISA ADP score)
control   = CVEs with a CNA score at decision time
outcome   = probability that a positive is selected under a budget proportional to |V_t| (--pct)
DiD       = (post - pre of treated) - (post - pre of control); expected negative for CVSS policies and near zero for EPSS (placebo)
policies  = B1_nvd, B1_nc (NVD -> CNA, no ADP), B1_any (NVD -> CNA -> ADP), B2_epss
part 2    = coverage by EPSS model version (pre, and post under each model)
--label   = kev | vulncheck | vc_in_cisa (VulnCheck dates, only CVEs also in CISA KEV) | vc_not_cisa
Other rules as in pilot_v3_preext.py; intervals from a cluster bootstrap over CVEs.
The file name keeps the prefix "pilot" from the development history; run_final.py calls this script for the final run.

Output: results/tables/pilot_v3_did_<label>.csv
Usage:  python3 src/experiments/pilot_v3_did.py --split 2024-02-15 --boot 2000 --seed 20261214 --pct 1 5 --label kev
"""
import argparse, collections, csv, gzip, json, pathlib, re, datetime as dt
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split", required=True); ap.add_argument("--boot", type=int, default=2000)
ap.add_argument("--seed", type=int, default=20261214); ap.add_argument("--pct", type=float, nargs="+", default=[1, 5]); ap.add_argument("--H", type=int, default=90)
ap.add_argument("--label", choices=["kev", "vulncheck", "vc_in_cisa", "vc_not_cisa"], default="kev")
ap.add_argument("--tag", default=""); ap.add_argument("--dump", default=""); a = ap.parse_args()   # --dump: save the bootstrap replicates of the DiD as .npz
cfg = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
g = lambda k: re.search(rf"^\s+{k}:\s*([^\s#]+)", cfg, re.M).group(1)
EXT, START, END = (dt.date.fromisoformat(g(k)) for k in ("pre_extension_start", "start", "end")); SPLIT = dt.date.fromisoformat(a.split); H = a.H
cisa = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
        for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
kev = cisa
if a.label != "kev":
    vc = {}
    for r in json.load(open(ROOT / "data/raw/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json", encoding="utf-8")):
        ds = [x["date_added"][:10] for x in r.get("vulncheck_reported_exploitation") or [] if x.get("date_added")] or [r["date_added"][:10]]
        for c in r["cve"]: vc[c] = dt.date.fromisoformat(min(ds))
    kev = {c: d for c, d in vc.items() if a.label == "vulncheck" or (c in cisa) == (a.label == "vc_in_cisa")}
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
POL = ["B1_nvd", "B1_nc", "B1_any", "B2_epss"]; KL = [f"p{p:g}" for p in a.pct]
rows, t = [], EXT        # one row per positive: (cve, period, segment, group, [value per policy x budget])
while t <= END:
    f = ROOT / ("data/interim/nvd_states_hist" if t < START else "data/interim/nvd_states_v2") / f"{t}.csv"
    epss, model = {}, ""
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as z:
        for l in z:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.split(","); epss[p[0]] = float(p[1])
    R = [r for r in csv.DictReader(open(f, encoding="utf-8")) if r["vuln_status"] != "Rejected" and not (r["cve"] in kev and kev[r["cve"]] <= t)]
    n = len(R); sc = {p: {} for p in POL}; grp = {}
    for r in R:
        c = r["cve"]; nvd = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])); cna = first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])); adp = first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
        grp[c] = "control" if cna is not None else "treated"
        sc["B1_nvd"][c] = nvd; sc["B1_nc"][c] = first(nvd, cna); sc["B1_any"][c] = first(nvd, cna, adp); sc["B2_epss"][c] = epss.get(c)
    info = {}
    for p in POL:
        cnt = collections.Counter(v for v in sc[p].values() if v is not None); above, cum = {}, 0
        for s in sorted(cnt, reverse=True): above[s] = cum; cum += cnt[s]
        info[p] = (cnt, above)
    per = "pre" if t < SPLIT else "post"; seg = per + "_" + model
    for c in grp:
        if c in kev and t < kev[c] <= t + dt.timedelta(days=H):
            vals = []
            for p in POL:
                s = sc[p][c]; cnt, above = info[p]
                vals += [0.0 if s is None else max(0.0, min(1.0, (max(1, round(n * q / 100)) - above[s]) / cnt[s])) for q in a.pct]
            rows.append((c, per, seg, grp[c], vals))
    t += dt.timedelta(days=7)
ids = sorted({r[0] for r in rows}); ix = {c: i for i, c in enumerate(ids)}; nv = len(POL) * len(KL)
cells = sorted({(r[1], r[3]) for r in rows} | {(r[2], "all") for r in rows} | {(r[1], "all") for r in rows})
S = {k: np.zeros((nv, len(ids))) for k in cells}; N = {k: np.zeros(len(ids)) for k in cells}
for c, per, seg, gr, vals in rows:
    for k in ((per, gr), (seg, "all"), (per, "all")): S[k][:, ix[c]] += vals; N[k][ix[c]] += 1
W = np.random.default_rng(a.seed).multinomial(len(ids), np.ones(len(ids)) / len(ids), size=a.boot).astype(float)
m = lambda k, j: S[k][j].sum() / N[k].sum(); mb = lambda k, j: (W @ S[k][j]) / (W @ N[k])
ci = lambda v: [round(x, 4) for x in np.nanpercentile(v, [2.5, 97.5])]
out = []; DUMP = {}
for pi, p in enumerate(POL):
    for qi, kl in enumerate(KL):
        j = pi * len(KL) + qi
        for k in cells: out.append([a.label, p, kl, k[0], k[1], int(N[k].sum()), int((N[k] > 0).sum()), round(m(k, j), 4)] + ci(mb(k, j)))
        d = lambda fn: (fn(("post", "treated"), j) - fn(("pre", "treated"), j)) - (fn(("post", "control"), j) - fn(("pre", "control"), j))
        out.append([a.label, p, kl, "DiD", "treated_minus_control", "", "", round(d(m), 4)] + ci(d(mb)))
        DUMP[f"bs|{p}|{kl}|DiD"] = np.asarray(d(mb), dtype=np.float64); DUMP[f"pt|{p}|{kl}|DiD"] = np.float64(d(m))
        for gr in ("treated", "control", "all"):
            e = lambda fn: fn(("post", gr), j) - fn(("pre", gr), j)
            out.append([a.label, p, kl, "post_minus_pre", gr, "", "", round(e(m), 4)] + ci(e(mb)))
if a.dump: np.savez_compressed(a.dump, **DUMP)
with open(ROOT / f"results/tables/pilot_v3_did_{a.label}{a.tag and '_' + a.tag}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["label", "policy", "budget", "period", "group", "pos_pairs", "pos_unique_cve", "value", "lo", "hi"]); w.writerows(out)
print(a.label, "pairs", len(rows), "CVE", len(ids), {k: (int(N[k].sum()), int((N[k] > 0).sum())) for k in cells})
