"""Confirmation period: snapshots after the main set, not examined before the final run; 30-day horizon; run once.

Pre-specified test: T1 at H = 30, i.e. coverage of B1_any minus B1_nvd at a budget of 5% of V_t, outcome = CISA KEV, expected sign > 0.
Also reported: 1% budget, B2_epss, outcome = VulnCheck KEV.
Same rules as pilot_v3_preext.py (V_t, ranking, tied scores in expectation, no score = not selected).
Input   data/interim/nvd_states_confirm (build_nvd_states_confirm.py), data/raw/epss, data/raw/kev, data/raw/vulncheck_kev
Output  results/tables/confirm_h30.csv, results/tables/confirm_h30_weekly.csv
        (the column p_boot_two_sided is meaningful only for the diff_any_minus_nvd rows)
Usage   python3 src/experiments/confirm_h30.py
"""
import collections, csv, gzip, json, pathlib, re, datetime as dt
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]
top = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[0]
g = lambda s, k: re.search(rf"^\s*{k}:\s*([^\s#]+)", s, re.M).group(1)
conf = top.split("\nconfirmation:")[1].split("\npolicies:")[0]
C0, H, CUT = dt.date.fromisoformat(g(conf, "start")), int(g(conf, "horizon_H_days")), dt.date.fromisoformat(g(conf, "data_cutoff"))
PCTS = [float(g(top, "budget_pct_primary"))] + [float(x) for x in re.search(r"budget_pct_secondary:\s*\[([^\]]+)\]", top).group(1).split(",")]
BOOT, SEED = int(g(top, "bootstrap_reps")), int(g(top, "random_seed")); KL = [f"p{p:g}" for p in PCTS]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
vc = {}
for r in json.load(open(ROOT / "data/raw/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json", encoding="utf-8")):
    ds = [x["date_added"][:10] for x in r.get("vulncheck_reported_exploitation") or [] if x.get("date_added")] or [r["date_added"][:10]]
    for c in r["cve"]: vc[c] = dt.date.fromisoformat(min(ds))
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
POL = ["B1_nvd", "B1_any", "B2_epss"]
days = []; t = C0
while t + dt.timedelta(days=H) <= CUT: days.append(t); t += dt.timedelta(days=7)
out, weekly = [], []
for lab, L in (("cisa_kev", kev), ("vulncheck_kev", vc)):
    pairs = []
    for t in days:
        epss, model = {}, ""
        with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as z:
            for l in z:
                if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
                elif l.startswith("CVE-"):
                    p = l.split(","); epss[p[0]] = float(p[1])
        R = [r for r in csv.DictReader(open(ROOT / f"data/interim/nvd_states_confirm/{t}.csv", encoding="utf-8"))
             if r["vuln_status"] != "Rejected" and not (r["cve"] in L and L[r["cve"]] <= t)]
        n = len(R); sc = {p: {} for p in POL}
        for r in R:
            c = r["cve"]; nvd = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])); cna = first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"]))
            adp = first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
            sc["B1_nvd"][c] = nvd; sc["B1_any"][c] = first(nvd, cna, adp); sc["B2_epss"][c] = epss.get(c)
        kval = {f"p{p:g}": max(1, round(n * p / 100)) for p in PCTS}; info = {}
        for p in POL:
            cnt = collections.Counter(v for v in sc[p].values() if v is not None); above, cum = {}, 0
            for s in sorted(cnt, reverse=True): above[s] = cum; cum += cnt[s]
            info[p] = (cnt, above)
        npos = 0
        for c in sc["B1_nvd"]:
            if c in L and t < L[c] <= t + dt.timedelta(days=H):
                npos += 1
                for p in POL:
                    s = sc[p][c]; cnt, above = info[p]
                    pairs.append([c, p, int(s is not None)] + [0.0 if s is None else max(0.0, min(1.0, (kval[kl] - above[s]) / cnt[s])) for kl in KL])
        sh = lambda p: round(sum(v is not None for v in sc[p].values()) / n, 4)
        weekly.append([lab, t.isoformat(), model, n, sh("B1_nvd"), sh("B1_any"), sh("B2_epss"), npos])
    ids = sorted({r[0] for r in pairs}); ix = {c: i for i, c in enumerate(ids)}
    S = np.zeros((len(POL), len(KL), len(ids))); N = np.zeros(len(ids)); MISS = np.zeros(len(POL))
    for r in pairs:
        p, i = POL.index(r[1]), ix[r[0]]; S[p, :, i] += r[3:]; MISS[p] += 1 - r[2]
        if p == 0: N[i] += 1
    Wt = np.random.default_rng(SEED).multinomial(len(ids), np.ones(len(ids)) / len(ids), size=BOOT).astype(float)
    cov = lambda p, k, W=None: S[p, k].sum() / N.sum() if W is None else (W @ S[p, k]) / (W @ N)
    MEAS = [("cov_B1_nvd", lambda c: c(0)), ("cov_B1_any", lambda c: c(1)), ("cov_B2_epss", lambda c: c(2)),
            ("diff_any_minus_nvd", lambda c: c(1) - c(0)), ("diff_epss_minus_any", lambda c: c(2) - c(1))]
    for k, kl in enumerate(KL):
        for name, fn in MEAS:
            v = fn(lambda p: cov(p, k)); b = fn(lambda p: cov(p, k, Wt)); lo, hi = np.nanpercentile(b, [2.5, 97.5])
            pb = min(1.0, 2 * max(float(np.mean(b <= 0)), 1 / BOOT)) if name.startswith("diff") else ""
            out.append([lab, H, kl, int(N.sum()), len(ids), name, round(v, 4), round(lo, 4), round(hi, 4), pb])
    print(lab, "snapshots", len(days), days[0], "to", days[-1], "| positive pairs", int(N.sum()), "unique CVE", len(ids),
          "| share without NVD score", round(MISS[0] / N.sum(), 3), "| without any CVSS", round(MISS[1] / N.sum(), 3), flush=True)
with open(ROOT / "results/tables/confirm_h30.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["label", "H", "budget", "pos_pairs", "pos_unique_cve", "measure", "value", "lo", "hi", "p_boot_two_sided"]); w.writerows(out)
with open(ROOT / "results/tables/confirm_h30_weekly.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["label", "snapshot", "epss_model", "n_Vt", "c_nvd", "c_any", "c_epss", "pos_H30"]); w.writerows(weekly)
for r in out: print(*r)
