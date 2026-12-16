"""Pilot version 2, step A (pilot phase; not used for the results in the article): information-quality dimensions per snapshot, and the probability that each positive pair (t, v) is selected by each policy.

Input: data/interim/nvd_states_v2, nvd_reference_v2.csv, data/raw/epss, data/raw/kev
Rules:
  V_t = records published in (t - W, t], not Rejected at t, not yet in KEV at t
  score per source = CVSS v3 if present, otherwise v4;  sources: NVD, CNA (any source other than the NVD and CISA ADP), ADP (CISA ADP)
  B1_nvd = NVD score;  B1_any = NVD -> CNA -> ADP
  B1_cal = as B1_any, with CNA/ADP scores shifted by the mean difference (NVD - source) per source, estimated from snapshots before t only
           (one value per CVE, the latest; sources with fewer than --min-n CVEs use the pooled mean difference)
  *_ref  = the same rules on the latest state (hindsight);  B2_epss = EPSS at t
  select the top k; no score = not selected; tied scores = expectation of a random draw within the tie
  k: fixed values from the config and shares of |V_t| from --pct (exploratory)
Output: results/tables/pilot_v2_iq_weekly.csv, data/interim/pilot_v2_pairs.csv
Usage:  python3 src/experiments/pilot_v2_build.py --pct 0.5 1 2 5 10
"""
import argparse, collections, csv, gzip, json, pathlib, re, datetime as dt

ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--pct", type=float, nargs="*", default=[]); ap.add_argument("--min-n", type=int, default=20); a = ap.parse_args()
cfg = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
lst = lambda k: [int(x) for x in re.search(rf"^\s+{k}:\s*\[([^\]]+)\]", cfg, re.M).group(1).split(",")]
HS, KS = lst("horizon_H_days"), lst("budgets_k")
KL = [f"k{k}" for k in KS] + [f"p{p:g}" for p in a.pct]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
def scores(r):
    nvd, cna, adp = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])), first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])), first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
    return nvd, cna, adp
ref = {r["cve"]: scores(r) for r in csv.DictReader(open(ROOT / "data/interim/nvd_reference_v2.csv", encoding="utf-8"))}
band = lambda s: "C" if s >= 9 else "H" if s >= 7 else "M" if s >= 4 else "L"
sh = lambda xs: round(sum(xs) / len(xs), 4) if xs else ""
POL = ["B1_nvd", "B1_any", "B1_cal", "B1_nvd_ref", "B1_any_ref", "B2_epss"]
ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
hist = collections.defaultdict(dict)   # source -> {cve: NVD score - source score} from earlier snapshots
cal_log = []

iq_rows = []
pf = open(ROOT / "data/interim/pilot_v2_pairs.csv", "w", newline="", encoding="utf-8"); pw = csv.writer(pf)
pw.writerow(["snapshot", "cve", "H", "age_days", "n_Vt", "epss_model", "policy", "has_score"] + KL)
for f in sorted((ROOT / "data/interim/nvd_states_v2").glob("*.csv")):
    t = dt.date.fromisoformat(f.stem); epss, model = {}, ""
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as g:
        for l in g:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.split(","); epss[p[0]] = float(p[1])
    allr = list(csv.DictReader(open(f, encoding="utf-8")))
    R = [r for r in allr if r["vuln_status"] != "Rejected" and not (r["cve"] in kev and kev[r["cve"]] <= t)]
    n = len(R); sc = {p: {} for p in POL}; S = {}; age = {}
    allv = [d for h in hist.values() for d in h.values()]; g_off = sum(allv) / len(allv) if allv else 0.0
    off = lambda src: (sum(hist[src].values()) / len(hist[src])) if len(hist.get(src, ())) >= a.min_n else g_off
    adj = lambda x, src: None if x is None else round(min(10.0, max(0.0, x + off(src))), 1)
    cal_log.append([t, len(allv), round(g_off, 3), sum(len(h) >= a.min_n for h in hist.values())])
    for r in R:
        c = r["cve"]; nvd, cna, adp = S[c] = scores(r); q = ref.get(c, (None, None, None))
        age[c] = (t - dt.date.fromisoformat(r["published"])).days
        sc["B1_nvd"][c] = nvd; sc["B1_any"][c] = first(nvd, cna, adp)
        sc["B1_cal"][c] = first(nvd, adj(cna, r["cna_source"]), adj(adp, ADP))
        sc["B1_nvd_ref"][c] = q[0]; sc["B1_any_ref"][c] = first(*q); sc["B2_epss"][c] = epss.get(c)
    d_cna = [(fl(r["nvd_cvss3"]), fl(r["cna_cvss3"])) for r in R if r["nvd_cvss3"] and r["cna_cvss3"]]
    d_adp = [(fl(r["nvd_cvss3"]), fl(r["adp_cvss3"])) for r in R if r["nvd_cvss3"] and r["adp_cvss3"]]
    pos = [c for c in S if c in kev]
    iq_rows.append(dict(snapshot=t, epss_model=model, n_records=len(allr), n_rejected=sum(r["vuln_status"] == "Rejected" for r in allr), n_Vt=n,
        c_any=sh([first(*S[c]) is not None for c in S]), c_nvd=sh([S[c][0] is not None for c in S]), c_cna=sh([S[c][1] is not None for c in S]),
        c_adp=sh([S[c][2] is not None for c in S]), c_cwe=sh([int(r["has_cwe"]) for r in R]), c_cpe=sh([int(r["has_cpe"]) for r in R]),
        c_epss=sh([r["cve"] in epss for r in R]),
        st_awaiting=sh([r["vuln_status"] in ("Received", "Awaiting Analysis", "Undergoing Analysis") for r in R]),
        st_deferred=sh([r["vuln_status"] == "Deferred" for r in R]),
        d_cna_n=len(d_cna), d_cna_differs=sh([x != y for x, y in d_cna]), d_cna_band=sh([band(x) != band(y) for x, y in d_cna]),
        d_cna_mad=round(sum(abs(x - y) for x, y in d_cna) / len(d_cna), 3) if d_cna else "",
        d_adp_n=len(d_adp), d_adp_differs=sh([x != y for x, y in d_adp]), d_adp_band=sh([band(x) != band(y) for x, y in d_adp]),
        pos_any_future=len(pos), pos_no_nvd=sum(S[c][0] is None for c in pos), pos_no_any=sum(first(*S[c]) is None for c in pos)))
    kval = {**{f"k{k}": k for k in KS}, **{f"p{p:g}": max(1, round(n * p / 100)) for p in a.pct}}
    info = {}
    for p in POL:
        cnt = collections.Counter(v for v in sc[p].values() if v is not None); above, cum = {}, 0
        for s in sorted(cnt, reverse=True): above[s] = cum; cum += cnt[s]
        info[p] = (cnt, above)
    for c in pos:
        for H in HS:
            if not (t < kev[c] <= t + dt.timedelta(days=H)): continue
            for p in POL:
                s = sc[p][c]; cnt, above = info[p]
                pw.writerow([t, c, H, age[c], n, model, p, int(s is not None)] +
                            [0.0 if s is None else round(max(0.0, min(1.0, (kval[kl] - above[s]) / cnt[s])), 6) for kl in KL])
    for r in allr:   # update the history after the decision at t (available from the next round)
        nvd, cna, adp = scores(r)
        if nvd is not None and cna is not None: hist[r["cna_source"]][r["cve"]] = nvd - cna
        if nvd is not None and adp is not None: hist[ADP][r["cve"]] = nvd - adp
pf.close()
with open(ROOT / "results/tables/pilot_v2_calibration_log.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["snapshot", "n_pairs_history", "global_offset_nvd_minus_source", "n_sources_with_own_offset"]); w.writerows(cal_log)
with open(ROOT / "results/tables/pilot_v2_iq_weekly.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(iq_rows[0])); w.writeheader(); w.writerows(iq_rows)
print("snapshots", len(iq_rows)); print(sorted(collections.Counter(r["epss_model"] for r in iq_rows).items()))
