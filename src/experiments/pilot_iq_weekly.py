"""Pilot step 2 (pilot phase; superseded by pilot_v3_preext.py): information-quality dimensions per snapshot from NVD states, EPSS and KEV.

Per snapshot t:
  completeness : share of V_t with a CVSS v3 score from any source / from the NVD / with CWE / with CPE / with EPSS
  timeliness   : completeness of CVSS by record age (0-7, 8-30, 31-90 days), a proxy in a weekly panel
  consistency  : among records with CVSS v3 from both the NVD and another source, share whose scores differ,
                 share differing across severity bands, and mean absolute difference
  label        : number of CVEs in V_t added to KEV after t (at any time, and within 30 days; exploratory)
Output: results/tables/pilot_iq_weekly.csv and pilot_label_counts.csv
"""
import csv, gzip, json, pathlib, datetime as dt

ROOT = pathlib.Path(__file__).resolve().parents[2]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
band = lambda s: "C" if s >= 9 else "H" if s >= 7 else "M" if s >= 4 else "L"
sh = lambda xs: round(sum(xs) / len(xs), 3) if xs else ""
out_rows, pos_all = [], {}
for f in sorted((ROOT / "data/interim/nvd_states").glob("*.csv")):
    t = dt.date.fromisoformat(f.stem)
    ep = ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz"
    epss = None   # None = no EPSS file for this snapshot yet (c_epss is left empty)
    if ep.exists():
        with gzip.open(ep, "rt") as g:
            epss = {l.split(",")[0] for l in g if l.startswith("CVE-")}
    R = [r for r in csv.DictReader(open(f, encoding="utf-8")) if not (r["cve"] in kev and kev[r["cve"]] <= t)]
    for r in R:
        r["age"] = (t - dt.date.fromisoformat(r["published"])).days
        r["any3"] = int(bool(r["nvd_cvss3"] or r["other_cvss3"]))
    both = [(float(r["nvd_cvss3"]), float(r["other_cvss3"])) for r in R if r["nvd_cvss3"] and r["other_cvss3"]]
    pos = [r["cve"] for r in R if r["cve"] in kev]
    for c in pos: pos_all.setdefault(c, t)
    age = lambda lo, hi: [r["any3"] for r in R if lo <= r["age"] <= hi]
    out_rows.append(dict(snapshot=t, n_Vt=len(R),
        c_any_cvss3=sh([r["any3"] for r in R]), c_nvd_cvss3=sh([int(bool(r["nvd_cvss3"])) for r in R]),
        c_cwe=sh([int(r["has_cwe"]) for r in R]), c_cpe=sh([int(r["has_cpe"]) for r in R]),
        c_epss=sh([int(r["cve"] in epss) for r in R]) if epss is not None else "",
        awaiting_or_received=sh([int(r["vuln_status"] in ("Received", "Awaiting Analysis", "Undergoing Analysis")) for r in R]),
        cvss_age_0_7=sh(age(0, 7)), cvss_age_8_30=sh(age(8, 30)), cvss_age_31_90=sh(age(31, 90)),
        n_both_sources=len(both), delta_score_differs=sh([int(a != b) for a, b in both]),
        delta_band_differs=sh([int(band(a) != band(b)) for a, b in both]),
        delta_mean_abs_diff=round(sum(abs(a - b) for a, b in both) / len(both), 3) if both else "",
        pos_any_future=len(pos), pos_within_30d=sum(1 for c in pos if (kev[c] - t).days <= 30),
        pos_no_cvss_at_t=sum(1 for r in R if r["cve"] in kev and not r["any3"])))
with open(ROOT / "results/tables/pilot_iq_weekly.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(out_rows[0])); w.writeheader(); w.writerows(out_rows)
with open(ROOT / "results/tables/pilot_label_counts.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["metric", "value"])
    w.writerow(["snapshots", len(out_rows)]); w.writerow(["unique_cve_in_any_Vt_later_in_KEV", len(pos_all)])
    w.writerow(["of_which_KEV_within_90d_of_first_snapshot", sum(1 for c, t0 in pos_all.items() if (kev[c] - t0).days <= 90)])
    w.writerow(["of_which_KEV_within_30d_of_first_snapshot", sum(1 for c, t0 in pos_all.items() if (kev[c] - t0).days <= 30)])
print(open(ROOT / "results/tables/pilot_iq_weekly.csv").read()); print(open(ROOT / "results/tables/pilot_label_counts.csv").read())
