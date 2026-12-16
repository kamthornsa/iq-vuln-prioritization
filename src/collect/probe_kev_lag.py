"""Feasibility probe 03 (pilot phase; not used for the results in the article): time from CVE publication to KEV listing.

Fetches records from cvelistV5 (raw.githubusercontent.com) for the CVEs added to KEV since a given date, stores the raw files
in data/raw/cvelist_kev/, and summarises the distribution of lag = dateAdded - datePublished.
Output: results/tables/probe03_kev_lag.csv and probe03_kev_lag_records.csv

Usage: python3 src/collect/probe_kev_lag.py 2023-05-17
"""
import csv, json, pathlib, sys, datetime as dt, urllib.request, concurrent.futures as cf

ROOT = pathlib.Path(__file__).resolve().parents[2]
since = dt.date.fromisoformat(sys.argv[1])
raw = ROOT / "data/raw/cvelist_kev"; raw.mkdir(parents=True, exist_ok=True)
kev = [v for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]
       if dt.date.fromisoformat(v["dateAdded"]) >= since]

def fetch(cve):
    p = raw / f"{cve}.json"
    if not p.exists():
        _, y, n = cve.split("-")
        d = (n[:-3] or "0") + "xxx"
        url = f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{d}/{cve}.json"
        try:
            p.write_bytes(urllib.request.urlopen(url, timeout=30).read())
        except Exception as e:
            return cve, None, str(e)
    return cve, json.loads(p.read_text(encoding="utf-8")), ""

recs, fail = [], []
with cf.ThreadPoolExecutor(12) as ex:
    res = {c: (j, e) for c, j, e in ex.map(fetch, [v["cveID"] for v in kev])}
for v in kev:
    j, e = res[v["cveID"]]
    pub = (j or {}).get("cveMetadata", {}).get("datePublished")
    if not pub:
        fail.append((v["cveID"], e or "no datePublished")); continue
    cna = j["containers"]["cna"]
    has_cna_cvss = any(k.startswith("cvss") for m in cna.get("metrics", []) for k in m)
    lag = (dt.date.fromisoformat(v["dateAdded"]) - dt.date.fromisoformat(pub[:10])).days
    recs.append([v["cveID"], pub[:10], v["dateAdded"], lag, j["cveMetadata"].get("assignerShortName"), int(has_cna_cvss)])

with open(ROOT / "results/tables/probe03_kev_lag_records.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["cve", "date_published", "kev_date_added", "lag_days", "cna", "cna_cvss_now"]); w.writerows(sorted(recs))

bins = [("on or before publication (<=0)", -10**9, 0), ("1-7", 1, 7), ("8-30", 8, 30), ("31-90", 31, 90), ("91-365", 91, 365), (">365", 366, 10**9)]
out = ROOT / "results/tables/probe03_kev_lag.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["year_added", "n"] + [b[0] for b in bins])
    for y in sorted({r[2][:4] for r in recs}) + ["all"]:
        sub = [r[3] for r in recs if y == "all" or r[2][:4] == y]
        w.writerow([y, len(sub)] + [sum(lo <= x <= hi for x in sub) for _, lo, hi in bins])
print("kev since", since, "n =", len(kev), "ok =", len(recs), "fail =", len(fail), fail[:5])
print(open(out, encoding="utf-8").read())
