"""Feasibility probe 01 (pilot phase; not used for the results in the article): structure and label counts of CISA KEV.

Reads data/raw/kev/known_exploited_vulnerabilities.json (from the GitHub mirror cisagov/kev-data) and counts the entries added
to KEV per year, split by whether the CVE identifier is of the same or the previous year (recent) or older, using the year in
the CVE identifier as a rough proxy for the publication year.
Output: results/tables/probe01_kev_added_by_year.csv
"""
import csv, json, collections, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
kev = json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))
rows = collections.defaultdict(lambda: {"recent": 0, "older": 0})
for v in kev["vulnerabilities"]:
    added = int(v["dateAdded"][:4])
    cve_year = int(v["cveID"].split("-")[1])
    rows[added]["recent" if added - cve_year <= 1 else "older"] += 1

out = ROOT / "results/tables/probe01_kev_added_by_year.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["year_added", "recent_cve", "older_cve", "total", "recent_per_week"])
    for y in sorted(rows):
        r = rows[y]
        w.writerow([y, r["recent"], r["older"], r["recent"] + r["older"], round(r["recent"] / 52, 2)])
print("catalog", kev["catalogVersion"], "n =", len(kev["vulnerabilities"]))
print(open(out, encoding="utf-8").read())
