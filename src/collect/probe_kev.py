"""Feasibility probe 01: โครงสร้างและจำนวน label ของ CISA KEV

อ่าน data/raw/kev/known_exploited_vulnerabilities.json (ดึงจาก mirror cisagov/kev-data บน GitHub)
แล้วนับจำนวนรายการที่เพิ่มเข้า KEV ต่อปี แยกตามว่า CVE เป็นของปีเดียวกันหรือปีก่อนหน้า (recent)
หรือเก่ากว่านั้น (older) โดยใช้ปีใน CVE ID เป็นตัวแทนหยาบของปีเผยแพร่
ผลเขียนลง results/tables/probe01_kev_added_by_year.csv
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
