"""Feasibility probe 02: EPSS ย้อนหลัง และการเชื่อมกับ KEV ที่ snapshot เดียว

ตรวจ (1) schema และรุ่น model ของไฟล์ EPSS รายวันใน data/raw/epss/
     (2) ที่ snapshot t เดียว: CVE ที่ถูกเพิ่มเข้า KEV ภายใน H วันหลัง t มีกี่รายการ
         อยู่ใน V_t (มีในไฟล์ EPSS ณ t และยังไม่อยู่ใน KEV) กี่รายการ และ EPSS ณ t จัดอันดับไว้ที่ใด
ค่า H และ k ในสคริปต์นี้เป็นค่าสำรวจที่ส่งผ่าน argument ไม่ใช่ค่าของการทดลองจริง (config ยังเป็น null)
ผลเขียนลง results/tables/probe02_*.csv

ใช้: python3 src/collect/probe_epss.py 2023-11-01 --H 30 90 180 --k 100 1000 10000
"""
import argparse, csv, datetime as dt, glob, gzip, json, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser()
ap.add_argument("snapshot")
ap.add_argument("--H", type=int, nargs="+", required=True)
ap.add_argument("--k", type=int, nargs="+", required=True)
a = ap.parse_args()

def load(path):
    meta, rows = "", {}
    with gzip.open(path, "rt", encoding="utf-8") as f:
        first = f.readline().strip()
        if first.startswith("#"):
            meta = first[1:]
            header = f.readline().strip().split(",")
        else:
            header = first.split(",")
        for line in f:
            p = line.rstrip("\n").split(",")
            rows[p[0]] = float(p[1])
    return meta, header, rows

with open(ROOT / "results/tables/probe02_epss_files.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["file", "meta", "columns", "n_cve"])
    for p in sorted(glob.glob(str(ROOT / "data/raw/epss/*.csv.gz"))):
        meta, header, rows = load(p)
        w.writerow([pathlib.Path(p).name, meta, "|".join(header), len(rows)])
        print(pathlib.Path(p).name, meta or "(no meta)", header, len(rows))

t = dt.date.fromisoformat(a.snapshot)
_, _, epss = load(ROOT / f"data/raw/epss/epss_scores-{a.snapshot}.csv.gz")
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
V = {c: s for c, s in epss.items() if not (c in kev and kev[c] <= t)}   # ยังไม่อยู่ใน KEV ณ t
ranked = sorted(V, key=V.get, reverse=True)
rank = {c: i + 1 for i, c in enumerate(ranked)}

out = ROOT / f"results/tables/probe02_epss_kev_{a.snapshot}.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["snapshot", "H_days", "kev_added_in_window", "in_V_t", "not_yet_in_epss", "median_rank_in_V_t", "n_V_t"]
               + [f"hits_top{k}" for k in a.k])
    for H in a.H:
        pos = [c for c, d in kev.items() if t < d <= t + dt.timedelta(days=H)]
        inV = [c for c in pos if c in V]
        rs = sorted(rank[c] for c in inV)
        med = rs[len(rs) // 2] if rs else ""
        w.writerow([a.snapshot, H, len(pos), len(inV), len(pos) - len(inV), med, len(V)]
                   + [sum(r <= k for r in rs) for k in a.k])
print(open(out, encoding="utf-8").read())
