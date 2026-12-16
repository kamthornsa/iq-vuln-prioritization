"""สร้างสถานะ NVD ราย snapshot จาก NVD change history สำหรับช่วงที่ mirror บน GitHub ย้อนไปไม่ถึง

อินพุต  data/raw/nvd_history/*.json      (เหตุการณ์ จาก fetch_nvd_history_sample.ps1)
        data/interim/nvd_base_ext.csv    (รายชื่อ CVE วันเผยแพร่ คะแนน CNA ณ 2023-11-01 จาก build_nvd_base_ext.py)
เอาต์พุต data/interim/nvd_states_hist/<t>.csv  คอลัมน์เดียวกับ nvd_states_v2

time-valid:   คะแนน NVD (คำนวณจาก vector ของเหตุการณ์ที่เกิดไม่เกินเวลา snapshot), สถานะ Rejected, has_cwe, has_cpe
ไม่ time-valid: คะแนน CNA ใช้ค่า ณ 2023-11-01 (history ก่อน 2023-11-07 ไม่บันทึก) ดู docs/feasibility-check-05.md
ไม่มี:        คะแนน CISA ADP (ยังไม่มีในช่วงนี้), last_modified; vuln_status มีเพียง Rejected / Analyzed / Awaiting Analysis

ใช้:  python3 src/collect/build_states_from_history.py --start 2023-03-08 --end 2023-10-25
"""
import argparse, csv, json, glob, pathlib, datetime as dt, bisect
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--start", required=True); ap.add_argument("--end", required=True)
ap.add_argument("--W", type=int, default=90); ap.add_argument("--out", default="data/interim/nvd_states_hist")
a = ap.parse_args()
COLS = ["snapshot", "tag", "path", "cve", "published", "last_modified", "vuln_status", "source_identifier", "nvd_cvss3", "nvd_cvss4",
        "cna_cvss3", "cna_cvss4", "cna_source", "adp_cvss3", "adp_cvss4", "has_cwe", "has_cpe"]

WT = dict(AV=dict(N=.85, A=.62, L=.55, P=.2), AC=dict(L=.77, H=.44), UI=dict(N=.85, R=.62),
          C=dict(H=.56, L=.22, N=0), I=dict(H=.56, L=.22, N=0), A=dict(H=.56, L=.22, N=0))
def roundup(x):
    i = round(x * 100000)
    return i / 100000 if i % 10000 == 0 else (i // 10000 + 1) / 10
def base_score(vec):                                   # CVSS v3.x base score ตามสูตรของ FIRST (ปัดแบบ v3.1)
    m = dict(p.split(":") for p in vec.split("/") if ":" in p and not p.startswith("CVSS"))
    sc = m["S"] == "C"; pr = dict(N=.85, L=.68 if sc else .62, H=.5 if sc else .27)[m["PR"]]
    iss = 1 - (1 - WT["C"][m["C"]]) * (1 - WT["I"][m["I"]]) * (1 - WT["A"][m["A"]])
    imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if sc else 6.42 * iss
    ex = 8.22 * WT["AV"][m["AV"]] * WT["AC"][m["AC"]] * pr * WT["UI"][m["UI"]]
    if imp <= 0: return 0.0
    return roundup(min(1.08 * (imp + ex), 10)) if sc else roundup(min(imp + ex, 10))

# เหตุการณ์ต่อ CVE เรียงตามเวลา: (เวลา, ชนิด, ค่า)
ev, seen = {}, set()
for f in sorted(glob.glob(str(ROOT / "data/raw/nvd_history/*.json"))):
    for c in json.load(open(f, encoding="utf-8-sig"))["cveChanges"]:
        c = c["change"]
        if c["cveChangeId"] in seen: continue
        seen.add(c["cveChangeId"]); L = ev.setdefault(c["cveId"], []); t = c["created"][:19]
        if c["eventName"] == "CVE Rejected": L.append((t, "rej", 1))
        if c["eventName"] == "CVE Unrejected": L.append((t, "rej", 0))
        for d in c.get("details", []):
            ty, act = d.get("type", ""), d.get("action", ""); new, old = d.get("newValue") or "", d.get("oldValue") or ""
            if ty.startswith("CVSS V3"):
                if act in ("Removed", "Changed") and old.startswith("NIST "): L.append((t, "nvd", ""))
                if act in ("Added", "Changed") and new.startswith("NIST "): L.append((t, "nvd", new[5:]))
            elif ty == "CWE" and act == "Added": L.append((t, "cwe", 1))
            elif ty == "CPE Configuration" and act == "Added": L.append((t, "cpe", 1))
for L in ev.values(): L.sort(key=lambda x: x[0])
lo_ev = min(L[0][0] for L in ev.values() if L)

base = list(csv.DictReader(open(ROOT / "data/interim/nvd_base_ext.csv", encoding="utf-8")))
out = ROOT / a.out; out.mkdir(parents=True, exist_ok=True)
t, end = dt.date.fromisoformat(a.start), dt.date.fromisoformat(a.end)
while t <= end:
    # เวลาของ tag รายวันใน mirror: 00:00:13 UTC ช่วงเวลาออมแสงของยุโรป, 01:00:13 UTC นอกช่วงนั้น (สังเกตจากชื่อ tag)
    T = f"{t}T01:00:13" if t >= dt.date(2023, 10, 29) or t < dt.date(2023, 3, 26) else f"{t}T00:00:13"
    assert (t - dt.timedelta(days=a.W)).isoformat() >= lo_ev[:10], "change history ไม่ครอบคลุมช่วงต้นของหน้าต่างนี้"
    rows = []
    for r in base:
        pub = dt.date.fromisoformat(r["published"])
        if not (t - dt.timedelta(days=a.W) < pub <= t) or r["published_ts"] > T: continue
        st = dict(rej=0, nvd="", cwe=0, cpe=0)
        for et, k, v in ev.get(r["cve"], []):
            if et > T: break
            st[k] = v
        rej = bool(st["rej"]); nvd = "" if rej or not st["nvd"] else base_score(st["nvd"])
        rows.append([t.isoformat(), "history", r["path"], r["cve"], r["published"], "",
                     "Rejected" if rej else "Analyzed" if nvd != "" else "Awaiting Analysis", r["source_identifier"], nvd, "",
                     "" if rej else r["cna_cvss3"], "" if rej else r["cna_cvss4"], "" if rej else r["cna_source"], "", "",
                     0 if rej else st["cwe"], 0 if rej else st["cpe"]])
    with open(out / f"{t}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(COLS); w.writerows(rows)
    nr = [x for x in rows if x[6] != "Rejected"]
    print(t, "V_t", len(rows), "| not rejected", len(nr), "| c_nvd %.3f" % (sum(x[8] != "" for x in nr) / max(len(nr), 1)), flush=True)
    t += dt.timedelta(days=7)
