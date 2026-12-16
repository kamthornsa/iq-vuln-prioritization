"""รายชื่อ CVE ฐานสำหรับช่วงขยายก่อนเหตุการณ์ (เผยแพร่ 2022-12-01 ถึง 2023-11-01)

อ่านสถานะของ CVE จาก mirror fkie-cad ณ tag ของวันที่ 2023-11-01 (tag แรกที่ pilot ใช้)
เพื่อให้ได้ วันเผยแพร่ คะแนนจาก CNA และสถานะ ซึ่ง NVD change history ก่อน 2023-11-07 ไม่มี
(ดู docs/feasibility-check-05.md) คะแนน CNA ที่ได้เป็นค่า ณ 2023-11-01 ไม่ใช่ค่า ณ เวลาตัดสินใจ

ใช้:  python3 src/collect/build_nvd_base_ext.py <WORK>     (รันซ้ำได้จนขึ้น done; แต่ละรอบหยุดเองที่ราว 120 วินาที)
ผล:   data/interim/nvd_base_ext.csv
"""
import sys, pathlib, csv, time, datetime as dt
ROOT = pathlib.Path(__file__).resolve().parents[2]
src = (ROOT / "src/collect/build_nvd_states.py").read_text(encoding="utf-8").split("\nOUT = ")[0]
sys.argv = [sys.argv[0], sys.argv[1]]
exec(compile(src, "build_nvd_states_head", "exec"))            # ใช้ git(), tree(), blobs(), extract(), COLS ชุดเดียวกับ snapshot
LO, HI = dt.date(2022, 12, 1), dt.date(2023, 11, 1)
tag = tag_for(HI); tr = tree(tag)
ids = set((ROOT / "data/interim/history_cve_ids.txt").read_text().split())
ps = [p for p in tr if p.startswith(("CVE-2022/", "CVE-2023/")) or p.rsplit("/", 1)[1][:-5] in ids]
miss = [s for s in dict.fromkeys(tr[p] for p in ps) if s not in have]
print("tag", tag, "| candidate files", len(ps), "| blobs to fetch", len(miss), flush=True)
for i in range(0, len(miss), 3000):
    if time.time() - T0 > 110: print("not finished, run again; left", len(miss) - i); sys.exit()
    blobs(miss[i:i + 3000]); print("fetched", min(i + 3000, len(miss)), round(time.time() - T0), "s", flush=True)
rows = []
for p, b in zip(ps, blobs([tr[p] for p in ps])):
    e = extract(b)
    if LO <= dt.date.fromisoformat(e[1]) <= HI:
        j = json.loads(b); rows.append([tag, p] + e + [j.get("cve", j)["published"][:19]])   # เวลาเผยแพร่เต็ม ใช้ตัดสินว่า CVE มีอยู่ ณ เวลา snapshot หรือยัง
with open(ROOT / "data/interim/nvd_base_ext.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["base_tag", "path"] + COLS + ["published_ts"]); w.writerows(sorted(rows, key=lambda r: r[2]))
print("done: rows", len(rows))
