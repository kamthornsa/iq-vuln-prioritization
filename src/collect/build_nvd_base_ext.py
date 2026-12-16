"""Base list of CVE records for the reconstructed pre-period (published 2022-12-01 to 2023-11-01).

Reads the state of each record from the fkie-cad mirror at the tag of 2023-11-01, the earliest tag used in the study,
to obtain the publication date, the CNA score and the status, which the NVD change history does not log before 2023-11-07.
CNA scores obtained here are the values as of 2023-11-01, not the values at each decision time (a stated limitation).

Usage:  python3 src/collect/build_nvd_base_ext.py <WORK>     (re-run until it prints "done"; each run stops after about 120 s)
Output: data/interim/nvd_base_ext.csv
"""
import sys, pathlib, csv, time, datetime as dt
ROOT = pathlib.Path(__file__).resolve().parents[2]
src = (ROOT / "src/collect/build_nvd_states.py").read_text(encoding="utf-8").split("\nOUT = ")[0]
sys.argv = [sys.argv[0], sys.argv[1]]
exec(compile(src, "build_nvd_states_head", "exec"))            # reuse git(), tree(), blobs(), extract() and COLS from build_nvd_states.py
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
        j = json.loads(b); rows.append([tag, p] + e + [j.get("cve", j)["published"][:19]])   # full publication timestamp: decides whether the record already existed at a snapshot
with open(ROOT / "data/interim/nvd_base_ext.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["base_tag", "path"] + COLS + ["published_ts"]); w.writerows(sorted(rows, key=lambda r: r[2]))
print("done: rows", len(rows))
