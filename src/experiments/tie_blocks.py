"""ขนาดของกลุ่มคะแนนเท่ากันที่จุดตัดของนโยบาย CVSS และขอบเขตของ coverage เมื่อเลือกภายในกลุ่มต่างกัน

เหตุผล: Martinuz & Ceravolo (2026) แสดงว่ารายการ CVSS ที่งบ 5% ส่วนใหญ่มาจากกลุ่มคะแนนเท่ากันที่ 9.8 งานนี้ใช้ค่าคาดหวังของการสุ่มในกลุ่ม
จึงต้องรายงานว่ากลุ่มนั้นใหญ่เท่าใด และ coverage ต่ำสุดกับสูงสุดที่เป็นไปได้คือเท่าใด
ต่อ snapshot และนโยบาย: k = round(งบ x |V_t|), A = จำนวนที่คะแนนสูงกว่าจุดตัด, T = จำนวนที่คะแนนเท่าจุดตัด, r = k - A (ที่ที่ต้องเลือกจากกลุ่ม)
label บวก (H จาก config, CISA KEV): a = อยู่เหนือกลุ่ม, q = อยู่ในกลุ่ม;  ต่ำสุด = a + max(0, r - (T - q)), สูงสุด = a + min(r, q), คาดหวัง = a + r q / T
กติกา V_t คะแนน และช่วงเวลา เหมือน pilot_v3_preext.py
ผล: results/tables/tie_blocks_weekly.csv, results/tables/tie_blocks_summary.csv
ใช้: python3 src/experiments/tie_blocks.py
"""
import collections, csv, json, pathlib, re, datetime as dt
ROOT = pathlib.Path(__file__).resolve().parents[2]
txt = (ROOT / "config/params.yaml").read_text(encoding="utf-8"); top, cfg = txt.split("\npilot:")
g = lambda s, k: re.search(rf"^\s*{k}:\s*([^\s#]+)", s, re.M).group(1)
EXT, START, END = (dt.date.fromisoformat(g(cfg, k)) for k in ("pre_extension_start", "start", "end"))
SPLIT, H = dt.date.fromisoformat(g(top, "split_date")), int(g(top, "horizon_H_days"))
PCTS = [float(g(top, "budget_pct_primary"))] + [float(x) for x in re.search(r"budget_pct_secondary:\s*\[([^\]]+)\]", top).group(1).split(",")]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
POL = ["B1_nvd", "B1_nc", "B1_any"]; weekly = []; t = EXT
while t <= END:
    f = ROOT / ("data/interim/nvd_states_hist" if t < START else "data/interim/nvd_states_v2") / f"{t}.csv"
    R = [r for r in csv.DictReader(open(f, encoding="utf-8")) if r["vuln_status"] != "Rejected" and not (r["cve"] in kev and kev[r["cve"]] <= t)]
    n = len(R); sc = {p: {} for p in POL}
    for r in R:
        c = r["cve"]; nvd = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])); cna = first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])); adp = first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
        sc["B1_nvd"][c] = nvd; sc["B1_nc"][c] = first(nvd, cna); sc["B1_any"][c] = first(nvd, cna, adp)
    pos = [c for c in sc["B1_nvd"] if c in kev and t < kev[c] <= t + dt.timedelta(days=H)]
    for p in POL:
        cnt = collections.Counter(v for v in sc[p].values() if v is not None); scored = sum(cnt.values())
        for pct in PCTS:
            k = max(1, round(n * pct / 100)); A = 0; cut = None; T = 0
            for s in sorted(cnt, reverse=True):
                if A + cnt[s] >= k: cut, T = s, cnt[s]; break
                A += cnt[s]
            if cut is None: r_, a_, q_ = 0, sum(sc[p][c] is not None for c in pos), 0          # คะแนนมีไม่ถึง k: ทุกรายการที่มีคะแนนถูกเลือก ไม่มีกลุ่มที่จุดตัด
            else:
                r_ = k - A; a_ = sum(sc[p][c] is not None and sc[p][c] > cut for c in pos); q_ = sum(sc[p][c] == cut for c in pos)
            lo = a_ + max(0, r_ - (T - q_)); hi = a_ + min(r_, q_); ex = a_ + (r_ * q_ / T if T else 0.0)
            weekly.append([t.isoformat(), "pre" if t < SPLIT else "post", p, f"p{pct:g}", n, scored, k, "" if cut is None else cut, A, T, r_,
                           round(r_ / k, 4), int(scored < k), len(pos), a_, q_, lo, round(ex, 4), hi])
    t += dt.timedelta(days=7)
HDR = ["snapshot", "period", "policy", "budget", "n_Vt", "n_scored", "k", "cutoff_score", "n_above", "n_tied", "places_from_tie", "share_of_list_from_tie",
       "scored_less_than_k", "positives", "pos_above", "pos_in_tie", "capture_min", "capture_expected", "capture_max"]
with open(ROOT / "results/tables/tie_blocks_weekly.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(HDR); w.writerows(weekly)
out = []
for per in ("pre", "post"):
    for p in POL:
        for b in sorted({r[3] for r in weekly}):
            x = [r for r in weekly if r[1] == per and r[2] == p and r[3] == b]; P = sum(r[13] for r in x); K = sum(r[6] for r in x)
            cuts = collections.Counter(r[7] for r in x); top_cut, top_n = cuts.most_common(1)[0]
            out.append([per, p, b, len(x), round(sum(r[10] for r in x) / K, 4), top_cut, top_n, sum(r[12] for r in x), P,
                        round(sum(r[16] for r in x) / P, 4), round(sum(r[17] for r in x) / P, 4), round(sum(r[18] for r in x) / P, 4)])
with open(ROOT / "results/tables/tie_blocks_summary.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "policy", "budget", "snapshots", "share_of_places_from_tie", "most_common_cutoff", "snapshots_with_that_cutoff",
                                   "snapshots_scored_less_than_k", "positive_pairs", "coverage_min", "coverage_expected", "coverage_max"]); w.writerows(out)
for r in out: print(*r)
