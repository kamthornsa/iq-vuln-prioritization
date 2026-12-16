"""Probe 05: EPSS ขยับเมื่อ NVD วิเคราะห์ CVE เสร็จหรือไม่ (เทียบภายในสัปดาห์เดียวกัน อายุเท่ากัน)

คำถาม: การลดลงของ EPSS ในกลุ่ม CVE ที่พึ่ง NVD (pilot-09) มาจากการที่ EPSS พึ่งข้อมูลที่ NVD เติมหรือไม่
หน่วย:  CVE ใน V_t ที่ยังไม่มีคะแนน NVD ณ snapshot t และมี EPSS ทั้งที่ t และ t + lag
event:  ได้คะแนน NVD ในช่วง (t, t + 7]        เปรียบเทียบ: ยังไม่ได้คะแนน ณ t + 7
ผลลัพธ์: การเปลี่ยนของ EPSS percentile และ log10(EPSS) จาก t ถึง t + lag (lag = 7 และ 14 วัน)
effect: ค่าเฉลี่ยของ event ลบค่าเฉลี่ยของกลุ่มเปรียบเทียบ ภายในเซลล์ (สัปดาห์, กลุ่มอายุ, มีคะแนน CNA หรือไม่) ถ่วงด้วยจำนวน event
        ข้ามคู่สัปดาห์ที่รุ่นของ EPSS เปลี่ยน; ช่วงความเชื่อมั่น = bootstrap ระดับสัปดาห์
ไม่ใช้ label ใดเลย     อินพุต: data/interim/nvd_states_v2, data/raw/epss     ผล: results/tables/probe05_epss_event.csv
ใช้: python3 src/experiments/probe_epss_nvd_dependency.py --split 2024-02-15 --boot 2000 --seed 20261214
"""
import argparse, csv, gzip, math, pathlib, re, collections, datetime as dt
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split", required=True); ap.add_argument("--boot", type=int, default=2000); ap.add_argument("--seed", type=int, default=20261214)
a = ap.parse_args(); SPLIT = dt.date.fromisoformat(a.split)
def epss(t):
    d, model = {}, ""
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as z:
        for l in z:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.rstrip().split(","); d[p[0]] = (float(p[1]), float(p[2]))
    return model, d
def state(t):
    return {r["cve"]: (bool(r["nvd_cvss3"] or r["nvd_cvss4"]), bool(r["cna_cvss3"] or r["cna_cvss4"]), (t - dt.date.fromisoformat(r["published"])).days)
            for r in csv.DictReader(open(ROOT / f"data/interim/nvd_states_v2/{t}.csv", encoding="utf-8")) if r["vuln_status"] != "Rejected"}
age_b = lambda d: "0-7" if d <= 7 else "8-14" if d <= 14 else "15-30" if d <= 30 else "31-83"
days = sorted(dt.date.fromisoformat(f.stem) for f in (ROOT / "data/interim/nvd_states_v2").glob("*.csv"))
E, S = {}, {}; cells = []     # แถว: (week, lag, segment, cna, age, n_ev, n_ct, d_pct_ev, d_pct_ct, d_log_ev, d_log_ct, up_ev, up_ct)
get_e = lambda t: E.setdefault(t, epss(t)); get_s = lambda t: S.setdefault(t, state(t))
for i, t in enumerate(days[:-2]):
    t1, t2 = t + dt.timedelta(days=7), t + dt.timedelta(days=14)
    if days[i + 1] != t1 or days[i + 2] != t2: continue
    s0, s1 = get_s(t), get_s(t1); (m0, e0) = get_e(t)
    for lag, tl in ((7, t1), (14, t2)):
        ml, el = get_e(tl)
        if ml != m0: continue
        acc = collections.defaultdict(lambda: [[], []])      # (cna, age) -> [event rows, control rows]
        for c, (nvd0, cna0, age0) in s0.items():
            if nvd0 or age0 > 83 or c not in s1 or c not in e0 or c not in el: continue
            dp = el[c][1] - e0[c][1]; dl = math.log10(max(el[c][0], 1e-6)) - math.log10(max(e0[c][0], 1e-6))
            acc[("cna" if cna0 else "no_cna", age_b(age0))][0 if s1[c][0] else 1].append((dp, dl, dp > 0))
        seg = ("pre" if t < SPLIT else "post") + "_" + m0
        for (cna, ag), (ev, ct) in acc.items():
            if not ev or not ct: continue
            ev, ct = np.array(ev), np.array(ct)
            cells.append((t.isoformat(), lag, seg, cna, ag, len(ev), len(ct), ev[:, 0].mean(), ct[:, 0].mean(), ev[:, 1].mean(), ct[:, 1].mean(), ev[:, 2].mean(), ct[:, 2].mean()))
    E.pop(t, None); S.pop(t, None)
rng = np.random.default_rng(a.seed); out = []
def summarize(name, sel):
    C = [c for c in cells if sel(c)]
    if not C: return
    wk = sorted({c[0] for c in C}); wi = {w: i for i, w in enumerate(wk)}
    idx = np.array([wi[c[0]] for c in C]); n = np.array([c[5] for c in C], float)
    res = [name, len(wk), int(n.sum()), int(sum(c[6] for c in C))]
    Wb = rng.multinomial(len(wk), np.ones(len(wk)) / len(wk), size=a.boot)[:, idx] * n
    for j in (7, 9, 11):       # pct, log10, share up
        ev = np.array([c[j] for c in C]); ct = np.array([c[j + 1] for c in C]); d = ev - ct
        b = (Wb * d).sum(1) / Wb.sum(1); lo, hi = np.nanpercentile(b, [2.5, 97.5])
        res += [round(float((n * ev).sum() / n.sum()), 4), round(float((n * ct).sum() / n.sum()), 4), round(float((n * d).sum() / n.sum()), 4), round(lo, 4), round(hi, 4)]
    out.append(res)
segs = sorted({c[2] for c in cells})
for lag in (7, 14):
    for seg in segs + ["all"]:
        f0 = lambda c, lag=lag, seg=seg: c[1] == lag and (seg == "all" or c[2] == seg)
        summarize(f"lag{lag}|{seg}|all|all", f0)
        for cna in ("no_cna", "cna"): summarize(f"lag{lag}|{seg}|{cna}|all", lambda c, f0=f0, cna=cna: f0(c) and c[3] == cna)
    for ag in ("0-7", "8-14", "15-30", "31-83"): summarize(f"lag{lag}|all|all|{ag}", lambda c, lag=lag, ag=ag: c[1] == lag and c[4] == ag)
H = ["cell", "weeks", "n_event", "n_control"] + [f"{m}_{x}" for m in ("dpct", "dlog10", "share_up") for x in ("event", "control", "diff", "lo", "hi")]
with open(ROOT / "results/tables/probe05_epss_event.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(H); w.writerows(out)
for r in out: print(r[0].ljust(34), "wk", r[1], "ev", r[2], "ct", r[3], "| dpct ev %.4f ct %.4f diff %.4f [%.4f, %.4f]" % tuple(r[4:9]), "| dlog10 diff %.3f [%.3f, %.3f]" % tuple(r[11:14]), "| up ev %.2f ct %.2f" % (r[14], r[15]))
