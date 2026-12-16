"""สรุปการทดสอบหลัก T1 ถึง T7 จาก bootstrap replicate ของ run_final.py: ค่าประมาณ ช่วงความเชื่อมั่น 95% ค่า p และค่า p ที่แก้แบบ Holm

ค่า p (แผนวิเคราะห์ข้อ 2): สองเท่าของสัดส่วน replicate ที่เครื่องหมายตรงข้ามกับทิศที่คาด โดยบวกหนึ่งทั้งเศษและส่วน เพื่อไม่ให้เป็นศูนย์
ผล: results/tables/final_primary_tests.csv (label หลัก) และแถวของ VulnCheck สำหรับ T1 ถึง T3 (ตัวตรวจความทนทาน ไม่เข้ากลุ่ม Holm)
ใช้: python3 src/experiments/final_summary.py
"""
import csv, pathlib, re
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]; D = ROOT / "data/interim/final"
top = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[0]
g = lambda k: re.search(rf"^\s*{k}:\s*([^\s#]+)", top, re.M).group(1)
H, P, ALPHA = "H" + g("horizon_H_days"), "p" + g("budget_pct_primary"), float(g("alpha"))
Z = {n: np.load(D / f"{n}.npz") for n in ("preext_kev", "preext_vulncheck", "did_kev", "did_vulncheck", "robust", "sim") if (D / f"{n}.npz").exists()}
def one(f, key): return float(Z[f]["pt|" + key]), Z[f]["bs|" + key]
def diff(f, k1, k2): (p1, b1), (p2, b2) = one(f, k1), one(f, k2); return p1 - p2, b1 - b2
V3, V4 = "post_v2023.03.01", "post_v2025.03.14"
T = [("T1", "P2", "B1_any - B1_nvd หลังเหตุการณ์", +1, lambda lab="kev": one("preext_" + lab, f"{H}|{P}|diff_any_minus_nvd|post")),
     ("T2", "P2", "(B1_any - B1_nvd) หลัง ลบ ก่อน", +1, lambda lab="kev": one("preext_" + lab, f"{H}|{P}|diff_any_minus_nvd|post_minus_pre")),
     ("T3", "P2", "DiD ของ B1_nc (ไม่มีคะแนน CNA เทียบกับมี)", -1, lambda lab="kev": one("did_" + lab, f"B1_nc|{P}|DiD")),
     ("T4", "P7", "effect ของคะแนน NVD ต่อการติด 5% บนสุดของ EPSS รุ่น v2023.03.01 (ตัด CVE ที่เคยถูกโจมตี)", +1, lambda: one("robust", f"excl_ever_exploited|{V3}|all")),
     ("T5", "P7", "T4 ของรุ่น v2023.03.01 ลบ รุ่น v2025.03.14", +1, lambda: diff("robust", f"excl_ever_exploited|{V3}|all", f"excl_ever_exploited|{V4}|all")),
     ("T6", "P5", "regret ของการขาดจริง ลบ การขาดแบบสุ่มอัตราเดียวกัน (simulation ทั้งช่วง)", +1, lambda: one("sim", f"all|{P}|nvd_rand-nvd_real")),
     ("T7", "P1", "regret ของการขาดคะแนน NVD ลบ regret ของค่าที่เห็น ณ เวลาตัดสินใจ (simulation ทั้งช่วง)", +1, lambda: one("sim", f"all|{P}|val_real-nvd_real"))]
def stat(pt, bs, sign):
    bs = bs[~np.isnan(bs)]; lo, hi = np.percentile(bs, [2.5, 97.5]); opp = int((bs * sign <= 0).sum())
    return pt, lo, hi, min(1.0, 2 * (opp + 1) / (len(bs) + 1)), len(bs)
rows = []
for code, prop, what, sign, fn in T:
    try: rows.append([code, prop, what, "> 0" if sign > 0 else "< 0", *stat(*fn(), sign)])
    except KeyError as e: rows.append([code, prop, what, "> 0" if sign > 0 else "< 0", None, None, None, None, 0]); print("ไม่มีผลของ", code, e)
ok = [r for r in rows if r[7] is not None]; m = len(rows); order = sorted(ok, key=lambda r: r[7]); run = 0.0
for i, r in enumerate(order): run = max(run, min(1.0, (m - i) * r[7])); r.append(run)      # Holm: คูณด้วยจำนวนการทดสอบทั้งหมดในกลุ่ม (7) เสมอ
with open(ROOT / "results/tables/final_primary_tests.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["test", "proposition", "label", "what", "expected", "estimate", "ci_lo", "ci_hi", "p_boot", "p_holm", "pass_holm", "n_boot"])
    for r in rows:
        if r[4] is None: w.writerow([r[0], r[1], "primary", r[2], r[3]] + [""] * 7); continue
        w.writerow([r[0], r[1], "primary", r[2], r[3], round(r[4], 4), round(r[5], 4), round(r[6], 4), "%.4f" % r[7], "%.4f" % r[9], int(r[9] < ALPHA), r[8]])
        print(r[0], "%+.4f [%+.4f, %+.4f]  p=%.4f  holm=%.4f  %s" % (r[4], r[5], r[6], r[7], r[9], "ผ่าน" if r[9] < ALPHA else "ไม่ผ่าน"))
    for code, prop, what, sign, fn in T[:3]:
        if "preext_vulncheck" in Z and "did_vulncheck" in Z:
            pt, lo, hi, p, n = stat(*fn("vulncheck"), sign)
            w.writerow([code, prop, "vulncheck (robustness)", what, "> 0" if sign > 0 else "< 0", round(pt, 4), round(lo, 4), round(hi, 4), "%.4f" % p, "", "", n])
            print(code, "VulnCheck %+.4f [%+.4f, %+.4f]  p=%.4f" % (pt, lo, hi, p))
