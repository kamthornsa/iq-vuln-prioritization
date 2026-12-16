"""Effect of an NVD analysis on membership of the EPSS top 5% (tests T4 and T5).

Design: candidates without an NVD score at t; event = an NVD score arrives in (t, t+7]; comparison = still without one at t+7;
cell = (week, age group of 0-7, 8-30 or 31-83 days, CNA score present or not); both weeks must fall under the same EPSS model.
effect = event-weighted mean over cells of [(after - before of events) - (after - before of comparisons)]
Intervals: cluster bootstrap over CVEs.
Two samples are reported: all CVEs, and CVEs never listed in CISA KEV or VulnCheck KEV. The second rules out a rise in EPSS
caused by the listing itself or by exploitation news arriving in the week of the NVD analysis.
Output: results/tables/probe07_epss_topk_robust.csv
Usage:  python3 src/experiments/probe_epss_topk_robust.py --split 2024-02-15 --boot 2000 --seed 20261214
"""
import argparse, csv, gzip, json, pathlib, re, datetime as dt
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split", required=True); ap.add_argument("--boot", type=int, default=2000); ap.add_argument("--seed", type=int, default=20261214)
ap.add_argument("--tag", default=""); ap.add_argument("--dump", default="")   # --dump: save the bootstrap replicates as .npz
a = ap.parse_args(); SPLIT = dt.date.fromisoformat(a.split)
expl = {v["cveID"] for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
vcf = ROOT / "data/raw/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json"
if vcf.exists(): expl |= {c for r in json.load(open(vcf, encoding="utf-8")) for c in r["cve"]}
def load(t):
    e, model = {}, ""
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as z:
        for l in z:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.split(","); e[p[0]] = float(p[1])
    R = [r for r in csv.DictReader(open(ROOT / f"data/interim/nvd_states_v2/{t}.csv", encoding="utf-8")) if r["vuln_status"] != "Rejected"]
    sc = np.array([e.get(r["cve"], -1.0) for r in R]); thr = np.sort(sc)[::-1][max(1, round(len(R) * 5 / 100)) - 1]
    return model, {r["cve"]: (bool(r["nvd_cvss3"] or r["nvd_cvss4"]), bool(r["cna_cvss3"] or r["cna_cvss4"]), (t - dt.date.fromisoformat(r["published"])).days,
                              bool(sc[i] >= thr > 0)) for i, r in enumerate(R)}
age_b = lambda d: 0 if d <= 7 else 1 if d <= 30 else 2
days = sorted(dt.date.fromisoformat(f.stem) for f in (ROOT / "data/interim/nvd_states_v2").glob("*.csv"))
cid, cells, rows, cves, prev = {}, [], [], {}, None      # rows: (cve_idx, cell, is_event, before, after, exploited)
for t in days:
    m1, s1 = load(t)
    if prev and prev[0] + dt.timedelta(days=7) == t and prev[1] == m1:
        t0, m0, s0 = prev; seg = ("pre" if t0 < SPLIT else "post") + "_" + m0
        for c, (nvd0, cna0, age0, in0) in s0.items():
            if nvd0 or age0 > 83 or c not in s1: continue
            key = (t0, seg, "cna" if cna0 else "no_cna", age_b(age0))
            if key not in cid: cid[key] = len(cells); cells.append(key)
            rows.append((cves.setdefault(c, len(cves)), cid[key], s1[c][0], in0, s1[c][3], c in expl))
    prev = (t, m1, s1)
A = np.array(rows, dtype=np.int64); cve, cell, ev, d, ex = A[:, 0], A[:, 1], A[:, 2].astype(bool), (A[:, 4] - A[:, 3]).astype(float), A[:, 5].astype(bool)
C = len(cells); segs = sorted({k[1] for k in cells}); sel = {}
for s in segs:
    sel[(s, "all")] = np.array([k[1] == s for k in cells])
    for g in ("no_cna", "cna"): sel[(s, g)] = np.array([k[1] == s and k[2] == g for k in cells])
rng = np.random.default_rng(a.seed); out = []; DUMP = {}
def run(name, keep):
    cv, ce, e_, d_ = cve[keep], cell[keep], ev[keep], d[keep]
    def eff(w):
        Wev = np.bincount(ce[e_], w[e_], C); Wct = np.bincount(ce[~e_], w[~e_], C)
        Sev = np.bincount(ce[e_], w[e_] * d_[e_], C); Sct = np.bincount(ce[~e_], w[~e_] * d_[~e_], C)
        ok = (Wev > 0) & (Wct > 0); x = np.where(ok, Sev / np.maximum(Wev, 1e-12) - Sct / np.maximum(Wct, 1e-12), 0.0)
        return {k: (Wev * x)[m & ok].sum() / max(Wev[m & ok].sum(), 1e-12) for k, m in sel.items()}
    pt = eff(np.ones(len(cv))); ncve = len(cves); bs = {k: [] for k in sel}
    for _ in range(a.boot):
        r = eff(rng.multinomial(ncve, np.ones(ncve) / ncve).astype(float)[cv])
        for k in sel: bs[k].append(r[k])
    for k in sel:
        m = sel[k][ce]; lo, hi = np.percentile(bs[k], [2.5, 97.5])
        DUMP[f"bs|{name}|{k[0]}|{k[1]}"] = np.asarray(bs[k], dtype=np.float64); DUMP[f"pt|{name}|{k[0]}|{k[1]}"] = np.float64(pt[k])
        out.append([name, k[0], k[1], int((e_ & m).sum()), int((~e_ & m).sum()), round(pt[k], 4), round(lo, 4), round(hi, 4)])
        print(name.ljust(22), k[0].ljust(18), k[1].ljust(7), "ev", int((e_ & m).sum()), "ct", int((~e_ & m).sum()), "effect %.4f [%.4f, %.4f]" % (pt[k], lo, hi), flush=True)
print("rows", len(rows), "CVE", len(cves), "exploited CVE rows", int(ex.sum()), "| exploited among events", int((ex & ev).sum()))
run("all_cve", np.ones(len(rows), bool)); run("excl_ever_exploited", ~ex)
if a.dump: np.savez_compressed(a.dump, **DUMP)
with open(ROOT / f"results/tables/probe07_epss_topk_robust{a.tag and '_' + a.tag}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["sample", "segment", "group", "n_event", "n_control", "effect_top5", "lo", "hi"]); w.writerows(out)
