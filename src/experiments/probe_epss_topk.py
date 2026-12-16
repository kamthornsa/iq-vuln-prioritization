"""Probe 06 (pilot phase; superseded by probe_epss_topk_robust.py): does an NVD analysis change a CVE's chance of being near the top of the EPSS ranking?

Part A (no outcome label): CVEs without an NVD score at t
   event = received an NVD score in (t, t+7]; comparison = still without one at t+7; within a cell (week, age group, CNA score present or not)
   outcome = change in the share inside the top p% of V_t by EPSS (p = 1, 5) from t to t+7
   effect  = (after - before of events) - (after - before of comparisons); intervals from a bootstrap over weeks
Part B (descriptive, uses the outcome label): among positives (outcome within 90 days), share inside the top p% by EPSS,
   by whether an NVD score existed at decision time, age group and EPSS period/model      --label kev | vulncheck
Input: data/interim/nvd_states_v2, data/raw/epss, data/raw/kev (and vulncheck_kev)   Output: results/tables/probe06_epss_topk_A.csv, probe06_epss_topk_B_<label>.csv
Usage: python3 src/experiments/probe_epss_topk.py --split 2024-02-15 --boot 2000 --seed 20261214 --label kev
"""
import argparse, csv, gzip, json, pathlib, re, collections, datetime as dt
import numpy as np
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--split", required=True); ap.add_argument("--boot", type=int, default=2000); ap.add_argument("--seed", type=int, default=20261214)
ap.add_argument("--label", choices=["kev", "vulncheck"], default="kev"); a = ap.parse_args(); SPLIT = dt.date.fromisoformat(a.split); PCT = (1, 5)
lab = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"]) for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
if a.label == "vulncheck":
    lab = {}
    for r in json.load(open(ROOT / "data/raw/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json", encoding="utf-8")):
        ds = [x["date_added"][:10] for x in r.get("vulncheck_reported_exploitation") or [] if x.get("date_added")] or [r["date_added"][:10]]
        for c in r["cve"]: lab[c] = dt.date.fromisoformat(min(ds))
def load(t):      # cve -> (nvd, cna, age, in_top1, in_top5), model
    e, model = {}, ""
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{t}.csv.gz", "rt") as z:
        for l in z:
            if l.startswith("#"): model = re.search(r"model_version:([^,\s]+)", l).group(1)
            elif l.startswith("CVE-"):
                p = l.split(","); e[p[0]] = float(p[1])
    R = [r for r in csv.DictReader(open(ROOT / f"data/interim/nvd_states_v2/{t}.csv", encoding="utf-8")) if r["vuln_status"] != "Rejected"]
    sc = np.array([e.get(r["cve"], -1.0) for r in R]); n = len(R); srt = np.sort(sc)[::-1]
    thr = [srt[max(1, round(n * p / 100)) - 1] for p in PCT]
    return model, {r["cve"]: (bool(r["nvd_cvss3"] or r["nvd_cvss4"]), bool(r["cna_cvss3"] or r["cna_cvss4"]), (t - dt.date.fromisoformat(r["published"])).days,
                              sc[i] >= thr[0] > 0, sc[i] >= thr[1] > 0) for i, r in enumerate(R)}
age_b = lambda d: "0-7" if d <= 7 else "8-30" if d <= 30 else "31-90"
days = sorted(dt.date.fromisoformat(f.stem) for f in (ROOT / "data/interim/nvd_states_v2").glob("*.csv"))
cells, B, prev = [], collections.defaultdict(lambda: [0, 0, 0]), None      # B: (segment, scored, age) -> [n, top1, top5]
for t in days:
    m1, s1 = load(t)
    seg1 = ("pre" if t < SPLIT else "post") + "_" + m1
    for c, (nvd, cna, age, t1, t5) in s1.items():
        if c in lab and t < lab[c] <= t + dt.timedelta(days=90):
            for key in ((seg1, "nvd_scored" if nvd else "nvd_unscored", age_b(age)), (seg1, "nvd_scored" if nvd else "nvd_unscored", "all")):
                b = B[key]; b[0] += 1; b[1] += t1; b[2] += t5
    if prev and prev[0] + dt.timedelta(days=7) == t and prev[1] == m1:
        t0, m0, s0 = prev; seg = ("pre" if t0 < SPLIT else "post") + "_" + m0
        acc = collections.defaultdict(lambda: [[], []])
        for c, (nvd0, cna0, age0, a1, a5) in s0.items():
            if nvd0 or age0 > 83 or c not in s1: continue
            acc[("cna" if cna0 else "no_cna", age_b(age0))][0 if s1[c][0] else 1].append((a1, s1[c][3], a5, s1[c][4]))
        for (cna, ag), (ev, ct) in acc.items():
            if ev and ct:
                ev, ct = np.array(ev, float), np.array(ct, float)
                cells.append((t0.isoformat(), seg, cna, ag, len(ev), len(ct)) + tuple(ev.mean(0)) + tuple(ct.mean(0)))
    prev = (t, m1, s1)
rng = np.random.default_rng(a.seed); out = []
def summ(name, sel):
    C = [c for c in cells if sel(c)]
    if not C: return
    wk = sorted({c[0] for c in C}); wi = {w: i for i, w in enumerate(wk)}; idx = np.array([wi[c[0]] for c in C]); n = np.array([c[4] for c in C], float)
    Wb = rng.multinomial(len(wk), np.ones(len(wk)) / len(wk), size=a.boot)[:, idx] * n; res = [name, len(wk), int(n.sum()), int(sum(c[5] for c in C))]
    for j in (0, 2):      # p1, p5: columns ev = 6+j (before), 7+j (after); ct = 10+j, 11+j
        e0, e1, c0, c1 = (np.array([c[k] for c in C]) for k in (6 + j, 7 + j, 10 + j, 11 + j)); d = (e1 - e0) - (c1 - c0)
        b = (Wb * d).sum(1) / Wb.sum(1); lo, hi = np.nanpercentile(b, [2.5, 97.5]); w = lambda x: round(float((n * x).sum() / n.sum()), 4)
        res += [w(e0), w(e1), w(c0), w(c1), w(d), round(lo, 4), round(hi, 4)]
    out.append(res)
for seg in sorted({c[1] for c in cells}):
    summ(f"{seg}|all", lambda c, seg=seg: c[1] == seg)
    for cna in ("no_cna", "cna"): summ(f"{seg}|{cna}", lambda c, seg=seg, cna=cna: c[1] == seg and c[2] == cna)
if a.label == "kev":
    with open(ROOT / "results/tables/probe06_epss_topk_A.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["cell", "weeks", "n_event", "n_control"] + [f"p{p}_{x}" for p in PCT for x in ("event_before", "event_after", "control_before", "control_after", "effect", "lo", "hi")]); w.writerows(out)
    print("PART A")
    for r in out: print(r[0].ljust(28), "ev", r[2], "ct", r[3], "| top1%% ev %.3f->%.3f ct %.3f->%.3f effect %.4f [%.4f, %.4f]" % tuple(r[4:11]), "| top5%% ev %.3f->%.3f ct %.3f->%.3f effect %.4f [%.4f, %.4f]" % tuple(r[11:18]))
with open(ROOT / f"results/tables/probe06_epss_topk_B_{a.label}.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["label", "segment", "nvd_status", "age", "pos_pairs", "share_top1", "share_top5"])
    for k in sorted(B): w.writerow([a.label, *k, B[k][0], round(B[k][1] / B[k][0], 4), round(B[k][2] / B[k][0], 4)])
print("PART B", a.label)
for k in sorted(B): print("  ", " | ".join(k).ljust(52), "n", B[k][0], "top1 %.3f top5 %.3f" % (B[k][1] / B[k][0], B[k][2] / B[k][0]))
