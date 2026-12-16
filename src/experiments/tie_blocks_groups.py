"""Tie-breaking bounds by group and by outcome source (post hoc; complements tie_blocks.py).

For each snapshot and CVSS policy at the primary budget: k = round(budget x |V_t|), A = records scored above the
cut-off, T = records tied at the cut-off, r = k - A places to fill from the tie block. For a set of positives with
a above the block and q inside it: minimum = a + max(0, r - (T - q)), maximum = a + min(r, q), expected = a + r q / T.
Groups as in pilot_v3_did.py: treated = no CNA score at decision time, control = CNA score present.
The extremes of the two groups are attainable together within a snapshot, so the bounds of the
difference-in-differences are exact: min = (T_post_min - T_pre_max) - (C_post_max - C_pre_min), and the reverse.
Rules for V_t, scores and periods are those of pilot_v3_preext.py. Combinatorial extremes, not confidence intervals.
Output: results/tables/tie_blocks_groups.csv
Usage: python3 src/experiments/tie_blocks_groups.py
"""
import collections, csv, json, pathlib, re, datetime as dt
ROOT = pathlib.Path(__file__).resolve().parents[2]
txt = (ROOT / "config/params.yaml").read_text(encoding="utf-8"); top, cfg = txt.split("\npilot:")
g = lambda s, k: re.search(rf"^\s*{k}:\s*([^\s#]+)", s, re.M).group(1)
EXT, START, END = (dt.date.fromisoformat(g(cfg, k)) for k in ("pre_extension_start", "start", "end"))
SPLIT, H, PCT = dt.date.fromisoformat(g(top, "split_date")), int(g(top, "horizon_H_days")), float(g(top, "budget_pct_primary"))
cisa = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
        for v in json.load(open(ROOT / "data/raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
vc = {}
for r in json.load(open(ROOT / "data/raw/vulncheck_kev/vulncheck_known_exploited_vulnerabilities.json", encoding="utf-8")):
    ds = [x["date_added"][:10] for x in r.get("vulncheck_reported_exploitation") or [] if x.get("date_added")] or [r["date_added"][:10]]
    for c in r["cve"]: vc[c] = dt.date.fromisoformat(min(ds))
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
POL, GR = ["B1_nvd", "B1_nc", "B1_any"], ["all", "treated", "control"]
acc = collections.defaultdict(lambda: [0, 0.0, 0.0, 0.0])   # (label, policy, group, period) -> positives, min, expected, max
t = EXT
while t <= END:
    f = ROOT / ("data/interim/nvd_states_hist" if t < START else "data/interim/nvd_states_v2") / f"{t}.csv"
    rows = [r for r in csv.DictReader(open(f, encoding="utf-8")) if r["vuln_status"] != "Rejected"]
    per = "pre" if t < SPLIT else "post"
    for lab, kev in (("kev", cisa), ("vulncheck", vc)):
        R = [r for r in rows if not (r["cve"] in kev and kev[r["cve"]] <= t)]
        n, sc, grp = len(R), {p: {} for p in POL}, {}
        for r in R:
            c = r["cve"]; nvd = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])); cna = first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])); adp = first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
            grp[c] = "control" if cna is not None else "treated"
            sc["B1_nvd"][c] = nvd; sc["B1_nc"][c] = first(nvd, cna); sc["B1_any"][c] = first(nvd, cna, adp)
        pos = [c for c in grp if c in kev and t < kev[c] <= t + dt.timedelta(days=H)]
        k = max(1, round(n * PCT / 100))
        for p in POL:
            cnt = collections.Counter(v for v in sc[p].values() if v is not None); A, cut, T = 0, None, 0
            for s in sorted(cnt, reverse=True):
                if A + cnt[s] >= k: cut, T = s, cnt[s]; break
                A += cnt[s]
            for gname in GR:
                P = [c for c in pos if gname == "all" or grp[c] == gname]
                if cut is None: a_, q_, r_ = sum(sc[p][c] is not None for c in P), 0, 0
                else: a_, q_, r_ = sum(sc[p][c] is not None and sc[p][c] > cut for c in P), sum(sc[p][c] == cut for c in P), k - A
                x = acc[(lab, p, gname, per)]
                x[0] += len(P); x[1] += a_ + max(0, r_ - (T - q_)); x[2] += a_ + (r_ * q_ / T if T else 0.0); x[3] += a_ + min(r_, q_)
    t += dt.timedelta(days=7)
out = []
cov = lambda key: [v / acc[key][0] for v in acc[key][1:]]
for lab in ("kev", "vulncheck"):
    for p in POL:
        for gname in GR:
            for per in ("pre", "post"):
                lo, ex, hi = cov((lab, p, gname, per))
                out.append([lab, p, gname, per, acc[(lab, p, gname, per)][0], round(lo, 4), round(ex, 4), round(hi, 4)])
        tp, to, cp, co = (cov((lab, p, a, b)) for a, b in (("treated", "pre"), ("treated", "post"), ("control", "pre"), ("control", "post")))
        out.append([lab, p, "DiD treated-control", "post-pre", "", round((to[0] - tp[2]) - (co[2] - cp[0]), 4),
                    round((to[1] - tp[1]) - (co[1] - cp[1]), 4), round((to[2] - tp[0]) - (co[0] - cp[2]), 4)])
    for per in ("pre", "post"):   # level contrast B1_any - B1_nvd: outer bounds (the two lists are filled independently)
        a, b = cov((lab, "B1_any", "all", per)), cov((lab, "B1_nvd", "all", per))
        out.append([lab, "B1_any - B1_nvd", "all", per, "", round(a[0] - b[2], 4), round(a[1] - b[1], 4), round(a[2] - b[0], 4)])
with open(ROOT / "results/tables/tie_blocks_groups.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["label", "policy", "group", "period", "positive_pairs", "coverage_min", "coverage_expected", "coverage_max"]); w.writerows(out)
for r in out: print(*r)
