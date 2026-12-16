"""Simulation 01 (pilot phase; not used for the results in the article): degrade information quality one dimension at a time and measure the effect on a single-score policy.

Reference world ("complete data"): CVSS score at the latest NVD state (NVD if present, otherwise CNA, then CISA ADP) = S*
Policy: rank V_t by the score and select the top k (rules of pilot_v2_build.py).
Degradation (one dimension at a time, applied to S*):
  completeness  a share q of CVEs has no score (drawn per CVE, fixed across weeks within a replicate; MCAR)
  timeliness    the score appears d days after publication (CVEs younger than d have none); q = share of V_t affected
  consistency   a share q of CVEs gets a perturbed score: a (CNA - NVD) difference drawn from the observed non-zero differences is added
Metric: coverage of positive pairs (t, v) at the horizons in --H; regret = C(S*) - C(degraded); relative regret = regret / C(S*)
Uncertainty: mean over --reps replicates (2.5 to 97.5 percentile of replicates), and a cluster bootstrap over CVEs on the replicate means
Output: <out>/sim01_levels.csv, sim01_contrasts.csv

Usage: python3 src/experiments/sim_iq_dimensions.py --H 90 --reps 100 --boot 2000 --seed 20261214 --pct 1 5
"""
import argparse, collections, csv, json, pathlib, re, datetime as dt
import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[2] if "__file__" in globals() else pathlib.Path(".")
ap = argparse.ArgumentParser()
ap.add_argument("--H", type=int); ap.add_argument("--reps", type=int); ap.add_argument("--boot", type=int); ap.add_argument("--seed", type=int)
ap.add_argument("--pct", type=float, nargs="*", default=[])
ap.add_argument("--q", type=float, nargs="*", default=[0.1, 0.3, 0.5, 0.7, 0.9])
ap.add_argument("--delays", type=int, nargs="*", default=[7, 14, 30, 60])
ap.add_argument("--data", default=None); ap.add_argument("--config", default=None); ap.add_argument("--out", default=None)
ap.add_argument("--center-noise", action="store_true")
a = ap.parse_args()
DATA = pathlib.Path(a.data) if a.data else ROOT / "data"; OUT = pathlib.Path(a.out) if a.out else ROOT / "results/tables"
cfg = pathlib.Path(a.config or ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
KS = [int(x) for x in re.search(r"^\s+budgets_k:\s*\[([^\]]+)\]", cfg, re.M).group(1).split(",")]
KL = [f"k{k}" for k in KS] + [f"p{p:g}" for p in a.pct]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(DATA / "raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)

ref, pool = {}, []
for r in csv.DictReader(open(DATA / "interim/nvd_reference_v2.csv", encoding="utf-8")):
    nvd, cna, adp = first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])), first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])), first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"]))
    ref[r["cve"]] = first(nvd, cna, adp)
    if nvd is not None and cna is not None and cna != nvd: pool.append(cna - nvd)
pool = np.array(pool); POOL_MEAN = float(pool.mean())
if a.center_noise: pool = pool - POOL_MEAN      # sensitivity: remove the mean bias of the differences and keep their spread
cve_ix = {c: i for i, c in enumerate(sorted(ref))}; NC = len(cve_ix)

snaps = []        # per snapshot: CVE indices, S* scores, ages, positions of positive pairs
for f in sorted((DATA / "interim/nvd_states_v2").glob("*.csv")):
    t = dt.date.fromisoformat(f.stem); ix, sc, age, pos = [], [], [], []
    for r in csv.DictReader(open(f, encoding="utf-8")):
        c = r["cve"]
        if r["vuln_status"] == "Rejected" or (c in kev and kev[c] <= t) or c not in cve_ix: continue
        s = ref[c]; ix.append(cve_ix[c]); sc.append(np.nan if s is None else s)
        age.append((t - dt.date.fromisoformat(r["published"])).days)
        if c in kev and t < kev[c] <= t + dt.timedelta(days=a.H): pos.append(len(ix) - 1)
    snaps.append(dict(t=t, ix=np.array(ix), s=np.array(sc), age=np.array(age), pos=np.array(pos, dtype=int)))
pair_cve = np.concatenate([s["ix"][s["pos"]] for s in snaps]); NP = len(pair_cve)
n_entries = sum(len(s["ix"]) for s in snaps)

def incl(s, pos, n):
    """probability that each positive pair is in the top k, for every k in KL (ties broken at random, nan = not selected)"""
    v = np.sort(s[~np.isnan(s)]); sp = s[pos]; ok = ~np.isnan(sp)
    lo = np.searchsorted(v, sp, "left"); hi = np.searchsorted(v, sp, "right")
    above = len(v) - hi; ties = np.maximum(hi - lo, 1)
    out = np.zeros((len(pos), len(KL)))
    for j, kl in enumerate(KL):
        k = int(kl[1:]) if kl[0] == "k" else max(1, round(n * float(kl[1:]) / 100))
        out[:, j] = np.where(ok, np.clip((k - above) / ties, 0, 1), 0.0)
    return out
def run(transform):
    return np.vstack([incl(transform(s), s["pos"], len(s["ix"])) for s in snaps if len(s["pos"])] or [np.zeros((0, len(KL)))])

full = run(lambda s: s["s"])
rng = np.random.default_rng(a.seed)
q_delay = {d: sum(int((s["age"] < d).sum()) for s in snaps) / n_entries for d in a.delays}
q_comp = sorted(set(a.q) | {round(v, 4) for v in q_delay.values()})
res = {}          # (dimension, level) -> (q, replicate mean per pair [NP x K], coverage per replicate [reps x K])
for d in a.delays:
    m = run(lambda s, d=d: np.where(s["age"] < d, np.nan, s["s"])); res[("timeliness", f"d{d}")] = (q_delay[d], m, m.mean(0)[None, :])
for dim, levels in (("completeness", q_comp), ("consistency", a.q)):
    for q in levels:
        acc = np.zeros_like(full); covs = []
        for _ in range(a.reps):
            u = rng.random(NC)
            if dim == "completeness":
                m = run(lambda s: np.where(u[s["ix"]] < q, np.nan, s["s"]))
            else:
                noise = rng.choice(pool, NC)
                m = run(lambda s: np.where(u[s["ix"]] < q, np.round(np.clip(s["s"] + noise[s["ix"]], 0, 10), 1), s["s"]))
            acc += m; covs.append(m.mean(0))
        res[(dim, f"q{q:g}")] = (q, acc / a.reps, np.array(covs))

ids = np.unique(pair_cve, return_inverse=True)[1]; M = ids.max() + 1
cnt = np.bincount(ids, minlength=M).astype(float)
brng = np.random.default_rng(a.seed + 1); BI = brng.integers(0, M, size=(a.boot, M)); den = cnt[BI].sum(1)
csum = lambda x: np.bincount(ids, weights=x, minlength=M)
def boot(x):      # interval for the mean of x over pairs
    v = csum(x)[BI].sum(1) / den; return round(float(np.quantile(v, .025)), 4), round(float(np.quantile(v, .975)), 4)
def boot_ratio(num, dn):
    v = csum(num)[BI].sum(1) / np.maximum(csum(dn)[BI].sum(1), 1e-12); return round(float(np.quantile(v, .025)), 4), round(float(np.quantile(v, .975)), 4)

OUT.mkdir(parents=True, exist_ok=True)
with open(OUT / "sim01_levels.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["dimension", "level", "q_affected", "k", "pos_pairs", "pos_unique_cve", "coverage_full", "coverage_degraded",
                                   "regret_abs", "abs_lo", "abs_hi", "regret_rel", "rel_lo", "rel_hi", "mc_lo", "mc_hi"])
    for (dim, lv), (q, m, covs) in res.items():
        for j, kl in enumerate(KL):
            d = full[:, j] - m[:, j]; cf = full[:, j].mean()
            mc = cf - covs[:, j]
            w.writerow([dim, lv, round(q, 4), kl, NP, M, round(cf, 4), round(m[:, j].mean(), 4), round(d.mean(), 4), *boot(d),
                        round(d.mean() / cf, 4) if cf else "", *boot_ratio(d, full[:, j]),
                        round(float(np.quantile(mc, .025)), 4), round(float(np.quantile(mc, .975)), 4)])
with open(OUT / "sim01_contrasts.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["contrast", "q_affected", "k", "value", "lo", "hi"])
    for q in a.q:     # completeness minus consistency at the same affected share
        for j, kl in enumerate(KL):
            d = res[("consistency", f"q{q:g}")][1][:, j] - res[("completeness", f"q{q:g}")][1][:, j]
            w.writerow(["P1: regret(completeness) - regret(consistency)", q, kl, round(d.mean(), 4), *boot(d)])
    for dl in a.delays:   # timeliness minus completeness at the same affected share
        q = round(q_delay[dl], 4)
        for j, kl in enumerate(KL):
            d = res[("completeness", f"q{q:g}")][1][:, j] - res[("timeliness", f"d{dl}")][1][:, j]
            w.writerow([f"regret(timeliness d{dl}) - regret(completeness, same q)", q, kl, round(d.mean(), 4), *boot(d)])
    js, jl = KL.index("k100"), KL.index("k1000")   # relative regret of timeliness at small k minus large k
    for dl in a.delays:
        m = res[("timeliness", f"d{dl}")][1]
        ds, dlg = full[:, js] - m[:, js], full[:, jl] - m[:, jl]
        v = (csum(ds)[BI].sum(1) / np.maximum(csum(full[:, js])[BI].sum(1), 1e-12)) - (csum(dlg)[BI].sum(1) / np.maximum(csum(full[:, jl])[BI].sum(1), 1e-12))
        w.writerow([f"P3: rel.regret(timeliness d{dl}) at k100 - at k1000", round(q_delay[dl], 4), "k100-k1000",
                    round(ds.sum() / full[:, js].sum() - dlg.sum() / full[:, jl].sum(), 4), round(float(np.quantile(v, .025)), 4), round(float(np.quantile(v, .975)), 4)])
print("snapshots", len(snaps), "entries", n_entries, "pos pairs", NP, "unique CVE", M, "noise pool", len(pool), "pool mean (CNA - NVD)", round(POOL_MEAN, 3),
      "centered" if a.center_noise else "raw",
      "| q by delay", {d: round(v, 3) for d, v in q_delay.items()}, "| coverage_full", dict(zip(KL, np.round(full.mean(0), 4))))
