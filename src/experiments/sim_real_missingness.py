"""Controlled removal of scores (tests T6 and T7): missingness as it actually occurred against random missingness at the same rate.

Reference world S* = CVSS score at the latest NVD state (NVD if present, otherwise CNA, then CISA ADP); the policy ranks V_t by
one score and selects the top k.
Conditions (scores take their S* values unless stated):
  nvd_real    no score where the NVD had none for that CVE at t  (the real missingness pattern of a single source)
  nvd_age     the same number removed at random within each snapshot x age group (0-7, 8-30, 31-90 days)
  nvd_rand    the same number removed at random within each snapshot (age ignored)
  any_real    no score where no publisher (NVD, CNA, ADP) had one at t
  val_real    the value actually seen at t (NVD -> CNA -> ADP) where one existed, otherwise S*  (isolates the effect of values that differ from S*)
  both_real   scores as actually seen at t, in both presence and value (equals the policy B1_any)
Decomposition: nvd_real - nvd_age = part of real missingness not explained by age; nvd_age - nvd_rand = part explained by age
Uncertainty: mean over --reps replicates for the random conditions, and a cluster bootstrap over CVEs
Output: <out>/sim02_conditions.csv, sim02_contrasts.csv

Usage: python3 src/experiments/sim_real_missingness.py --H 90 --reps 100 --boot 2000 --seed 20261214 --split 2024-02-15 --pct 1 5
"""
import argparse, csv, json, pathlib, re, datetime as dt
import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[2] if "__file__" in globals() else pathlib.Path(".")
ap = argparse.ArgumentParser()
ap.add_argument("--H", type=int); ap.add_argument("--reps", type=int); ap.add_argument("--boot", type=int); ap.add_argument("--seed", type=int)
ap.add_argument("--split"); ap.add_argument("--pct", type=float, nargs="*", default=[])
ap.add_argument("--data", default=None); ap.add_argument("--config", default=None); ap.add_argument("--out", default=None); ap.add_argument("--dump", default="")   # --dump: save the bootstrap replicates of the contrasts as .npz
a = ap.parse_args()
DATA = pathlib.Path(a.data) if a.data else ROOT / "data"; OUT = pathlib.Path(a.out) if a.out else ROOT / "results/tables"
cfg = pathlib.Path(a.config or ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
KS = [int(x) for x in re.search(r"^\s+budgets_k:\s*\[([^\]]+)\]", cfg, re.M).group(1).split(",")]
KL = [f"k{k}" for k in KS] + [f"p{p:g}" for p in a.pct]
kev = {v["cveID"]: dt.date.fromisoformat(v["dateAdded"])
       for v in json.load(open(DATA / "raw/kev/known_exploited_vulnerabilities.json", encoding="utf-8"))["vulnerabilities"]}
fl = lambda s: float(s) if s else None
first = lambda *xs: next((x for x in xs if x is not None), None)
def src(r): return (first(fl(r["nvd_cvss3"]), fl(r["nvd_cvss4"])), first(fl(r["cna_cvss3"]), fl(r["cna_cvss4"])), first(fl(r["adp_cvss3"]), fl(r["adp_cvss4"])))
ref = {r["cve"]: first(*src(r)) for r in csv.DictReader(open(DATA / "interim/nvd_reference_v2.csv", encoding="utf-8"))}
nan = lambda x: np.nan if x is None else x
period = lambda t: "pre" if t.isoformat() < a.split else f"y{t.year}"

snaps = []
for f in sorted((DATA / "interim/nvd_states_v2").glob("*.csv")):
    t = dt.date.fromisoformat(f.stem); S, NV, AN, AG, pos, cves = [], [], [], [], [], []
    for r in csv.DictReader(open(f, encoding="utf-8")):
        c = r["cve"]
        if r["vuln_status"] == "Rejected" or (c in kev and kev[c] <= t) or c not in ref: continue
        nvd, cna, adp = src(r); S.append(nan(ref[c])); NV.append(nan(nvd)); AN.append(nan(first(nvd, cna, adp)))
        AG.append((t - dt.date.fromisoformat(r["published"])).days)
        if c in kev and t < kev[c] <= t + dt.timedelta(days=a.H): pos.append(len(S) - 1); cves.append(c)
    S, NV, AN, AG = map(np.array, (S, NV, AN, AG))
    snaps.append(dict(t=t, per=period(t), s=S, nvd_miss=np.isnan(NV), any_miss=np.isnan(AN), any_t=AN,
                      bucket=np.digitize(AG, [8, 31]), pos=np.array(pos, dtype=int), cves=cves))
snaps = [s for s in snaps if len(s["pos"])]
pair_cve = [c for s in snaps for c in s["cves"]]; pair_per = np.array([s["per"] for s in snaps for _ in s["cves"]]); NP = len(pair_cve)

def incl(s, pos, n):
    v = np.sort(s[~np.isnan(s)]); sp = s[pos]; ok = ~np.isnan(sp)
    lo = np.searchsorted(v, sp, "left"); hi = np.searchsorted(v, sp, "right"); above = len(v) - hi; ties = np.maximum(hi - lo, 1)
    out = np.zeros((len(pos), len(KL)))
    for j, kl in enumerate(KL):
        k = int(kl[1:]) if kl[0] == "k" else max(1, round(n * float(kl[1:]) / 100))
        out[:, j] = np.where(ok, np.clip((k - above) / ties, 0, 1), 0.0)
    return out
run = lambda tf: np.vstack([incl(tf(s), s["pos"], len(s["s"])) for s in snaps])
rng = np.random.default_rng(a.seed)
def rand_mask(s, by_age):
    m = np.zeros(len(s["s"]), dtype=bool)
    groups = [np.flatnonzero(s["bucket"] == b) for b in range(3)] if by_age else [np.arange(len(s["s"]))]
    for g in groups:
        n_miss = int(s["nvd_miss"][g].sum())
        if n_miss: m[rng.choice(g, n_miss, replace=False)] = True
    return m
def avg(by_age):
    acc = 0
    for _ in range(a.reps): acc = acc + run(lambda s: np.where(rand_mask(s, by_age), np.nan, s["s"]))
    return acc / a.reps

R = {"full": run(lambda s: s["s"]),
     "nvd_real": run(lambda s: np.where(s["nvd_miss"], np.nan, s["s"])),
     "nvd_age": avg(True), "nvd_rand": avg(False),
     "any_real": run(lambda s: np.where(s["any_miss"], np.nan, s["s"])),
     "val_real": run(lambda s: np.where(s["any_miss"], s["s"], s["any_t"])),
     "both_real": run(lambda s: s["any_t"])}
share = {}   # share missing: of all records and of positive pairs, by period
for pn in ("all", "pre", "y2024", "y2025", "y2026"):
    SS = [s for s in snaps if pn == "all" or s["per"] == pn]
    for nm, key in (("nvd", "nvd_miss"), ("any", "any_miss")):
        share[(pn, nm)] = (sum(int(s[key].sum()) for s in SS) / max(1, sum(len(s["s"]) for s in SS)),
                           sum(int(s[key][s["pos"]].sum()) for s in SS) / max(1, sum(len(s["pos"]) for s in SS)))
    for b, lab in enumerate(("0-7", "8-30", "31-90")):
        share[(pn, "nvd_" + lab)] = (sum(int((s["nvd_miss"] & (s["bucket"] == b)).sum()) for s in SS) / max(1, sum(int((s["bucket"] == b).sum()) for s in SS)), np.nan)

brng = np.random.default_rng(a.seed + 1)
DUMP = {}
def est(x, sel, key=None):
    x = x[sel]; ids = np.unique(np.array(pair_cve)[sel], return_inverse=True)[1]; M = ids.max() + 1
    num = np.bincount(ids, weights=x, minlength=M); cnt = np.bincount(ids, minlength=M).astype(float)
    v = np.empty(a.boot)
    for b0 in range(0, a.boot, 500):      # in chunks, to bound memory use
        bi = brng.integers(0, M, size=(min(500, a.boot - b0), M)); v[b0:b0 + len(bi)] = num[bi].sum(1) / cnt[bi].sum(1)
    if key: DUMP["bs|" + key] = v.copy(); DUMP["pt|" + key] = np.float64(x.mean())
    return round(float(x.mean()), 4), round(float(np.quantile(v, .025)), 4), round(float(np.quantile(v, .975)), 4), int(sel.sum()), int(M)

OUT.mkdir(parents=True, exist_ok=True)
with open(OUT / "sim02_conditions.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "k", "condition", "pos_pairs", "pos_unique_cve", "share_entries_missing", "share_pos_missing", "coverage", "regret", "lo", "hi"])
    for pn in ("all", "pre", "y2024", "y2025", "y2026"):
        sel = np.ones(NP, bool) if pn == "all" else pair_per == pn
        for j, kl in enumerate(KL):
            for cnd in R:
                sh = share[(pn, "any" if cnd == "any_real" else "nvd")] if cnd in ("nvd_real", "nvd_age", "nvd_rand", "any_real") else ("", "")
                reg, lo, hi, n, m = est(R["full"][:, j] - R[cnd][:, j], sel)
                w.writerow([pn, kl, cnd, n, m, sh[0] if sh[0] == "" else round(sh[0], 4), sh[1] if sh[1] == "" else round(sh[1], 4),
                            round(float(R[cnd][sel, j].mean()), 4), reg, lo, hi])
with open(OUT / "sim02_contrasts.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "k", "contrast", "value", "lo", "hi"])
    C = [("real - random (same rate)", "nvd_rand", "nvd_real"), ("age-matched random - random  [explained by age]", "nvd_rand", "nvd_age"),
         ("real - age-matched random  [not explained by age]", "nvd_age", "nvd_real"), ("regret(val_real) - regret(any_real)", "any_real", "val_real"),
         ("regret(nvd_real) - regret(val_real)  [T7]", "val_real", "nvd_real")]
    for pn in ("all", "pre", "y2024", "y2025", "y2026"):
        sel = np.ones(NP, bool) if pn == "all" else pair_per == pn
        for j, kl in enumerate(KL):
            for name, hi_c, lo_c in C:      # regret(lo_c) - regret(hi_c) = coverage(hi_c) - coverage(lo_c)
                v, lo, hi, _, _ = est(R[hi_c][:, j] - R[lo_c][:, j], sel, f"{pn}|{kl}|{hi_c}-{lo_c}"); w.writerow([pn, kl, name, v, lo, hi])
with open(OUT / "sim02_missing_shares.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["period", "what", "share_entries_missing", "share_pos_missing"])
    for (pn, nm), (x, y) in share.items(): w.writerow([pn, nm, round(x, 4), "" if y != y else round(y, 4)])
if a.dump: np.savez_compressed(a.dump, **DUMP)
print("pairs", NP, "unique CVE", len(set(pair_cve)), "coverage_full", dict(zip(KL, np.round(R["full"].mean(0), 4))))
