"""Robustness checks of the primary tests, as listed in the analysis plan before the final run.

Neither the analysis scripts nor the config are edited: the source of each script is read, one marked fragment is replaced
(an assert checks that the fragment occurs exactly once), and the patched source is executed.
T1, T2 (pilot_v3_preext) and T3 (pilot_v3_did):  W = 60 | split date -4 and +4 weeks | first snapshot of each new EPSS model removed |
                                                 7% of CNA scores deleted in the reconstructed period | mirror-only period
T4, T5 (probe_epss_topk_robust):                 top 1% | 14-day window | bootstrap over weeks
T6, T7 (sim_real_missingness):                   three other random seeds
Not run: W = 180 (the stored states hold only CVEs published within 90 days, so every snapshot would have to be rebuilt).
Output: results/tables/robust/*.csv, data/interim/robust/*.npz
Usage:  python3 src/experiments/run_robustness.py [--only pre did epss sim]
"""
import argparse, pathlib, random, re, subprocess, sys, time, traceback
ROOT = pathlib.Path(__file__).resolve().parents[2]; E = ROOT / "src/experiments"
ap = argparse.ArgumentParser(); ap.add_argument("--only", nargs="*", default=["pre", "did", "epss", "sim"]); A = ap.parse_args()
top = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[0]
g = lambda k: re.search(rf"^\s*{k}:\s*([^\s#]+)", top, re.M).group(1)
SPLIT, BOOT, SEED, H = g("split_date"), g("bootstrap_reps"), g("random_seed"), g("horizon_H_days")
OUT = ROOT / "results/tables/robust"; OUT.mkdir(parents=True, exist_ok=True); D = ROOT / "data/interim/robust"; D.mkdir(parents=True, exist_ok=True)
SKIP = {"2025-03-19", "2026-06-17"}      # first snapshots under EPSS models v2025.03.14 and v2026.06.15

def rep(src, old, new):
    assert src.count(old) == 1, f"patch target found {src.count(old)} times: {old[:60]}"
    return src.replace(old, new)
P_W60 = ('if r["vuln_status"] != "Rejected" and not (', 'if r["vuln_status"] != "Rejected" and (t - dt.date.fromisoformat(r["published"])).days < 60 and not (')
P_SKIP = ("while t <= END:\n", "while t <= END:\n    if t.isoformat() in SKIP:\n        t += dt.timedelta(days=7); continue\n")
P_MIRROR = ('("pre_extension_start", "start", "end")', '("start", "start", "end")')
P_DROP_DID = ('grp[c] = "control" if cna is not None else "treated"',
              'cna = None if (t < START and RNG.random() < 0.07) else cna; grp[c] = "control" if cna is not None else "treated"')
P_OUT = {"pilot_v3_preext.py": ('ROOT / f"results/tables/pilot_v3_policies{sfx}.csv"', 'ROOT / f"results/tables/robust/preext{sfx}.csv"'),
         "pilot_v3_did.py": ('''ROOT / f"results/tables/pilot_v3_did_{a.label}{a.tag and '_' + a.tag}.csv"''', '''ROOT / f"results/tables/robust/did_{a.tag}.csv"'''),
         "probe_epss_topk_robust.py": ('''ROOT / f"results/tables/probe07_epss_topk_robust{a.tag and '_' + a.tag}.csv"''', '''ROOT / f"results/tables/robust/epss_{a.tag}.csv"''')}

def run(script, tag, args, patches, extra=None):
    t0 = time.time(); print(f"\n>>> {script} [{tag}] {' '.join(args)}", flush=True)
    src = rep((E / script).read_text(encoding="utf-8"), *P_OUT[script])
    for p in patches: src = rep(src, *p)
    argv = sys.argv; sys.argv = [script, *args, "--tag", tag, "--dump", str(D / f"{script.split('.')[0]}_{tag}.npz")]
    try:
        exec(compile(src, str(E / script), "exec"), {"__file__": str(E / script), "__name__": "__main__", "SKIP": SKIP, "RNG": random.Random(int(SEED)), **(extra or {})})
        print("done in %.0f s" % (time.time() - t0), flush=True)
    except Exception:
        print("FAILED\n" + traceback.format_exc()[-2500:], flush=True)
    finally: sys.argv = argv

base = ["--boot", BOOT, "--seed", SEED, "--pct", "1", "5"]
VAR = [("w60", SPLIT, [P_W60], []), ("split_m4w", "2024-01-18", [], []), ("split_p4w", "2024-03-14", [], []),
       ("skip_epss_change", SPLIT, [P_SKIP], []), ("drop_cna7", SPLIT, [], ["--drop-cna", "0.07"]), ("mirror_only", SPLIT, [P_MIRROR], [])]
if "pre" in A.only:
    for tag, split, pat, xa in VAR: run("pilot_v3_preext.py", tag, ["--split", split, *base, *xa], pat)
if "did" in A.only:
    for tag, split, pat, xa in VAR: run("pilot_v3_did.py", tag, ["--split", split, *base, "--H", H], pat + ([P_DROP_DID] if tag == "drop_cna7" else []))
if "sim" in A.only:
    for s in (101, 202, 303):
        t0 = time.time(); o = OUT / f"sim_seed{s}"; o.mkdir(exist_ok=True); print(f"\n>>> sim_real_missingness.py seed {s}", flush=True)
        r = subprocess.run([sys.executable, str(E / "sim_real_missingness.py"), "--H", H, "--reps", "100", "--boot", BOOT, "--seed", str(s), "--split", SPLIT,
                            "--pct", "1", "5", "--out", str(o)], capture_output=True, text=True)
        print(r.stdout[-400:], ("FAILED\n" + r.stderr[-2000:]) if r.returncode else "done in %.0f s" % (time.time() - t0), flush=True)
if "epss" in A.only:
    eb = ["--split", SPLIT, "--boot", BOOT, "--seed", SEED]
    run("probe_epss_topk_robust.py", "pct1", eb, [("round(len(R) * 5 / 100)", "round(len(R) * 1 / 100)")])
    run("probe_epss_topk_robust.py", "lag14", eb, [("prev[0] + dt.timedelta(days=7) == t", "prev[0] + dt.timedelta(days=14) == t"), ("age0 > 83", "age0 > 76"),
                                                    ("    prev = (t, m1, s1)\n", "    HIST.append((t, m1, s1)); prev = HIST[-2] if len(HIST) >= 2 else None\n")], {"HIST": []})
    run("probe_epss_topk_robust.py", "weekboot", eb,
        [("rng = np.random.default_rng(a.seed); out = []; DUMP = {}",
          "_wk = sorted({k[0] for k in cells}); _wi = {w: i for i, w in enumerate(_wk)}; WK = np.array([_wi[k[0]] for k in cells]); NW = len(_wk)\nrng = np.random.default_rng(a.seed); out = []; DUMP = {}"),
         ("r = eff(rng.multinomial(ncve, np.ones(ncve) / ncve).astype(float)[cv])", "r = eff(rng.multinomial(NW, np.ones(NW) / NW).astype(float)[WK[ce]])")])
print("\nALL DONE", flush=True)
