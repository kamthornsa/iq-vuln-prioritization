"""Final run of the main set: reads the top section of config/params.yaml and calls the scripts of the primary tests T1 to T7.

Order  1) pilot_v3_preext (T1, T2; outcome = CISA KEV and VulnCheck KEV)   2) pilot_v3_did (T3; both outcomes)
       3) probe_epss_topk_robust (T4, T5)                                   4) sim_real_missingness (T6, T7)
Output results/tables/*_final*.csv, results/tables/final/sim02_*.csv, bootstrap replicates in data/interim/final/*.npz
Note:  the called scripts read the study period and H from the pilot section of the config; this script checks that it agrees with the top section before running.
Usage: python3 src/experiments/run_final.py [--only preext did robust sim]
"""
import argparse, pathlib, re, subprocess, sys, time
ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser(); ap.add_argument("--only", nargs="*", default=["preext", "did", "robust", "sim"]); a = ap.parse_args()
txt = (ROOT / "config/params.yaml").read_text(encoding="utf-8"); top, pil = txt.split("\npilot:")
g = lambda s, k: re.search(rf"^\s*{k}:\s*([^\s#]+)", s, re.M).group(1)
START, END, SPLIT = g(top, "start"), g(top, "end"), g(top, "split_date")
H, PCT, BOOT, SEED = g(top, "horizon_H_days"), g(top, "budget_pct_primary"), g(top, "bootstrap_reps"), g(top, "random_seed")
PCT2 = re.search(r"budget_pct_secondary:\s*\[([^\]]+)\]", top).group(1).replace(",", " ").split()
assert g(pil, "pre_extension_start") == START and g(pil, "end") == END and g(top, "candidate_window_W_days") == g(pil, "candidate_window_W_days"), "the pilot section of the config does not match the top section"
assert H == "90" and "90" in re.search(r"horizon_H_days:\s*\[([^\]]+)\]", pil).group(1)
D = ROOT / "data/interim/final"; D.mkdir(parents=True, exist_ok=True); (ROOT / "results/tables/final").mkdir(parents=True, exist_ok=True)
E = str(ROOT / "src/experiments"); common = ["--split", SPLIT, "--boot", BOOT, "--seed", SEED]; pct = ["--pct"] + PCT2 + [PCT]
jobs = {"preext": [[f"{E}/pilot_v3_preext.py", *common, *pct, "--tag", "final", "--dump", str(D / "preext_kev.npz")],
                   [f"{E}/pilot_v3_preext.py", *common, *pct, "--label", "vulncheck", "--tag", "final_vulncheck", "--dump", str(D / "preext_vulncheck.npz")]],
        "did": [[f"{E}/pilot_v3_did.py", *common, *pct, "--H", H, "--label", lab, "--tag", "final", "--dump", str(D / f"did_{lab}.npz")] for lab in ("kev", "vulncheck")],
        "robust": [[f"{E}/probe_epss_topk_robust.py", *common, "--tag", "final", "--dump", str(D / "robust.npz")]],
        "sim": [[f"{E}/sim_real_missingness.py", "--H", H, "--reps", "100", "--boot", BOOT, "--seed", SEED, "--split", SPLIT, *pct,
                 "--out", str(ROOT / "results/tables/final"), "--dump", str(D / "sim.npz")]]}
print("config:", dict(start=START, end=END, split=SPLIT, H=H, pct=PCT, pct2=PCT2, boot=BOOT, seed=SEED), flush=True)
for name in a.only:
    for cmd in jobs[name]:
        t0 = time.time(); print("\n>>>", " ".join(cmd[0:1] + cmd[1:]).replace(str(ROOT) + "/", ""), flush=True)
        r = subprocess.run([sys.executable, *cmd], capture_output=True, text=True)
        print(r.stdout[-3000:], flush=True)
        if r.returncode: print("FAILED\n" + r.stderr[-3000:], flush=True); sys.exit(1)
        print("done in %.0f s" % (time.time() - t0), flush=True)
print("\nALL DONE", flush=True)
