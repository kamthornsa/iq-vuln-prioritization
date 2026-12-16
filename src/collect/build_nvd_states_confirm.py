"""Build NVD record states for the confirmation period: weekly snapshots from confirmation.start to the last snapshot with t + H <= data_cutoff.

Runs the code of build_nvd_states.py unchanged except for the date range (read from the confirmation section of the config) and the output folder.
Output: data/interim/nvd_states_confirm/<t>.csv  (kept apart from nvd_states_v2 so that the two sets are not mixed)
Usage:  python3 src/collect/build_nvd_states_confirm.py <work folder> [snapshots per run]
"""
import pathlib, re, datetime as dt
HERE = pathlib.Path(__file__).resolve(); ROOT = HERE.parents[2]
cfg = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[0]
c = cfg.split("\nconfirmation:")[1].split("\npolicies:")[0]
g = lambda k: re.search(rf"^\s+{k}:\s*([^\s#]+)", c, re.M).group(1)
C_START = dt.date.fromisoformat(g("start")); C_H = int(g("horizon_H_days")); CUT = dt.date.fromisoformat(g("data_cutoff"))
C_END = C_START + dt.timedelta(days=7 * (((CUT - dt.timedelta(days=C_H)) - C_START).days // 7))
src = (HERE.parent / "build_nvd_states.py").read_text(encoding="utf-8")
a = "START, END, W = pilot_cfg()"; b = 'OUT = ROOT / "data/interim/nvd_states_v2"'
assert a in src and b in src
src = src.replace(a, "W = pilot_cfg()[2]; START, END = C_START, C_END").replace(b, 'OUT = ROOT / "data/interim/nvd_states_confirm"')
print("confirmation snapshots", C_START, "to", C_END, flush=True)
exec(compile(src, str(HERE.parent / "build_nvd_states.py"), "exec"))
