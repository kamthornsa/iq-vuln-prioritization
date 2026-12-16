"""สร้างสถานะ NVD ของชุดยืนยัน (D19): snapshot รายสัปดาห์ตั้งแต่ confirmation.start ถึง snapshot สุดท้ายที่ t + H <= data_cutoff

ใช้โค้ดของ build_nvd_states.py ทั้งหมด เปลี่ยนเพียงช่วงวันที่ (อ่านจากส่วน confirmation ของ config) และโฟลเดอร์ผล
ผล: data/interim/nvd_states_confirm/<t>.csv  (แยกจาก nvd_states_v2 เพื่อไม่ให้ปนกับชุดหลัก)
ใช้: python3 src/collect/build_nvd_states_confirm.py <work folder> [จำนวน snapshot ต่อการรัน]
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
