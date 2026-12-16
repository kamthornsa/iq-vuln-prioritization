"""Reference (hindsight) scores, first version: CVSS v3 of CVE-2023 and CVE-2024 records at the latest NVD state.

Superseded by `build_nvd_states.py --reference`, which covers every CVE year and separates publishers; kept for the pilot scripts.
Uses the latest tag of the fkie-cad mirror in the same working clone as build_nvd_states.py.
Output: data/interim/nvd_reference.csv (cve, ref_tag, nvd_cvss3, other_cvss3, vuln_status)
Usage:  python3 src/collect/build_nvd_reference.py <work folder>
"""
import csv, json, pathlib, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parents[2]; WORK = pathlib.Path(sys.argv[1]); repo = WORK / "nvd"
URL = "https://github.com/fkie-cad/nvd-json-data-feeds"
git = lambda *a: subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True, text=True).stdout
tag = sorted(l.split("refs/tags/")[1] for l in git("ls-remote", "--tags", URL).splitlines())[-1]
git("fetch", "-q", "--depth", "1", "origin", "tag", tag); git("sparse-checkout", "set", "CVE-2023", "CVE-2024"); git("checkout", "-q", tag)
n = 0
with open(ROOT / "data/interim/nvd_reference.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["cve", "ref_tag", "nvd_cvss3", "other_cvss3", "vuln_status"])
    for p in sorted(list(repo.glob("CVE-2023/*/*.json")) + list(repo.glob("CVE-2024/*/*.json"))):
        j = json.loads(p.read_text(encoding="utf-8")); j = j.get("cve", j); m = j.get("metrics", {})
        v3 = [x for k in ("cvssMetricV31", "cvssMetricV30") for x in m.get(k, [])]
        nvd = [x["cvssData"]["baseScore"] for x in v3 if x.get("source") == "nvd@nist.gov"]
        oth = [x["cvssData"]["baseScore"] for x in v3 if x.get("source") != "nvd@nist.gov"]
        w.writerow([j["id"], tag, nvd[0] if nvd else "", oth[0] if oth else "", j.get("vulnStatus", "")]); n += 1
print(tag, "records", n)
