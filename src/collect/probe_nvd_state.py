"""Pilot probe 04 (pilot phase; not used for the results in the article): completeness and timeliness of NVD records in a random sample.

Sampling frame: CVEs present in the EPSS file of date B but not of date A (they entered between the two dates).
Steps: draw n CVEs -> get publication dates from cvelistV5 -> read the NVD record as it actually appeared
       at publication date + offset days, from the git history of the mirror fkie-cad/nvd-json-data-feeds.
Measured at each offset: record exists in the NVD, any CVSS, CVSS from the NVD (nvd@nist.gov), CWE, CPE.
Groups: published before or after the cutoff.
Output: results/tables/probe04_nvd_state_records.csv and probe04_nvd_state_summary.csv

Usage: python3 src/collect/probe_nvd_state.py --a 2023-11-01 --b 2024-04-01 --n 400 --seed 20261214 --cutoff 2024-02-12 --offsets 7 30 90
"""
import argparse, csv, gzip, json, pathlib, random, datetime as dt, urllib.request, urllib.error, concurrent.futures as cf

ROOT = pathlib.Path(__file__).resolve().parents[2]
ap = argparse.ArgumentParser()
ap.add_argument("--a"); ap.add_argument("--b"); ap.add_argument("--n", type=int); ap.add_argument("--seed", type=int)
ap.add_argument("--cutoff"); ap.add_argument("--offsets", type=int, nargs="+")
a = ap.parse_args()
RAW = ROOT / "data/raw/probe04"; (RAW / "cvelist").mkdir(parents=True, exist_ok=True); (RAW / "nvd").mkdir(exist_ok=True)

def ids(d):
    with gzip.open(ROOT / f"data/raw/epss/epss_scores-{d}.csv.gz", "rt") as f:
        return {l.split(",")[0] for l in f if l.startswith("CVE-")}

def get(url, path=None):
    if path and path.exists():
        b = path.read_bytes(); return None if b == b"404" else b
    try:
        b = urllib.request.urlopen(url, timeout=30).read()
    except urllib.error.HTTPError as e:
        if e.code != 404: raise
        b = None
    if path: path.write_bytes(b if b is not None else b"404")
    return b

frame = sorted(ids(a.b) - ids(a.a))
random.seed(a.seed); sample = random.sample(frame, a.n)

def cvelist(cve):
    _, y, n = cve.split("-")
    b = get(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{(n[:-3] or '0')}xxx/{cve}.json", RAW / "cvelist" / f"{cve}.json")
    if not b: return cve, None, None
    j = json.loads(b); m = j["cveMetadata"]
    cna_cvss = any(k.startswith("cvss") for x in j["containers"].get("cna", {}).get("metrics", []) for k in x)
    return cve, (m.get("datePublished") or "")[:10] if m.get("state") == "PUBLISHED" else None, cna_cvss

with cf.ThreadPoolExecutor(12) as ex: meta = list(ex.map(cvelist, sample))
A, B = dt.date.fromisoformat(a.a), dt.date.fromisoformat(a.b)
keep = [(c, dt.date.fromisoformat(p), k) for c, p, k in meta if p and A <= dt.date.fromisoformat(p) < B]

# sha of the last commit before the end of each target day (one GitHub API call per day, cached)
cache = RAW / "sha_by_date.json"
shas = json.loads(cache.read_text()) if cache.exists() else {}
def sha(day):
    k = day.isoformat()
    if k not in shas:
        r = json.loads(get(f"https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/commits?until={k}T23:59:59Z&per_page=1"))
        shas[k] = r[0]["sha"]; cache.write_text(json.dumps(shas))
    return shas[k]
# round the target day to the next Wednesday to limit API calls (weekly grid)
def grid(day): return day + dt.timedelta(days=(2 - day.weekday()) % 7)
days = sorted({grid(p + dt.timedelta(days=o)) for _, p, _ in keep for o in a.offsets})
print("frame", len(frame), "sample", len(sample), "published in window", len(keep), "snapshot days", len(days))
for d in days: sha(d)

def state(job):
    cve, pub, cna, off = job
    d = grid(pub + dt.timedelta(days=off)); _, y, n = cve.split("-")
    b = get(f"https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/{shas[d.isoformat()]}/CVE-{y}/CVE-{y}-{n[:-2]}xx/{cve}.json",
            RAW / "nvd" / f"{cve}@{d}.json")
    row = dict(cve=cve, published=pub.isoformat(), group="pre" if pub < dt.date.fromisoformat(a.cutoff) else "post",
               cna_cvss_now=int(bool(cna)), offset=off, snapshot=d.isoformat(), in_nvd=0, status="", any_cvss=0, nvd_cvss=0, cwe=0, cpe=0)
    if b:
        j = json.loads(b); j = j.get("cve", j)
        ms = [m for k, v in j.get("metrics", {}).items() if k.startswith("cvssMetric") for m in v]
        cw = [x["value"] for w in j.get("weaknesses", []) for x in w.get("description", [])]
        row.update(in_nvd=1, status=j.get("vulnStatus", ""), any_cvss=int(bool(ms)),
                   nvd_cvss=int(any(m.get("source") == "nvd@nist.gov" for m in ms)),
                   cwe=int(any(c.startswith("CWE-") for c in cw)), cpe=int(bool(j.get("configurations"))))
    return row

jobs = [(c, p, k, o) for c, p, k in keep for o in a.offsets]
with cf.ThreadPoolExecutor(12) as ex: rows = list(ex.map(state, jobs))
with open(ROOT / "results/tables/probe04_nvd_state_records.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
out = ROOT / "results/tables/probe04_nvd_state_summary.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["group", "offset_days", "n", "in_nvd", "any_cvss", "nvd_cvss", "cwe", "cpe"])
    for g in ("pre", "post"):
        for o in a.offsets:
            s = [r for r in rows if r["group"] == g and r["offset"] == o]
            if s: w.writerow([g, o, len(s)] + [round(sum(r[k] for r in s) / len(s), 3) for k in ("in_nvd", "any_cvss", "nvd_cvss", "cwe", "cpe")])
print(open(out).read())
