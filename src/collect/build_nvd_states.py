"""Build NVD record states as they actually appeared at each weekly snapshot.

Source: git history of the mirror fkie-cad/nvd-json-data-feeds (one tag per day), as a partial clone without checkout.
Method, for snapshot t:
  1. tag_t = first tag of day t (if none, the latest earlier tag); tag_lo = tag of day t - (W + 1) days.
  2. CVE files in the tree of tag_t but not in tag_lo are the records that entered in the window, whatever the year in the CVE identifier.
  3. Fetch only the blobs not yet present, read their content at tag_t, and keep records whose publication date lies in (t - W, t].
  Records in Rejected status are kept (column vuln_status); the analysis scripts exclude them.
  --reference: read the latest state (latest tag) of every CVE that appears in any snapshot -> nvd_reference_v2.csv
Output: data/interim/nvd_states_v2/<t>.csv (resumable)

Usage: python3 src/collect/build_nvd_states.py <work folder> [snapshots per run | --reference]
"""
import csv, json, pathlib, subprocess, sys, datetime as dt, re, time

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORK = pathlib.Path(sys.argv[1]); ARG = sys.argv[2] if len(sys.argv) > 2 else "99"
URL = "https://github.com/fkie-cad/nvd-json-data-feeds"; repo = WORK / "nvd"
NVD, ADP = "nvd@nist.gov", "134c704f-9b21-4f2e-91b3-4a467353bcc0"   # ADP = CISA ADP (Vulnrichment)
T0 = time.time()

def pilot_cfg():
    txt = (ROOT / "config/params.yaml").read_text(encoding="utf-8").split("\npilot:")[1]
    g = lambda k: re.search(rf"^\s+{k}:\s*([^\s#]+)", txt, re.M).group(1)
    return dt.date.fromisoformat(g("start")), dt.date.fromisoformat(g("end")), int(g("candidate_window_W_days"))
START, END, W = pilot_cfg()
def git(*a, inp=None, text=True):
    return subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True, text=text, input=inp).stdout

tags_f = WORK / "tags_all.txt"
if not tags_f.exists():
    tags_f.write_text("\n".join(sorted(l.split("refs/tags/")[1] for l in git("ls-remote", "--tags", URL).splitlines())))
tags = tags_f.read_text().split()
local_tags = set(git("tag").split())
def tag_for(day):
    pre = f"v{day:%Y.%m.%d}-"
    t = next((x for x in tags if x.startswith(pre)), None) or max(x for x in tags if x < pre)
    if t not in local_tags:
        git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", "tag", t); local_tags.add(t)
    return t
def tree(tag):   # {path: blob sha}, CVE files only
    out = {}
    for l in git("ls-tree", "-r", tag).splitlines():
        meta, path = l.split("\t")
        if path.startswith("CVE-") and path.endswith(".json"): out[path] = meta.split()[2]
    return out
have = set(l.split()[0] for l in subprocess.run(["git", "cat-file", "--batch-all-objects", "--batch-check", "--unordered"],
                                                cwd=repo, capture_output=True, text=True).stdout.splitlines())
def blobs(shas):
    miss = [s for s in dict.fromkeys(shas) if s not in have]
    for i in range(0, len(miss), 4000):
        git("-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags", "--no-write-fetch-head", "--stdin",
            inp="\n".join(miss[i:i + 4000]) + "\n")
    have.update(miss)
    raw = git("cat-file", "--batch", inp=("\n".join(shas) + "\n").encode(), text=False)
    out, pos = [], 0
    for s in shas:
        nl = raw.index(b"\n", pos); size = int(raw[pos:nl].split()[2]); out.append(raw[nl + 1:nl + 1 + size]); pos = nl + 2 + size
    return out
COLS = ["cve", "published", "last_modified", "vuln_status", "source_identifier", "nvd_cvss3", "nvd_cvss4", "cna_cvss3", "cna_cvss4",
        "cna_source", "adp_cvss3", "adp_cvss4", "has_cwe", "has_cpe"]
def extract(b):
    j = json.loads(b); j = j.get("cve", j); m = j.get("metrics", {})
    v3 = [x for k in ("cvssMetricV31", "cvssMetricV30") for x in m.get(k, [])]; v4 = m.get("cvssMetricV40", [])
    def pick(lst, kind):
        for x in lst:
            s = x.get("source")
            if (kind == "nvd" and s == NVD) or (kind == "adp" and s == ADP) or (kind == "cna" and s not in (NVD, ADP)):
                return x["cvssData"]["baseScore"], s
        return "", ""
    cna3, s3 = pick(v3, "cna"); cna4, s4 = pick(v4, "cna")
    cwe = any(d["value"].startswith("CWE-") for w in j.get("weaknesses", []) for d in w.get("description", []))
    return [j["id"], j["published"][:10], j.get("lastModified", "")[:10], j.get("vulnStatus", ""), j.get("sourceIdentifier", ""),
            pick(v3, "nvd")[0], pick(v4, "nvd")[0], cna3, cna4, s3 or s4, pick(v3, "adp")[0], pick(v4, "adp")[0],
            int(cwe), int(bool(j.get("configurations")))]

OUT = ROOT / "data/interim/nvd_states_v2"; OUT.mkdir(parents=True, exist_ok=True)
if ARG == "--reference":
    paths = {}
    for f in sorted(OUT.glob("*.csv")):
        for r in csv.DictReader(open(f, encoding="utf-8")): paths[r["path"]] = 1
    tag = tags[-1]
    if tag not in local_tags: git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", "tag", tag)
    tr = tree(tag); ps = [p for p in paths if p in tr]; bl = blobs([tr[p] for p in ps])
    with open(ROOT / "data/interim/nvd_reference_v2.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["ref_tag"] + COLS)
        for b in bl: w.writerow([tag] + extract(b))
    print("reference", tag, "records", len(ps), "of", len(paths)); sys.exit()

done, t = 0, START
while t <= END and done < int(ARG) and time.time() - T0 < 130:
    out = OUT / f"{t}.csv"
    if not out.exists():
        tag, lo_tag = tag_for(t), tag_for(t - dt.timedelta(days=W + 1))
        tr, lo = tree(tag), tree(lo_tag)
        ps = [p for p in tr if p not in lo]; bl = blobs([tr[p] for p in ps]); rows = []
        for p, b in zip(ps, bl):
            e = extract(b); pub = dt.date.fromisoformat(e[1])
            if t - dt.timedelta(days=W) < pub <= t: rows.append([t.isoformat(), tag, p] + e)
        tmp = out.with_suffix(".tmp")
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(["snapshot", "tag", "path"] + COLS); w.writerows(sorted(rows, key=lambda r: r[3]))
        tmp.rename(out); done += 1
        print(t, tag, "added", len(ps), "V_t", len(rows), flush=True)
    t += dt.timedelta(days=7)
print("remaining:", sum(1 for i in range(0, (END - START).days + 1, 7) if not (OUT / f"{START + dt.timedelta(days=i)}.csv").exists()))
