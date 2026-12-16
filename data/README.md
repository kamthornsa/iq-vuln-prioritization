# Inputs (not redistributed)

All inputs are public. Download them into the folders below; the scripts read them from there.

| Input | Where to get it | Folder |
|---|---|---|
| NVD record states from 2023-11-01 | daily tags of the Git mirror `fkie-cad/nvd-json-data-feeds` (reference tag used: 2026-12-14) | built into `data/interim/nvd_states_v2/` by `src/collect/build_nvd_states.py` |
| NVD change history, 2023-03-08 to 2023-10-25 | NVD CVE change-history API | `data/raw/nvd_history/`, then `src/collect/build_states_from_history.py` |
| EPSS daily scores | `https://epss.empiricalsecurity.com/epss_scores-YYYY-MM-DD.csv.gz`, one file per Wednesday from 2023-03-08 to 2026-11-11 (193 files) | `data/raw/epss/` |
| CISA KEV catalog | `cisagov/kev-data` on GitHub (catalog 2026.12.11) | `data/raw/kev/known_exploited_vulnerabilities.json` |
| VulnCheck KEV (robustness check only) | VulnCheck, free account required; subject to VulnCheck's terms | `data/raw/vulncheck_kev/` |

No API key is stored in this repository. Scripts that call an API read the key from an environment variable.
