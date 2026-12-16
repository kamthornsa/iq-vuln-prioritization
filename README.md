# Code and result tables for "Information Quality and Vulnerability Prioritization: Evidence from the NVD Enrichment Slowdown"

Anonymous repository for double-anonymous peer review.

This repository holds the code and the result tables of a study that reconstructs what public vulnerability
sources showed at 184 weekly decision points (March 2023 to September 2026), replays simple ranking policies
under a fixed remediation budget, and measures how the slowdown of NVD enrichment affected the decisions.

## Contents

| Path | Content |
|---|---|
| `config/params.yaml` | every parameter of the study (period, split date, window, horizon, budgets, bootstrap, seed) |
| `src/collect/` | builds weekly record states from the public inputs |
| `src/experiments/` | policies, tests, robustness checks, simulation, figures |
| `results/tables/` | result tables behind the tables and figures of the article |
| `results/figures/` | Fig. 1 to Fig. 3 |
| `data/README.md` | where to download the inputs; the inputs themselves are not redistributed |

## Reproducing the results

1. Download the inputs as described in `data/README.md`.
2. Build the weekly states: `python src/collect/build_nvd_states.py <work folder>` and `python src/collect/build_states_from_history.py`.
3. Run the pre-specified tests: `python src/experiments/run_final.py`, then `python src/experiments/final_summary.py` (writes `results/tables/final_primary_tests.csv`).
4. Confirmation period: `python src/collect/build_nvd_states_confirm.py`, then `python src/experiments/confirm_h30.py`.
5. Robustness: `python src/experiments/run_robustness.py`; ties: `tie_blocks.py`, `tie_blocks_groups.py`; weekly regression: `its_weekly.py`.
6. Figures: `python src/experiments/make_figures.py`.

Requirements: Python 3.10 or later with numpy, pandas and matplotlib. Bootstrap: 10,000 replicates, seed 20261214.

## Mapping from the article to the files

| Article | Script | Result table |
|---|---|---|
| Completeness over time (Fig. 2) | `pilot_v3_preext.py`, `make_figures.py` | `pilot_v3_weekly.csv` |
| Main results (Fig. 3) | `make_figures.py` | `pilot_v3_policies_final.csv`, `tie_blocks_summary.csv`, `probe07_epss_topk_robust_final.csv` |
| Coverage of policies, T1, T2 | `pilot_v3_preext.py` | `pilot_v3_policies_final.csv` |
| Difference-in-differences, T3 | `pilot_v3_did.py` | `pilot_v3_did_kev_final.csv` |
| EPSS dependence on NVD analysis, T4, T5 | `probe_epss_topk_robust.py` | `probe07_epss_topk_robust_final.csv` |
| Controlled removal of scores, T6, T7 | `sim_real_missingness.py` | `final/sim02_*.csv` |
| Summary of primary tests | `final_summary.py` | `final_primary_tests.csv` |
| Confirmation period | `confirm_h30.py` | `confirm_h30.csv`, `confirm_h30_weekly.csv` |
| Tied scores | `tie_blocks.py`, `tie_blocks_groups.py` | `tie_blocks_*.csv` |
| Robustness | `run_robustness.py` | `robust/` |
| Weekly regression | `its_weekly.py` | `its_weekly.csv`, `its_weekly_data.csv` |

## What is not here

- The public inputs (NVD, EPSS, CISA KEV): they are available from their publishers.
- Results computed with VulnCheck KEV as the outcome: withheld until the terms of that source have been checked. The scripts reproduce them for anyone who holds the file (`--label vulncheck`).
- Nothing else is withheld. The scripts `pilot_v3_preext.py` and `pilot_v3_did.py` keep the prefix `pilot_` from the development history; `run_final.py` calls them for the final run. Scripts whose docstring begins with "pilot phase" are exploratory steps that led to the final design; they are kept for transparency and their results are not reported in the article.


## Licence

Code: MIT (see `LICENSE`). Result tables: CC BY 4.0.
