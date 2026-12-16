"""Figures 1 and 2 of the manuscript, to the artwork guidelines of the target journal
(Springer): 174 mm wide, lettering 8 pt or larger, sans serif, no title or caption inside the artwork.

Usage: python src/experiments/make_figures.py [output_dir]
Reads results/tables/pilot_v3_weekly.csv (184 weekly snapshots from the final run).
Fig. 3 reads pilot_v3_policies_final.csv, tie_blocks_summary.csv and probe07_epss_topk_robust_final.csv.
Writes Fig1, Fig2 and Fig3 as .pdf (for pdfLaTeX), .eps (for submission) and .png (600 dpi).
"""
import sys
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import pandas as pd
from matplotlib.patches import FancyBboxPatch

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "figures"
OUT.mkdir(parents=True, exist_ok=True)
SPLIT = pd.Timestamp("2024-02-15")          # split date (config: study.split_date)
NIST_CHANGE = pd.Timestamp("2026-04-15")    # NIST change of NVD operations
W_IN = 174 / 25.4                           # full text width of the journal
BASE, SMALL = 9, 8                          # lettering sizes in points

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Arial", "Helvetica", "Liberation Sans", "Arimo", "DejaVu Sans"],
    "font.size": BASE, "axes.labelsize": BASE, "xtick.labelsize": SMALL, "ytick.labelsize": SMALL,
    "axes.spines.top": False, "axes.spines.right": False, "xtick.direction": "out", "ytick.direction": "out",
    "savefig.dpi": 600, "figure.dpi": 100, "pdf.fonttype": 42, "ps.fonttype": 42,
})
INK, EDGE, FILL, GREY = "#1A1A1A", "#4A4A4A", "#F3F3F3", "#5F5F5F"
C_NVD, C_ANY, C_EPSS, NEW, NEWFILL = "#B5371F", "#1F5F8B", "#5F5F5F", "#1F5F8B", "#EAF2F8"


def save(fig, stem):
    for ext in ("pdf", "eps", "png"):
        fig.savefig(OUT / f"{stem}.{ext}")
    return fig


def fig1():
    fig = plt.figure(figsize=(W_IN, 4.0))
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 10); ax.set_ylim(0.55, 6.0); ax.axis("off")
    lh = 0.235

    def box(x0, x1, yc, h, head, body, new=False):
        ax.add_patch(FancyBboxPatch((x0, yc - h / 2), x1 - x0, h, boxstyle="round,pad=0,rounding_size=0.08",
                                    fc=NEWFILL if new else FILL, ec=NEW if new else EDGE, lw=1.1,
                                    ls=(0, (4, 2)) if new else "-"))
        nh, nb = head.count("\n") + 1, body.count("\n") + 1
        top = yc + (nh + nb) * lh / 2 + 0.05
        ax.text((x0 + x1) / 2, top, head, ha="center", va="top", fontsize=BASE, fontweight="bold", color=INK, linespacing=1.15)
        ax.text((x0 + x1) / 2, top - nh * lh - 0.10, body, ha="center", va="top", fontsize=SMALL, color=INK, linespacing=1.15)

    def arrow(p0, p1, color=EDGE):
        ax.annotate("", xy=p1, xytext=p0, arrowprops=dict(arrowstyle="-|>", color=color, lw=1.2,
                                                          shrinkA=0, shrinkB=0, mutation_scale=11))
    y, xm = 1.55, 5.75
    box(0.08, 2.00, y, 1.75, "External shock", "NVD enrichment\nslowdown (from\nFebruary 2024)")
    box(2.50, 4.90, y, 1.75, "Information quality\nof the primary\nsource (NVD)", "completeness, timeliness,\nconsistency of scores")
    box(6.60, 9.92, y, 1.75, "Decision quality", "coverage of later-exploited\nvulnerabilities under a budget")
    box(4.05, 7.45, 5.30, 1.05, "Policy structure (moderator)", "single source vs. fallback sources")
    box(7.05, 9.92, 3.70, 1.50, "Independence of the\nfallback source from\nthe primary source", "(moderator)", new=True)
    arrow((2.00, y), (2.50, y)); arrow((4.90, y), (6.60, y))
    arrow((xm, 4.775), (xm, y + 0.07)); arrow((7.05, 3.70), (xm + 0.06, 3.70), color=NEW)
    ax.text(xm, y - 0.17, "P1 (T7), P5 (T6)", ha="center", va="top", fontsize=SMALL, color=INK)
    ax.text(xm - 0.12, 4.30, "P2 (T1–T3)", ha="right", va="center", fontsize=SMALL, color=INK)
    ax.text((7.05 + xm) / 2, 3.82, "P7 (T4, T5)", ha="center", va="bottom", fontsize=SMALL, color=NEW)
    return save(fig, "Fig1")


def fig2():
    wk = pd.read_csv(ROOT / "results" / "tables" / "pilot_v3_weekly.csv", parse_dates=["snapshot"])
    x = wk.snapshot
    recon_end = wk.loc[wk.source == "mirror", "snapshot"].min()
    first = lambda m: wk.loc[wk.epss_model == m, "snapshot"].min()
    events = [(SPLIT, "Slowdown\n(split date)", "center", 0, "-", 0),
              (first("v2025.03.14"), "EPSS model\nv2025.03.14", "center", 0, ":", 0),
              (NIST_CHANGE, "NIST changes\nNVD operations", "right", 3, "-", 0),
              (first("v2026.06.15"), "EPSS model v2026.06.15", "right", 3, ":", 1)]
    fig, (ax, bx) = plt.subplots(2, 1, figsize=(W_IN, 4.5), sharex=True,
                                 gridspec_kw=dict(height_ratios=[2.6, 1], hspace=0.12))
    fig.subplots_adjust(left=0.10, right=0.785, top=0.85, bottom=0.14)
    for a in (ax, bx):
        a.axvspan(x.min(), recon_end, color="#EFEFEF", lw=0, zorder=0)
    ax.plot(x, wk.c_epss, color=C_EPSS, lw=1.0, ls=(0, (1, 1.5)), zorder=2)
    ax.plot(x, wk.c_any, color=C_ANY, lw=1.3, ls=(0, (5, 2)), zorder=3)
    ax.plot(x, wk.c_nvd, color=C_NVD, lw=1.8, zorder=4)
    ax.set_ylim(-0.03, 1.04); ax.set_yticks([0, .25, .5, .75, 1.0])
    ax.set_ylabel("Share of candidates with a score")
    xr = x.max() + pd.Timedelta(days=12)
    ax.text(xr, wk.c_epss.iloc[-1] + 0.045, "EPSS", color=C_EPSS, va="center", ha="left")
    ax.text(xr, wk.c_any.iloc[-1] - 0.055, "CVSS, any publisher", color=C_ANY, va="center", ha="left")
    ax.text(xr, wk.c_nvd.iloc[-1], "CVSS, NVD", color=C_NVD, va="center", ha="left", fontweight="bold")
    for d, lab, ha, off, ls, row in events:
        for a in (ax, bx):
            a.axvline(d, color="#3A3A3A", lw=0.7, ls=ls, zorder=1)
        ax.annotate(lab, (d, 1.0), xycoords=("data", "axes fraction"), xytext=(off, 4 + row * 21),
                    textcoords="offset points", ha=ha, va="bottom", fontsize=SMALL, color="#3A3A3A", linespacing=1.05)
    ax.text(x.min() + pd.Timedelta(days=8), 0.03, "NVD state reconstructed\nfrom change history",
            fontsize=SMALL, color=GREY, va="bottom")
    bx.plot(x, wk.n_Vt / 1e3, color="#222222", lw=1.2)
    bx.set_ylim(0, 33); bx.set_yticks([0, 10, 20, 30]); bx.set_yticklabels(["0", "10k", "20k", "30k"])
    bx.set_ylabel("Candidates\nper week")
    bx.set_xlim(x.min() - pd.Timedelta(days=10), x.max() + pd.Timedelta(days=10))
    bx.xaxis.set_major_locator(mdates.MonthLocator(bymonth=[1, 7]))
    bx.xaxis.set_major_formatter(mdates.DateFormatter("%b\n%Y"))
    bx.set_xlabel("Decision week (weekly snapshot)")
    fig.align_ylabels([ax, bx])
    for a, s in ((ax, "a"), (bx, "b")):
        a.text(-0.125, 1.02, s, transform=a.transAxes, fontsize=BASE + 1, fontweight="bold", va="bottom", ha="left")
    return save(fig, "Fig2")


def fig3():
    T = ROOT / "results" / "tables"
    pol = pd.read_csv(T / "pilot_v3_policies_final.csv"); pol = pol[(pol.H == 90) & (pol.k == "p5")]
    ep = pd.read_csv(T / "probe07_epss_topk_robust_final.csv"); ep = ep[(ep["sample"] == "excl_ever_exploited") & (ep.group == "all")].set_index("segment")
    tb = pd.read_csv(T / "tie_blocks_summary.csv"); tb = tb[tb.budget == "p5"].set_index(["period", "policy"])
    fig = plt.figure(figsize=(W_IN, 2.95))
    gs = fig.add_gridspec(1, 3, width_ratios=[1.2, 0.95, 1.25], left=0.08, right=0.995, top=0.93, bottom=0.25, wspace=0.42)
    ax = fig.add_subplot(gs[0]); bx = fig.add_subplot(gs[1], sharey=ax); cx = fig.add_subplot(gs[2])
    # a: coverage with 95% intervals, before (open) and after (filled)
    names = [("cov_B1_nvd", "Single\nsource\n(NVD)", C_NVD), ("cov_B1_any", "Fallback\nsources", C_ANY), ("cov_B2_epss", "EPSS", C_EPSS)]
    for i, (m, _, col) in enumerate(names):
        for per, dx, fc in (("pre", -0.17, "white"), ("post", 0.17, col)):
            r = pol[(pol.period == per) & (pol.measure == m)].iloc[0]
            ax.errorbar(i + dx, r.value, yerr=[[r.value - r.lo], [r.hi - r.value]], fmt="o", ms=5.5, mfc=fc, mec=col, mew=1.3,
                        ecolor=col, elinewidth=1.2, capsize=2.5, zorder=3)
    ax.set_xticks(range(3)); ax.set_xticklabels([n for _, n, _ in names]); ax.set_xlim(-0.55, 2.55)
    ax.set_ylim(-0.02, 0.60); ax.set_yticks([0, 0.2, 0.4, 0.6]); ax.set_ylabel("Coverage at a 5% budget")
    h = [plt.Line2D([], [], ls="", marker="o", ms=5.5, mfc=f, mec=INK, mew=1.3) for f in ("white", INK)]
    ax.legend(h, ["before", "after"], loc="upper left", frameon=False, fontsize=SMALL, handletextpad=0.2, borderaxespad=0.1, labelspacing=0.3)
    # b: range over tie-breaking rules, tick at the expected value
    for j, per in enumerate(("pre", "post")):
        for p, dx, col in (("B1_nvd", -0.17, C_NVD), ("B1_any", 0.17, C_ANY)):
            r = tb.loc[(per, p)]; tint = {"B1_nvd": "#DEA59A", "B1_any": "#9AB7CB"}
            bx.plot([j + dx] * 2, [r.coverage_min, r.coverage_max], color=tint[p], lw=5, solid_capstyle="butt", zorder=2)
            bx.plot([j + dx - 0.11, j + dx + 0.11], [r.coverage_expected] * 2, color=col, lw=1.8, zorder=3)
    bx.set_xticks([0, 1]); bx.set_xticklabels(["Before", "After"]); bx.set_xlim(-0.6, 1.6)
    plt.setp(bx.get_yticklabels(), visible=False)
    h = [plt.Line2D([], [], color=c, lw=5, solid_capstyle="butt") for c in ("#DEA59A", "#9AB7CB")]
    bx.legend(h, ["single source", "fallback sources"], loc="upper right", frameon=False, fontsize=SMALL, handlelength=0.9, handletextpad=0.5, borderaxespad=0.1, labelspacing=0.3)
    # c: effect of an NVD analysis on EPSS top-5% membership, by EPSS model
    segs = [("pre_v2023.03.01", "2023\nmodel,\nbefore"), ("post_v2023.03.01", "2023\nmodel,\nafter"), ("post_v2025.03.14", "2025\nmodel"), ("post_v2026.06.15", "2026\nmodel")]
    cx.axhline(0, color=EDGE, lw=0.7, zorder=1)
    for i, (s, _) in enumerate(segs):
        r = ep.loc[s]
        cx.errorbar(i, r.effect_top5, yerr=[[r.effect_top5 - r.lo], [r.hi - r.effect_top5]], fmt="s", ms=5, mfc=C_EPSS, mec=C_EPSS,
                    ecolor=C_EPSS, elinewidth=1.2, capsize=2.5, zorder=3)
    cx.set_xticks(range(4)); cx.set_xticklabels([n for _, n in segs]); cx.set_xlim(-0.5, 3.5)
    cx.set_ylim(-0.03, 0.10); cx.set_yticks([0, 0.05, 0.10]); cx.set_ylabel("Effect of NVD analysis on\nprobability of EPSS top 5%")
    for a, s, dx in ((ax, "a", -0.27), (bx, "b", -0.10), (cx, "c", -0.36)):
        a.text(dx, 1.03, s, transform=a.transAxes, fontsize=BASE + 1, fontweight="bold", va="bottom", ha="left")
    return save(fig, "Fig3")


if __name__ == "__main__":
    fig1(); fig2(); fig3(); print("written to", OUT)
