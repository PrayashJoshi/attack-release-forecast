"""Draw the results figures and the tables with in-cell intervals from forecast/results/.

Run from the repository root:
    uv run --no-sync python submission/figures/make_results.py
Writes next to this file:
    fig2-stress.pdf/.png   recency minus popularity, four planned metrics x seven checks
    tab-*.tex              tabular bodies to \\input; tab-blend draws its intervals with TikZ
Every mark and number is read from the result files; none is typed here.
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
RES = HERE.parents[1] / "forecast" / "results"
load = lambda n: json.loads((RES / f"{n}.json").read_text())

# Same palette and type as make_teaser.py: blue means recency, grey means popularity.
INK, MUTED, CONTEXT, RULE, BLUE, TINT = "#1F1F1F", "#6B6B6B", "#BDBDBD", "#E3E3E3", "#0072B2", "#EDF5FB"
plt.rcParams.update({"font.family": "sans-serif", "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans"],
                     "font.size": 7.5, "pdf.fonttype": 42, "axes.linewidth": 0.6, "text.color": INK,
                     "axes.unicode_minus": True})
num = lambda v: f"{v:+.3f}".replace("-", "−")


def save(fig, name):
    fig.savefig(HERE / f"{name}.pdf")
    fig.savefig(HERE / f"{name}.png", dpi=300)
    plt.close(fig)


# ---------------------------------------------------------------- Figure 2: stress checks by metric
ROWS = [("all", "All episodes", 0), ("subtech", "Sub-technique level", 0),
        ("without_batch_links", "Batch-added links removed", 1), ("without_15.1->16.1", "Without 15.1\u219216.1 (largest step)", 1),
        ("five_plus_links", "Only episodes with 5+ new links", 1), ("without_3_best", "Without the 3 best episodes", 1),
        ("without_3_best_3_worst", "Without the 3 best and 3 worst", 1)]
GROUPS = ["Planned", "Added after the plan"]
COLS = [("r20", "Recall@20", "primary metric"), ("r10", "Recall@10", "found in the first 10"),
        ("ndcg20", "NDCG@20", "hits, weighted by rank"), ("r50", "Recall@50", "found in 50")]


def stress():
    ck = load("metric_stress")["checks"]
    W, HT, left, right, bottom, top, gap = 506, 172, 150, 2, 25, 26, 8
    pw = (W - left - right - 3 * gap) / 4
    ys, heads, y = [], [], -1.0
    for i, (_, _, grp) in enumerate(ROWS):
        if i == 0 or grp != ROWS[i - 1][2]:
            y += 1.0 if i == 0 else 1.15
            heads.append(y)
        y += 1.0
        ys.append(y)
    lo = min(ck[q][k]["ci95"][0] for q, _, _ in COLS for k, _, _ in ROWS)
    hi = max(ck[q][k]["ci95"][1] for q, _, _ in COLS for k, _, _ in ROWS)
    xl = (lo - 0.006, hi + 0.125)  # one scale for all panels; the right margin holds the values
    fig = plt.figure(figsize=(W / 72, HT / 72))
    for j, (q, name, sub) in enumerate(COLS):
        ax = fig.add_axes([(left + j * (pw + gap)) / W, bottom / HT, pw / W, (HT - bottom - top) / HT])
        ax.set_xlim(*xl); ax.set_ylim(ys[-1] + 0.6, -0.6)
        if q == "r20":
            ax.axvspan(*xl, color="#F3F3F3", lw=0, zorder=0)
        ax.axvline(0, color=INK, lw=0.6, zorder=1)
        for (k, lab, _), yy in zip(ROWS, ys):
            r = ck[q][k]
            l, h = r["ci95"]
            col = BLUE if l > 0 else (INK if h < 0 else MUTED)
            ax.plot([l, h], [yy, yy], color=col, lw=1.1, solid_capstyle="butt", zorder=2)
            for e in (l, h):
                ax.plot([e, e], [yy - 0.2, yy + 0.2], color=col, lw=0.8, solid_capstyle="butt", zorder=2)
            ax.plot(r["diff"], yy, "o", ms=2.9, mfc=col if l > 0 or h < 0 else "white", mec=col, mew=0.8, zorder=3)
            ax.text(xl[1] - 0.004, yy, num(r["diff"]), ha="right", va="center", fontsize=7.2, color=INK)
            if j == 0:
                off = dict(xycoords=("axes fraction", "data"), textcoords="offset points", va="center")
                ax.annotate(f"{r['n_episodes']}", (0, yy), xytext=(-8, 0), ha="right", fontsize=7.2, color=MUTED, **off)
                ax.annotate(lab, (0, yy), xytext=(-left + 8, 0), ha="left", fontsize=7.5, **off)
        if j == 0:
            for g, yy in zip(GROUPS, heads):
                ax.annotate(g, (0, yy), xytext=(-left + 1, 0), ha="left", fontsize=7.5, fontweight="bold", **off)
            ax.annotate("episodes", (0, heads[0]), xytext=(-8, 0), ha="right", fontsize=7.2, color=MUTED, **off)
        ax.set_yticks([]); ax.set_xticks([-0.1, 0, 0.1]); ax.set_xticklabels(["\u22120.1", "0", "+0.1"], fontsize=7.2, color=INK)
        ax.tick_params(length=2, width=0.5, color=MUTED, pad=1.5)
        for e in ("top", "left", "right"):
            ax.spines[e].set_visible(False)
        ax.spines["bottom"].set_color(CONTEXT)
        ax.annotate(name, (0, 1), xycoords="axes fraction", xytext=(0, 12), textcoords="offset points", ha="left", va="bottom", fontsize=8.2, fontweight="bold")
        ax.annotate(sub, (0, 1), xycoords="axes fraction", xytext=(0, 2.5), textcoords="offset points", ha="left", va="bottom", fontsize=7.2, color=MUTED)
    fig.text((left + (W - left - right) / 2) / W, 2 / HT, "recency minus popularity (95% CI)     \u2190 popularity better   |   recency better \u2192",
             ha="center", va="bottom", fontsize=7.4)
    save(fig, "fig2-stress")


# ---------------------------------------------------------------- Tables with in-cell intervals (TikZ)
tex = lambda v: ("$-$" if f"{v:+.3f}"[0] == "-" else "$+$") + f"{abs(v):.3f}"
brk = lambda c: "$[" + ", ".join(f"{v:+.3f}" for v in c) + "]$"


class Cell:
    """Draws one interval per row on a fixed scale; stacked rows form a forest plot with a continuous zero line."""
    def __init__(self, lo, hi, width, ticks, margin=None):
        self.lo, self.hi, self.w, self.ticks, self.margin = lo, hi, width, ticks, margin

    def x(self, v):
        assert self.lo <= v <= self.hi, (v, self.lo, self.hi)
        return f"{(v - self.lo) / (self.hi - self.lo) * self.w:.2f}pt"

    def _lines(self):
        s = rf"\draw[CIzero] ({self.x(0)},-5.2pt) -- ({self.x(0)},7.8pt);"
        if self.margin is not None:
            s += rf"\draw[CImargin] ({self.x(self.margin)},-5.2pt) -- ({self.x(self.margin)},7.8pt);"
        return s

    def _pic(self, body):
        return rf"\begin{{tikzpicture}}[baseline=-1.6pt]\useasboundingbox (0,-2pt) rectangle ({self.w}pt,2pt);{body}\end{{tikzpicture}}"

    def blank(self):
        return self._pic(self._lines())

    def row(self, r, color="CIink"):
        d, (l, h) = r["diff"], r.get("ci95") or r["grp_ci"]
        clear = l > 0 or h < 0
        c = color if clear else "CImuted"
        return self._pic(self._lines() + rf"\draw[{c},line width={'1.3pt' if clear else '0.7pt'}] ({self.x(l)},0) -- ({self.x(h)},0);"
                         rf"\filldraw[draw={c},fill={c if clear else 'white'},line width=0.7pt] ({self.x(d)},0) circle (1.7pt);")

    def axis(self):
        s = "".join(rf"\draw[CImuted,line width=0.4pt] ({self.x(t)},4pt) -- ({self.x(t)},2pt);"
                    rf"\node[font=\scriptsize,text=CImuted,inner sep=0pt,anchor=north] at ({self.x(t)},1pt) {{${'0' if t == 0 else format(t, '+g')}$}};"
                    for t in self.ticks)
        return self._pic(rf"\draw[CImuted,line width=0.4pt] (0,4pt) -- ({self.w}pt,4pt);" + s)


def write(name, lines):
    (HERE / f"{name}.tex").write_text("% Generated by submission/figures/make_results.py; do not edit.\n" + "\n".join(lines) + "\n")


def tab_tie():
    ab, conc = load("summary")["arm_b"], load("posthoc_checks")["concentration"]["corpus_term"]
    s, p = ab["subtech"], ab["parent"]
    T, P = s["terms"], p["terms"]
    def row(label, a, b, bold=False):
        B = (lambda t: rf"\textbf{{{t}}}") if bold else (lambda t: t)
        right = f"{tex(b['diff'])} & {brk(b['grp_ci'])}" if b else r"\multicolumn{2}{c}{not computed}"
        return rf"{B(label)} & {B(tex(a['diff']))} & {brk(a.get('ci95') or a['grp_ci'])} & {right} \\"
    write("tab-tie-gap", [
        r"\begin{tabular}{@{}l r r @{\hspace{22pt}}r r@{}}", r"\toprule",
        rf"& \multicolumn{{2}}{{c}}{{Sub-technique ({s['n_episodes']} episodes, {s['n_groups']} groups)}} & \multicolumn{{2}}{{c}}{{Parent ({p['n_episodes']} episodes, {p['n_groups']} groups)}} \\",
        r"\midrule", row("TIE's report counts minus popularity (total)", T["total"], P["total"]),
        row(r"\quad = vocabulary", T["vocabulary"], P["vocabulary"]),
        row(r"\quad + age of the snapshot", T["staleness"], P["staleness"]),
        row(r"\quad + corpus (H3)", T["corpus"], P["corpus"], bold=True), r"\midrule",
        row("Corpus, without its largest episode", conc["without_largest"], None),
        row("Corpus, without its 3 largest", conc["without_3_largest"], None), r"\midrule",
        row("TIE factorization minus TIE's report counts", T["tie_wmf_lift_S"], P["tie_wmf_lift_S"]),
        r"\bottomrule", r"\end{tabular}"])


def tab_blend():
    ac = load("summary")["arm_c"]
    names = [("TunedBlend", r"Tuned blend ($\sigma, \lambda$)"), ("TunedShrink", r"Group-size $n_g/(n_g+m)$"), ("TunedLambda_r", r"Rank percentile $\sigma$ only"),
             ("TunedLambda_mm", r"Min-max $\sigma$ only"), ("TunedLambda_zs", r"Z-score $\sigma$ only")]
    c = Cell(-0.03, 0.035, 56, [-0.02, 0, 0.02], margin=ac["parent"]["margin"])
    L = [r"\begin{tabular}{@{}l r r @{\hspace{8pt}}c@{}}", r"\toprule", r"Variant & Diff & \multicolumn{2}{c}{95\% CI} \\", r"\midrule"]
    for lev, title in (("parent", "Parent level"), ("subtech", "Sub-technique level")):
        rows = ac[lev]["vs_RecExp2y"]["primary_t4_9"]
        L.append(rf"\multicolumn{{3}}{{@{{}}l}}{{\textit{{{title} ({rows['TunedBlend']['n_episodes']} episodes)}}}} & {c.blank()} \\")
        L += [rf"{lab} & {tex(rows[k]['diff'])} & {brk(rows[k]['grp_ci'])} & {c.row(rows[k])} \\" for k, lab in names]
        if lev == "parent":
            L.append(r"\midrule")
    write("tab-blend", L + [rf"& & & {c.axis()} \\[1pt]", r"\bottomrule", r"\end{tabular}"])


def tab_stress_full():
    ck, pt = load("metric_stress")["checks"], load("data_checks")["h1_sensitivity"]["per_transition"]
    ties = load("posthoc_checks")["h1_random_tie_break"]
    cell = lambda r: f"{tex(r['diff'])} {brk(r['ci95'])}"
    L = [r"\begin{tabular}{@{}l r >{\columncolor{TableShade}}r r r r r@{}}", r"\toprule",
         r"Check & $n$ & Recall@20 (primary) & Step alone & Recall@10 & NDCG@20 & Recall@50 \\", r"\midrule"]
    def row(lab, k, alone=""):
        return rf"{lab} & {ck['r20'][k]['n_episodes']} & {cell(ck['r20'][k])} & {alone} & " + " & ".join(cell(ck[q][k]) for q in ("r10", "ndcg20", "r50")) + r" \\"
    L += [row(lab.replace("episodes with ", "with ").replace(" episodes", "") if k != "all" else lab, k) for k, lab, _ in ROWS if "->" not in k]
    L += [rf"Ties broken at random & {ties['n_episodes']} & {cell(ties)} & & --- & --- & --- \\", r"\midrule"]
    L += [row("Without " + k.replace("->", r"$\to$"), f"without_{k}", tex(v["diff"])) for k, v in pt.items()]
    write("tab-stress-full", L + [r"\bottomrule", r"\end{tabular}"])


def tab_scores():
    hold, ph = load("holdout_results")["modes"], load("posthoc_checks")["h1"]["means"]
    blend = load("arms_bc")
    ck = load("metric_stress")["checks"]
    key = {"ndcg20": "ndcg", "r10": "r10", "r20": "r20", "r50": "r50"}
    def mean(lev, m, q):
        rows = blend[lev]["arm_c"]["rows"][m] if m == "TunedBlend" else hold[lev]["rows_all"][m]
        v = [r[key[q]] for t in range(4, 10) for r in rows[t] if key[q] in r]
        return sum(v) / len(v) if v else ph[m][q]
    cols = [("parent", "r10"), ("parent", "r20"), ("parent", "r50"), ("parent", "ndcg20"), ("subtech", "r20")]
    models = [("WALS_J", "Factorization"), ("TopTech", "Popularity"), ("RecExp2y", "Recency"), ("TunedBlend", "Blend")]
    M = {m: [mean(l, m, q) for l, q in cols] for m, _ in models}
    best = [max(M[m][j] for m in M) for j in range(len(cols))]
    L = [r"\begin{tabular}{@{}l@{\hspace{4pt}} r >{\columncolor{TableShade}}r r r @{\hspace{7pt}}r@{}}", r"\toprule",
         r"& \multicolumn{4}{c}{Parent level} & Sub-tech. \\",
         r"Forecaster & R@10 & R@20 & R@50 & NDCG@20 & R@20 \\", r"\midrule"]
    L += [f"{lab} & " + " & ".join(rf"\textbf{{{v:.3f}}}" if v == b else f"{v:.3f}" for v, b in zip(M[m], best)) + r" \\" for m, lab in models]
    w = lambda q: "/".join(map(str, ck[q]["all"]["wins_ties_losses"]))
    L += [r"\midrule",           r"Recency $-$ pop. & " + " & ".join(tex(ck[q]["all"]["diff"]) for q in ("r10", "r20", "r50", "ndcg20")) + f" & {tex(ck['r20']['subtech']['diff'])} \\\\",
          r"\quad win/tie/loss & " + " & ".join(w(q) for q in ("r10", "r20", "r50", "ndcg20"))
          + " & " + "/".join(map(str, ck["r20"]["subtech"]["wins_ties_losses"])) + r" \\"]
    write("tab-scores", L + [r"\bottomrule", r"\end{tabular}"])


if __name__ == "__main__":
    stress(); tab_tie(); tab_blend(); tab_stress_full(); tab_scores()
