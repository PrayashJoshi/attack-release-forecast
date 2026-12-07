"""Draw the final page-one teaser figure from forecast/ and ATT&CK 17.1.

Run from the repository root:
    uv run --no-project --with matplotlib python submission/figures/make_teaser.py
Writes fig1-teaser.pdf (vector) and fig1-teaser.png next to this file.
"""
import json
import math
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import Circle, Ellipse, FancyArrowPatch, Rectangle, Wedge

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BENCH = ROOT / "forecast" / "bench"
RES = ROOT / "forecast" / "results"
STIX17_PATH = ROOT / "data" / "raw" / "attack-stix" / "enterprise-attack-17.1.json"

# Strict palette: Ink + greys + Okabe-Ito Blue (recency)
PAPER = "#FFFFFF"
INK = "#1F1F1F"
MUTED = "#6B6B6B"
CONTEXT = "#BDBDBD"
RULE = "#E3E3E3"
GRID = "#EFEFEF"
BLUE = "#0072B2"
BLUE_TINT = "#EDF5FB"

W_PT = 506.0
H_PT = 308.0  # <= 310 pt


def load_jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def median_val(xs):
    s = sorted(xs)
    m = len(s)
    if m % 2 == 1:
        return s[m // 2]
    return 0.5 * (s[m // 2 - 1] + s[m // 2])


def compute_data():
    summary = json.loads((RES / "summary.json").read_text())
    hold = json.loads((RES / "holdout_results.json").read_text())
    arms = json.loads((RES / "arms_bc.json").read_text())

    h1 = summary["hypotheses"]["H1_RecExp2y_minus_TopTech_parent_t4_9"]
    h2 = summary["hypotheses"]["H2_WALS_J_minus_TopTech_parent_t4_9"]
    arm_c = summary["arm_c"]["parent"]["vs_RecExp2y"]["primary_t4_9"]["TunedBlend"]

    par = hold["modes"]["parent"]["rows_all"]
    arm_c_rows = arms["parent"]["arm_c"]["rows"]
    tt_rows = [r for t in range(4, 10) for r in par["TopTech"][t]]
    re_rows = [r for t in range(4, 10) for r in par["RecExp2y"][t]]
    tb_rows = [r for t in range(4, 10) for r in arm_c_rows["TunedBlend"][t]]
    assert [(r["t"], r["g"]) for r in tt_rows] == [(r["t"], r["g"]) for r in re_rows]
    assert [(r["t"], r["g"]) for r in tt_rows] == [(r["t"], r["g"]) for r in tb_rows]

    d_re_tt = [b["r20"] - a["r20"] for a, b in zip(tt_rows, re_rows)]
    d_tb_re = [c["r20"] - b["r20"] for b, c in zip(re_rows, tb_rows)]
    re_wtl = (
        sum(x > 1e-12 for x in d_re_tt),
        sum(abs(x) <= 1e-12 for x in d_re_tt),
        sum(x < -1e-12 for x in d_re_tt),
    )
    tb_wtl = (
        sum(x > 1e-12 for x in d_tb_re),
        sum(abs(x) <= 1e-12 for x in d_tb_re),
        sum(x < -1e-12 for x in d_tb_re),
    )

    # Programmatic computation of small-episode share of net Recall@20 gain
    net_gain = sum(d_re_tt)
    ep_gains = sorted(
        [(b["r20"] - a["r20"], a["npos"], a["g"], a["rel"]) for a, b in zip(tt_rows, re_rows)],
        key=lambda x: -x[0],
    )
    small_top = [x for x in ep_gains if x[0] > 0 and x[1] <= 4]
    small_count = len(small_top)
    small_min_n = min(x[1] for x in small_top)
    small_max_n = max(x[1] for x in small_top)
    small_pct = round(sum(x[0] for x in small_top) / net_gain * 100)

    episodes = [e for e in load_jsonl(BENCH / "episodes" / "groups_parent.jsonl") if "primary" in e["windows"]]
    baselines = {
        m: {r["episode_id"]: r["ranking"] for r in load_jsonl(BENCH / "baselines" / f"{m}_groups_parent.jsonl")}
        for m in ("TopTech", "RecExp2y", "TunedBlend")
    }

    def top20(model, ep):
        known = set(ep["known"])
        return [t for t in baselines[model][ep["episode_id"]] if t not in known][:20]

    def r20(model, ep):
        return len(set(top20(model, ep)) & set(ep["targets"])) / len(ep["targets"])

    ex = min(episodes, key=lambda e: abs(r20("RecExp2y", e) - r20("TopTech", e) - h1["diff"]))
    assert ex["episode_id"] == "G1015|17.1->18.1"

    # Parse ATT&CK 17.1 STIX strictly (never using 18.1 held-out links)
    stix17 = json.loads(STIX17_PATH.read_text())
    dt17 = datetime.strptime(ex["release_from_date"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    s17_groups, group_names, s17_techs, tech_names = {}, {}, {}, {}
    for obj in stix17["objects"]:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        eid = next(
            (r["external_id"] for r in obj.get("external_references", [])
             if r.get("source_name") == "mitre-attack" and r.get("external_id")),
            None,
        )
        if not eid:
            continue
        if obj.get("type") == "intrusion-set":
            s17_groups[obj["id"]] = eid
            group_names[eid] = obj.get("name", eid)
        elif obj.get("type") == "attack-pattern":
            parent_id = eid.split(".")[0]
            s17_techs[obj["id"]] = parent_id
            if "." not in eid:
                tech_names[parent_id] = obj.get("name", parent_id)

    gt17 = {}
    for obj in stix17["objects"]:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "uses":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        src, dst, created = obj.get("source_ref"), obj.get("target_ref"), obj.get("created", "")
        if src in s17_groups and dst in s17_techs:
            key = (s17_groups[src], s17_techs[dst])
            if key not in gt17 or created < gt17[key]:
                gt17[key] = created

    ages = defaultdict(dict)
    pop17 = defaultdict(int)
    rec17 = defaultdict(float)
    for (g_id, pt_id), created in gt17.items():
        if created:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_yr = max(0.0, (dt17 - dt).total_seconds() / (365.25 * 86400.0))
        else:
            age_yr = 3.0
        ages[g_id][pt_id] = age_yr
        pop17[pt_id] += 1
        rec17[pt_id] += math.exp(-age_yr / 2.0)

    # 1. Columns: 9 highest-ranked candidate techniques by recency (so T1562 is rank 9, last)
    known17 = set(ex["known"])
    top9_cands = [t for t in baselines["RecExp2y"][ex["episode_id"]] if t not in known17][:9]
    stix_top9 = sorted(ex["candidates"], key=lambda t: (-rec17.get(t, 0.0), t))[:9]
    assert top9_cands == stix_top9
    assert top9_cands[-1] == "T1562"

    # 2. Rows: among groups (excluding Scattered Spider) with >= 5 links in top9,
    # sort by median link age and take newest, 25th, median, 75th, oldest
    qualifying = []
    for g_id in ages:
        if g_id == ex["entity"]:
            continue
        col_ages = [ages[g_id][t] for t in top9_cands if t in ages[g_id]]
        if len(col_ages) >= 5:
            qualifying.append((median_val(col_ages), g_id))
    qualifying.sort(key=lambda x: (x[0], x[1]))
    nq = len(qualifying)
    pick_indices = [0, round(0.25 * (nq - 1)), round(0.50 * (nq - 1)), round(0.75 * (nq - 1)), nq - 1]
    pick_labels = ["newest", "25th", "median", "75th", "oldest"]

    grid_rows = []
    for pct_lbl, idx in zip(pick_labels, pick_indices):
        med_age, g_id = qualifying[idx]
        row_ages = [ages[g_id][t] if t in ages[g_id] else None for t in top9_cands]
        grid_rows.append((g_id, group_names[g_id], pct_lbl, med_age, row_ages))

    # Summary rows over ALL 162 groups
    tt_all = sorted(ex["candidates"], key=lambda t: (-pop17.get(t, 0), t))
    pop_counts = [pop17[t] for t in top9_cands]
    rec_scores = [rec17[t] for t in top9_cands]
    pop_ranks = [tt_all.index(t) + 1 for t in top9_cands]

    targets = set(ex["targets"])
    tt20 = top20("TopTech", ex)
    re20 = top20("RecExp2y", ex)
    tb20 = top20("TunedBlend", ex)
    tt_hits = {i + 1 for i, t in enumerate(tt20) if t in targets}
    re_hits = {i + 1 for i, t in enumerate(re20) if t in targets}
    tb_hits = {i + 1 for i, t in enumerate(tb20) if t in targets}

    t1562_re_rank = re20.index("T1562") + 1
    t1562_tt_rank = tt_all.index("T1562") + 1

    return {
        "ex": ex,
        "ex_name": group_names[ex["entity"]],
        "n_groups_17": len(ages),
        "n_qualifying": nq,
        "top9_cands": top9_cands,
        "grid_rows": grid_rows,
        "pop_counts": pop_counts,
        "rec_scores": rec_scores,
        "pop_ranks": pop_ranks,
        "tt_hits": tt_hits,
        "re_hits": re_hits,
        "tb_hits": tb_hits,
        "t1562_re_rank": t1562_re_rank,
        "t1562_tt_rank": t1562_tt_rank,
        "t1562_name": tech_names["T1562"],
        "h1": h1,
        "h2": h2,
        "arm_c": arm_c,
        "re_wtl": re_wtl,
        "tb_wtl": tb_wtl,
        "small_count": small_count,
        "small_min_n": small_min_n,
        "small_max_n": small_max_n,
        "small_pct": small_pct,
    }


def setup_rc():
    plt.rcParams.update({
        "figure.facecolor": PAPER,
        "axes.facecolor": PAPER,
        "savefig.facecolor": PAPER,
        "font.family": "sans-serif",
        "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans"],
        "mathtext.fontset": "stix",
        "font.size": 8.0,
        "axes.edgecolor": MUTED,
        "axes.linewidth": 0.7,
        "axes.labelsize": 8.0,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "xtick.major.width": 0.6,
        "ytick.major.width": 0.6,
        "xtick.major.size": 3.0,
        "ytick.major.size": 3.0,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })


def draw_cylinder(ax, cx, cy, w, h, edgecolor=INK, facecolor=PAPER, lw=1.05, linestyle="-", zorder=3):
    ry = h * 0.16
    body_h = h - 2 * ry
    x0 = cx - w / 2.0
    y_bot = cy - body_h / 2.0
    y_top = cy + body_h / 2.0
    ax.add_patch(Rectangle((x0, y_bot), w, body_h, facecolor=facecolor, edgecolor="none", zorder=zorder))
    ax.add_patch(Ellipse((cx, y_bot), w, 2 * ry, facecolor=facecolor, edgecolor="none", zorder=zorder))
    ax.add_patch(patches.Arc((cx, y_bot), w, 2 * ry, angle=0, theta1=180, theta2=360,
                             edgecolor=edgecolor, lw=lw, linestyle=linestyle, zorder=zorder + 1))
    ax.plot([x0, x0], [y_bot, y_top], color=edgecolor, lw=lw, linestyle=linestyle, zorder=zorder + 1)
    ax.plot([x0 + w, x0 + w], [y_bot, y_top], color=edgecolor, lw=lw, linestyle=linestyle, zorder=zorder + 1)
    ax.add_patch(Ellipse((cx, y_top), w, 2 * ry, facecolor=facecolor, edgecolor=edgecolor,
                         lw=lw, linestyle=linestyle, zorder=zorder + 2))


def draw_arrow(ax, x0, y0, x1, y1, color=INK, lw=0.9, linestyle="-", rad=0.0, mutation_scale=7.5, zorder=5):
    ax.add_patch(FancyArrowPatch(
        (x0, y0), (x1, y1),
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle="-|>",
        color=color, lw=lw, linestyle=linestyle,
        mutation_scale=mutation_scale, zorder=zorder,
        shrinkA=0, shrinkB=0,
    ))


def draw_age_mark(ax, xc, yc, age_yr, r=2.9, zorder=4):
    """Equal-size categorical age marks, distinct in both color and greyscale:
    < 1 yr: solid blue; 1-3 yr: half-filled blue/white; >= 3 yr: hollow grey ring.
    """
    if age_yr < 1.0:
        ax.add_patch(Circle((xc, yc), r, facecolor=BLUE, edgecolor=BLUE, lw=0.8, zorder=zorder))
    elif age_yr < 3.0:
        ax.add_patch(Circle((xc, yc), r, facecolor=PAPER, edgecolor=BLUE, lw=0.85, zorder=zorder))
        ax.add_patch(Wedge((xc, yc), r, 90, 270, facecolor=BLUE, edgecolor="none", zorder=zorder + 1))
        ax.add_patch(Circle((xc, yc), r, facecolor="none", edgecolor=BLUE, lw=0.85, zorder=zorder + 2))
    else:
        ax.add_patch(Circle((xc, yc), r, facecolor=PAPER, edgecolor=MUTED, lw=0.95, zorder=zorder))


def draw_rank_strip(ax, x0, y0, hits_set, box_sz=4.15, gap=0.9, hit_color=INK, miss_edge=CONTEXT):
    for rank in range(1, 21):
        cx = x0 + (rank - 1) * (box_sz + gap)
        fc = hit_color if rank in hits_set else PAPER
        ec = hit_color if rank in hits_set else miss_edge
        ax.add_patch(Rectangle((cx, y0), box_sz, box_sz, facecolor=fc, edgecolor=ec, lw=0.55, zorder=3))
    return x0 + 20 * box_sz + 19 * gap


def build_figure(data):
    setup_rc()
    fig = plt.figure(figsize=(W_PT / 72.0, H_PT / 72.0), dpi=300, facecolor=PAPER)
    bg = fig.add_axes([0.0, 0.0, 1.0, 1.0], facecolor=PAPER)
    bg.set_xlim(0.0, W_PT)
    bg.set_ylim(0.0, H_PT)
    bg.set_aspect("equal")
    bg.axis("off")

    # Hairline horizontal divider between Panel (a) and Panel (b)
    bg.plot([6, W_PT - 6], [116.0, 116.0], color=RULE, lw=0.7)

    # =========================================================================
    # PANEL (a): release 17.1 -> 9-col link-age grid -> top-20 rows (18.1 held out)
    # =========================================================================
    bg.text(4, H_PT - 3, "a", fontsize=9.5, fontweight="bold", color=INK, ha="left", va="top")

    ex = data["ex"]
    # 1. Release 17.1 drum + three-item age key on far left
    bg.text(39, 295.5, f"ATT&CK {ex['release_from']}", fontsize=7.6, fontweight="bold", color=INK, ha="center", va="bottom")
    draw_cylinder(bg, cx=24, cy=274, w=22, h=20, edgecolor=INK, facecolor=PAPER, lw=1.05)
    bg.text(24, 273, ex["release_from"], fontsize=7.3, fontweight="bold", color=INK, ha="center", va="center")
    bg.text(24, 260, f"{data['n_groups_17']} groups", fontsize=7.0, color=MUTED, ha="center", va="top")

    # Three-item categorical age key (all same size, distinct in greyscale)
    key_x = 12.0
    for yk, age_sample, lbl in [(245.5, 0.3, "< 1 yr"), (236.0, 2.0, "1–3 yr"), (226.5, 5.0, "≥ 3 yr")]:
        draw_age_mark(bg, key_x, yk, age_sample, r=2.7)
        bg.text(key_x + 5.5, yk, lbl, fontsize=7.0, color=INK, ha="left", va="center")

    # 2. Link-age grid: 9 highest-ranked candidates (last = T1562) x 5 age-percentile rows
    mx0 = 90.0
    dx = 21.8
    ncols = len(data["top9_cands"])  # 9
    mw = ncols * dx                 # 196.2 pt -> mx1 = 286.2 pt
    mx1 = mx0 + mw

    grid_rows = data["grid_rows"]
    row_h = 10.6
    top_y = 281.0
    ex_bot = top_y - len(grid_rows) * row_h  # 281 - 53 = 228.0

    # Highlight column 9 (T1562) cleanly behind excerpt and summary
    col9_x0 = mx0 + 8 * dx
    col9_xc = col9_x0 + dx / 2.0
    bg.add_patch(Rectangle((col9_x0, 158.0), dx, top_y - 158.0,
                           facecolor=BLUE_TINT, edgecolor="none", zorder=0))

    bg.text(mx0 + mw / 2, 295.5, "Top 9 candidates by recency (rank 1 → 9)",
            fontsize=7.6, fontweight="bold", color=INK, ha="center", va="bottom")
    bg.text(mx0 - 4, 283.5, "Excerpt (5 groups)", fontsize=7.0, fontweight="bold",
            color=MUTED, ha="right", va="bottom")

    for c_idx, tid in enumerate(data["top9_cands"]):
        xc = mx0 + (c_idx + 0.5) * dx
        is_last = (tid == "T1562")
        bg.text(xc, 283.5, tid, fontsize=7.0,
                fontweight="bold" if is_last else "normal",
                color=BLUE if is_last else INK, ha="center", va="bottom")

    # Excerpt frame + subtle blue outline around column 9
    bg.add_patch(Rectangle((mx0, ex_bot), mw, top_y - ex_bot, facecolor="none", edgecolor=MUTED, lw=0.75, zorder=2))
    for r in range(1, len(grid_rows)):
        ry = ex_bot + r * row_h
        bg.plot([mx0, mx1], [ry, ry], color=RULE, lw=0.4, zorder=1)
    bg.add_patch(Rectangle((col9_x0, ex_bot), dx, top_y - ex_bot,
                           facecolor="none", edgecolor=BLUE, lw=0.85, zorder=3))

    for r_idx, (_, g_name, _, _, row_ages) in enumerate(grid_rows):
        yc = top_y - (r_idx + 0.5) * row_h
        bg.text(mx0 - 4, yc, g_name, fontsize=7.1, color=INK, ha="right", va="center")
        for c_idx, age_val in enumerate(row_ages):
            if age_val is None:
                continue
            xc = mx0 + (c_idx + 0.5) * dx
            draw_age_mark(bg, xc, yc, age_val, r=2.9)

    # Rule separating excerpt from all-162 summary rows
    rule_y = 221.5
    bg.plot([8, mx1], [rule_y, rule_y], color=MUTED, lw=0.85, zorder=3)
    bg.text(mx0 - 4, rule_y - 3.0, f"All {data['n_groups_17']} groups",
            fontsize=7.0, fontweight="bold", color=INK, ha="right", va="top")

    # Summary rows over ALL 162 groups (no score bars)
    y_pop_cnt = 204.0
    y_rec_sc = 186.0
    y_pop_rk = 168.0

    bg.text(mx0 - 4, y_pop_cnt, "popularity: groups linked", fontsize=7.1, color=MUTED, ha="right", va="center")
    bg.text(mx0 - 4, y_rec_sc, "recency score", fontsize=7.2, fontweight="bold", color=BLUE, ha="right", va="center")
    bg.text(mx0 - 4, y_pop_rk, "popularity rank", fontsize=7.1, color=MUTED, ha="right", va="center")

    for c_idx in range(ncols):
        xc = mx0 + (c_idx + 0.5) * dx
        is_last = (c_idx == ncols - 1)
        bg.text(xc, y_pop_cnt, str(data["pop_counts"][c_idx]), fontsize=7.1,
                color=INK if is_last else MUTED, ha="center", va="center")
        bg.text(xc, y_rec_sc, f"{data['rec_scores'][c_idx]:.1f}", fontsize=7.1, fontweight="bold",
                color=BLUE, ha="center", va="center")
        bg.text(xc, y_pop_rk, str(data["pop_ranks"][c_idx]), fontsize=7.1,
                fontweight="bold" if is_last else "normal",
                color=BLUE if is_last else MUTED, ha="center", va="center")

    # Highlight border down through summary rows on column 9
    bg.add_patch(Rectangle((col9_x0, 158.0), dx, ex_bot - 158.0,
                           facecolor="none", edgecolor=BLUE, lw=0.65, linestyle=":", zorder=2))

    # Keep both equations cleanly below (no 32-known sentence, no symbol-definition line)
    bg.text(mx0, 139.0, r"$\mathrm{recency}(j) = \sum_{g} M_{gj}\,e^{-a_{gj}/2}$",
            fontsize=7.8, color=BLUE, ha="left", va="center")
    bg.text(mx0 + 114, 139.0, r"$\mathrm{popularity}(j) = \sum_{g} M_{gj}$",
            fontsize=7.3, color=MUTED, ha="left", va="center")

    # 3. Right side: Held-out 18.1 drum + three Top-20 rows for Scattered Spider
    cx_18 = 426.0
    bg.text(cx_18, 295.5, f"ATT&CK {ex['release_to']} (held out)", fontsize=7.8, fontweight="bold",
            color=INK, ha="center", va="bottom")
    draw_cylinder(bg, cx=cx_18, cy=276, w=25, h=22, edgecolor=MUTED, facecolor=PAPER, lw=1.0, linestyle="--")
    bg.text(cx_18, 275, ex["release_to"], fontsize=7.4, fontweight="bold", color=INK, ha="center", va="center")

    sx0 = 374.0
    box_sz, gap = 3.95, 0.80
    y_pop, y_rec, y_sim = 224.0, 200.0, 184.0

    bg.text(501.0, 234.5, f"{data['ex_name']}: top-20 candidates", fontsize=7.4, fontweight="bold",
            color=INK, ha="right", va="bottom")

    bg.text(sx0 - 4, y_pop + box_sz / 2, "popularity", fontsize=7.2, color=MUTED, ha="right", va="center")
    x_end = draw_rank_strip(bg, sx0, y_pop, data["tt_hits"], box_sz=box_sz, gap=gap, hit_color=MUTED, miss_edge=CONTEXT)
    bg.text(x_end + 3.0, y_pop + box_sz / 2, f"{len(data['tt_hits'])} of {len(ex['targets'])}",
            fontsize=7.2, color=MUTED, ha="left", va="center")

    # Bracket over the first 9 squares of the recency row, labelled "these 9"
    x_b0 = sx0
    x_b1 = sx0 + 8 * (box_sz + gap) + box_sz
    by_lo, by_hi = y_rec + box_sz + 2.0, y_rec + box_sz + 5.0
    bg.plot([x_b0, x_b0, x_b1, x_b1], [by_lo, by_hi, by_hi, by_lo], color=BLUE, lw=0.85, zorder=5)
    bg.text((x_b0 + x_b1) / 2.0, by_hi + 1.5, "these 9", fontsize=7.1, fontweight="bold",
            color=BLUE, ha="center", va="bottom")

    bg.text(sx0 - 4, y_rec + box_sz / 2, "recency", fontsize=7.2, fontweight="bold", color=BLUE, ha="right", va="center")
    draw_rank_strip(bg, sx0, y_rec, data["re_hits"], box_sz=box_sz, gap=gap, hit_color=BLUE, miss_edge=CONTEXT)
    bg.text(x_end + 3.0, y_rec + box_sz / 2, f"{len(data['re_hits'])} of {len(ex['targets'])}",
            fontsize=7.2, fontweight="bold", color=BLUE, ha="left", va="center")

    bg.text(sx0 - 4, y_sim + box_sz / 2, "recency + similarity", fontsize=7.2, fontweight="bold", color=INK, ha="right", va="center")
    draw_rank_strip(bg, sx0, y_sim, data["tb_hits"], box_sz=box_sz, gap=gap, hit_color=INK, miss_edge=CONTEXT)
    bg.text(x_end + 3.0, y_sim + box_sz / 2, f"{len(data['tb_hits'])} of {len(ex['targets'])}",
            fontsize=7.2, fontweight="bold", color=INK, ha="left", va="center")

    # EXACTLY TWO ARROWS:
    # Arrow 1: grid -> the "these 9" bracket
    draw_arrow(bg, mx1 + 3, 211.5, x_b0 - 4, by_hi, color=BLUE, lw=1.0, mutation_scale=7.5)
    # Arrow 2: 18.1 -> the squares (dashed, labelled "filled = added in 18.1")
    draw_arrow(bg, cx_18, 263, cx_18, 242, color=MUTED, lw=0.9, linestyle="--", mutation_scale=7.5)
    bg.text(cx_18 + 4.5, 253.5, f"filled = added in {ex['release_to']}", fontsize=7.1, color=MUTED, ha="left", va="center")

    # Link highlighted T1562 column (col 9) cleanly to T1562 square (#9 in recency)
    idx_1562 = data["t1562_re_rank"] - 1
    x_r9 = sx0 + idx_1562 * (box_sz + gap) + box_sz / 2
    bg.add_patch(Rectangle((sx0 + idx_1562 * (box_sz + gap) - 0.8, y_rec - 0.8),
                           box_sz + 1.6, box_sz + 1.6, facecolor="none", edgecolor=INK, lw=0.85, zorder=6))
    # Connector from col 9 bottom (col9_xc, 158) -> (col9_xc, 150) -> (x_r9, 150) -> up to square #9
    bg.plot([col9_xc, col9_xc, x_r9, x_r9], [158.0, 150.0, 150.0, y_sim - 1.2],
            color=BLUE, lw=0.9, zorder=5)
    bg.plot([x_r9, x_r9], [y_sim + box_sz + 1.2, y_rec - 1.0], color=BLUE, lw=0.9, zorder=5)
    bg.text((col9_xc + x_r9) / 2.0, 152.5,
            f"T1562 {data['t1562_name']} (pop. rank {data['t1562_tt_rank']})",
            fontsize=7.1, color=BLUE, ha="center", va="bottom",
            bbox=dict(fc=PAPER, ec="none", pad=0.4), zorder=6)

    # =========================================================================
    # PANEL (b): Paired differences in Recall@20 (with small-episode note)
    # =========================================================================
    bg.text(4, 111.5, "b", fontsize=9.5, fontweight="bold", color=INK, ha="left", va="top")
    bg.text(17, 111.5, "Paired differences in Recall@20 (43 episodes, 30 groups)",
            fontsize=7.8, fontweight="bold", color=INK, ha="left", va="top")

    h1, h2, arm_c = data["h1"], data["h2"], data["arm_c"]

    ax_x0, ax_w = 128.0, 366.0
    ax_b1 = fig.add_axes([ax_x0 / W_PT, 56.0 / H_PT, ax_w / W_PT, 42.0 / H_PT], facecolor=PAPER)
    ax_b2 = fig.add_axes([ax_x0 / W_PT, 23.0 / H_PT, ax_w / W_PT, 26.0 / H_PT], facecolor=PAPER)

    for ax in (ax_b1, ax_b2):
        ax.set_xlim(-0.19, 0.12)
        for sp in ("top", "right", "left"):
            ax.spines[sp].set_visible(False)
        ax.tick_params(left=False, labelleft=False)

    for gv in (-0.15, -0.10, -0.05, 0.05, 0.10):
        ax_b1.axvline(gv, ymin=0.22, ymax=0.78, color=GRID, lw=0.6, zorder=0)
        ax_b2.axvline(gv, ymin=0.0, ymax=0.72, color=GRID, lw=0.6, zorder=0)

    ax_b1.spines["bottom"].set_visible(False)
    ax_b1.tick_params(bottom=False, labelbottom=False)
    ax_b2.spines["bottom"].set_color(MUTED)
    ax_b2.spines["bottom"].set_linewidth(0.7)

    # Separate anchor zero lines (stop ax_b1 above the small-episode text line cleanly)
    ax_b1.axvline(0.0, ymin=0.22, ymax=0.78, color=MUTED, lw=0.85, zorder=1)
    ax_b2.axvline(0.0, ymin=0.0, ymax=0.72, color=MUTED, lw=0.85, zorder=1)

    # Block 1: vs popularity
    ax_b1.set_ylim(-0.90, 2.05)
    ax_b1.text(-0.188, 1.98, f"vs popularity (mean {h1['mean_b']:.3f})",
               fontsize=7.3, fontweight="bold", color=MUTED, ha="left", va="top")

    # factorization in grey
    ax_b1.errorbar([h2["diff"]], [0.95],
                   xerr=[[h2["diff"] - h2["grp_ci"][0]], [h2["grp_ci"][1] - h2["diff"]]],
                   fmt="D", color=MUTED, mfc=PAPER, mec=MUTED, mew=1.2, ms=4.8,
                   ecolor=MUTED, elinewidth=1.3, capsize=2.6, zorder=4)
    bg.text(ax_x0 - 6, 82.0, "factorization", fontsize=7.6, color=MUTED, ha="right", va="center")

    # recency in blue
    ax_b1.errorbar([h1["diff"]], [0.05],
                   xerr=[[h1["diff"] - h1["grp_ci"][0]], [h1["grp_ci"][1] - h1["diff"]]],
                   fmt="o", color=BLUE, mfc=BLUE, mec=BLUE, ms=5.2,
                   ecolor=BLUE, elinewidth=1.45, capsize=2.6, zorder=4)
    re_w, re_t, re_l = data["re_wtl"]
    ax_b1.text(-0.006, 0.05, f"{re_w} wins, {re_t} ties, {re_l} losses",
               fontsize=7.3, fontweight="bold", color=BLUE, ha="right", va="center",
               bbox=dict(fc=PAPER, ec="none", pad=0.5), zorder=5)
    ax_b1.text(0.115, -0.48,
               f"{data['small_count']} episodes with {data['small_min_n']}–{data['small_max_n']} new links carry {data['small_pct']}% of the net gain",
               fontsize=7.1, color=BLUE, ha="right", va="center",
               bbox=dict(fc=PAPER, ec="none", pad=0.4), zorder=5)
    bg.text(ax_x0 - 6, 69.5, "recency", fontsize=7.6, fontweight="bold", color=BLUE, ha="right", va="center")

    # Hairline block separator
    bg.plot([10, W_PT - 10], [52.5, 52.5], color=RULE, lw=0.6)

    # Block 2: vs recency (separate anchor + 0.02 pre-set margin)
    ax_b2.set_ylim(-0.45, 1.35)
    ax_b2.text(-0.188, 1.28, f"vs recency (mean {h1['mean_a']:.3f})",
               fontsize=7.3, fontweight="bold", color=BLUE, ha="left", va="top")

    ax_b2.axvline(0.02, ymin=0.0, ymax=0.72, color=MUTED, lw=0.85, linestyle=":", zorder=2)
    ax_b2.text(0.030, 0.05, "0.02 pre-set margin", fontsize=7.3, color=MUTED, ha="left", va="center")

    ax_b2.errorbar([arm_c["diff"]], [0.05],
                   xerr=[[arm_c["diff"] - arm_c["grp_ci"][0]], [arm_c["grp_ci"][1] - arm_c["diff"]]],
                   fmt="s", color=INK, mfc=INK, mec=INK, ms=4.8,
                   ecolor=INK, elinewidth=1.35, capsize=2.6, zorder=4)
    tb_w, tb_t, tb_l = data["tb_wtl"]
    ax_b2.text(-0.006, 0.05, f"{tb_w} wins, {tb_t} ties, {tb_l} loss",
               fontsize=7.3, color=INK, ha="right", va="center",
               bbox=dict(fc=PAPER, ec="none", pad=0.5), zorder=5)
    bg.text(ax_x0 - 6, 30.2, "recency + similarity", fontsize=7.6, fontweight="bold", color=INK,
            ha="right", va="center")

    ax_b2.set_xticks([-0.15, -0.10, -0.05, 0.0, 0.05, 0.10])
    ax_b2.set_xticklabels(["−0.15", "−0.10", "−0.05", "0", "+0.05", "+0.10"])
    ax_b2.set_xlabel("difference in Recall@20 (95% CI)", fontsize=7.6, color=INK, labelpad=2.0)

    for ext in ("pdf", "png"):
        fig.savefig(HERE / f"fig1-teaser.{ext}", dpi=400)
    plt.close(fig)
    print(f"Saved fig1-teaser.pdf and fig1-teaser.png ({W_PT}x{H_PT} pt)")


if __name__ == "__main__":
    d = compute_data()
    build_figure(d)
    print("Columns (top 9):", d["top9_cands"])
    print("Qualifying groups (>=5 links):", d["n_qualifying"])
    for gid, gname, lbl, med, row_ages in d["grid_rows"]:
        bands = [("<1y" if a < 1.0 else ("1-3y" if a < 3.0 else ">=3y")) if a is not None else None for a in row_ages]
        print(f"  {lbl:6s} {gid} ({gname:14s}, med={med:.2f}y): ages={[round(a,2) if a is not None else None for a in row_ages]} bands={bands}")
    print("Popularity counts:", d["pop_counts"])
    print("Recency scores:", [round(x, 2) for x in d["rec_scores"]])
    print("Popularity ranks:", d["pop_ranks"])
    print("Small-episode note:", d["small_count"], d["small_min_n"], d["small_max_n"], f"{d['small_pct']}%")
