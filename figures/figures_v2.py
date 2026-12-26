"""Paper figures from frozen results_v2 outputs. No new correlations."""

import csv
import hashlib
import json
import platform
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib import cbook, colors, font_manager
from openpyxl import load_workbook

ROOT = Path(__file__).resolve().parents[1]
STATS = ROOT / "results_v2" / "stats"
VAL = ROOT / "results_v2" / "validation"
OUT = ROOT / "results_v2" / "figures"

DATASET = STATS / "analysis_dataset.csv"
HYPOTHESES = STATS / "hypotheses.csv"
SENSITIVITY = STATS / "sensitivity.csv"
ROBUSTNESS = STATS / "robustness.csv"
LABELS = VAL / "validation_blind_labelled (version 1).xlsx"
KEY = VAL / "validation_key.csv"

EXPECTED_SHA = {
    DATASET: "2a8f6a5d62d3172a09303b8e87810f357d1a292026d967fc9bf3ed0f4b88999b",
    LABELS: "debc36d0cfc0f32060487fe78c662ad9f0aa1766868884dd2e07ddfc7f85b428",
    KEY: "265a70d0d81b133de64ee539aaf67ef1846340b33a985796afdbeb820e7cc216",
}

NAVY = "#1F3A5F"
GREY = "#8C8C8C"
FILL = "#C9D3DF"
BLACK = "#000000"

HYPS = ["H01", "H02", "H03", "H04", "H06"]
YLABELS = [
    "H01  $R_{-D}$",
    "H02  P",
    "H03  A",
    "H04  N",
    "H06  $M_{exp,sdk}$",
]
HUMAN_ROWS = [
    "third_party_sdk",
    "first_party",
    "framework",
    "toolchain",
    "cannot_determine",
]
PIPE_COLS = [
    "sdk",
    "unattributed_third_party",
    "obfuscated",
    "framework",
    "first_party",
]
QUINTILES = ["Q1", "Q2", "Q3", "Q4", "Q5"]

EXPECTED_RHO_P = {
    "H01": 0.266,
    "H02": -0.240,
    "H03": 0.342,
    "H04": 0.437,
    "H06": 0.061,
}
EXPECTED_CI99 = {
    "H01": (0.20, 0.33),
    "H02": (-0.31, -0.17),
    "H03": (0.28, 0.41),
    "H04": (0.38, 0.50),
    "H06": (-0.01, 0.13),
}
EXPECTED_RHO = {
    "H01": 0.441,
    "H02": -0.075,
    "H03": 0.457,
    "H04": 0.550,
    "H06": 0.180,
}


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def stop(message):
    print(message)
    raise SystemExit(1)


def read_csv(path):
    with open(path, encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path, fieldnames, rows):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fieldnames})


def choose_font():
    names = {font.name for font in font_manager.fontManager.ttflist}
    if "Times New Roman" in names:
        return "Times New Roman"
    return "DejaVu Serif"


def apply_style(font_name):
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": [font_name, "DejaVu Serif"],
            "font.size": 8,
            "axes.labelsize": 8,
            "axes.titlesize": 8,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "legend.fontsize": 8,
            "axes.linewidth": 0.6,
            "axes.unicode_minus": False,
            "mathtext.fontset": "stix",
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def despine(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.tick_params(length=3, width=0.6)


def save_figure(fig, stem):
    written = []
    for ext in ("png", "svg", "pdf"):
        path = OUT / ("%s.%s" % (stem, ext))
        kwargs = {"bbox_inches": "tight", "pad_inches": 0.02}
        if ext == "png":
            kwargs["dpi"] = 600
        fig.savefig(path, **kwargs)
        written.append(path)
    plt.close(fig)
    return written


def check_hashes():
    found = {}
    for path, expected in EXPECTED_SHA.items():
        if not path.is_file():
            stop("STOP hash check: missing %s" % path)
        got = sha256(path)
        found[str(path)] = got
        if got != expected:
            stop("STOP hash mismatch %s\nexpected %s\nfound    %s" % (path, expected, got))
    return found


def norm_id(value):
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    if text.endswith(".0"):
        text = text[:-2]
    return text


def load_included():
    rows = []
    with open(DATASET, encoding="utf-8", newline="") as handle:
        for rec in csv.DictReader(handle):
            if str(rec["included"]).strip() in ("True", "true", "1"):
                rows.append(rec)
    if len(rows) != 1260:
        stop("STOP included n=%s expected 1260" % len(rows))
    return rows


def index_by_hypothesis(rows):
    grouped = {hyp: [] for hyp in HYPS}
    for rec in rows:
        hyp = rec["hypothesis"]
        if hyp in grouped:
            grouped[hyp].append(rec)
    return grouped


def text_color(rgba):
    red, green, blue = rgba[:3]
    luminance = 0.2126 * red + 0.7152 * green + 0.0722 * blue
    if luminance < 0.55:
        return "white"
    return "black"


def figure1():
    labels = {}
    workbook = load_workbook(LABELS, read_only=True, data_only=True)
    sheet = workbook.active
    iterator = sheet.iter_rows(values_only=True)
    header = ["" if cell is None else str(cell) for cell in next(iterator)]
    if "item_id" not in header or "human_label" not in header:
        workbook.close()
        return {
            "status": "SKIPPED: human_label or item_id not in labelled workbook"
        }, None
    idx = {name: pos for pos, name in enumerate(header)}
    blank = 0
    for rec in iterator:
        item = norm_id(rec[idx["item_id"]])
        raw = rec[idx["human_label"]]
        if raw is None or str(raw).strip() == "":
            blank += 1
            text = ""
        else:
            text = str(raw).strip()
        labels[item] = text
    workbook.close()

    key = {}
    with open(KEY, encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "item_id" not in reader.fieldnames or "category" not in reader.fieldnames:
            return {
                "status": "SKIPPED: item_id or category not in validation_key.csv"
            }, None
        for rec in reader:
            key[norm_id(rec["item_id"])] = str(rec["category"]).strip()

    merged_ids = [item for item in labels if item in key]
    counts = {(human, pipe): 0 for human in HUMAN_ROWS for pipe in PIPE_COLS}
    extra = defaultdict(int)
    for item in merged_ids:
        pair = (labels[item], key[item])
        if pair in counts:
            counts[pair] += 1
        else:
            extra[pair] += 1

    matrix = [[counts[(human, pipe)] for pipe in PIPE_COLS] for human in HUMAN_ROWS]
    total = sum(sum(row) for row in matrix)
    cell = counts[("third_party_sdk", "sdk")]
    col_sdk = sum(counts[(human, "sdk")] for human in HUMAN_ROWS)
    row_sdk = sum(counts[("third_party_sdk", pipe)] for pipe in PIPE_COLS)
    row_cd = sum(counts[("cannot_determine", pipe)] for pipe in PIPE_COLS)
    ok = (
        len(merged_ids) == 200
        and blank == 0
        and not extra
        and total == 200
        and cell == 99
        and col_sdk == 99
        and row_sdk == 138
        and row_cd == 32
    )
    if not ok:
        lines = [
            "STOP fig1 assert failed",
            "merged %s blank %s extra %s total %s cell %s col_sdk %s row_third_party_sdk %s row_cannot_determine %s"
            % (len(merged_ids), blank, dict(extra), total, cell, col_sdk, row_sdk, row_cd),
            "human_label," + ",".join(PIPE_COLS),
        ]
        for human in HUMAN_ROWS:
            lines.append(human + "," + ",".join(str(counts[(human, pipe)]) for pipe in PIPE_COLS))
        if extra:
            lines.append("extra," + str(dict(extra)))
        stop("\n".join(lines))

    fig, ax = plt.subplots(figsize=(3.5, 2.6))
    cmap = colors.LinearSegmentedColormap.from_list("navyseq", ["#FFFFFF", NAVY])
    norm = colors.Normalize(vmin=0, vmax=max(total and max(max(row) for row in matrix), 1))
    ax.imshow(matrix, cmap=cmap, norm=norm, origin="upper", aspect="auto", interpolation="nearest")
    for i, human in enumerate(HUMAN_ROWS):
        for j, _pipe in enumerate(PIPE_COLS):
            value = matrix[i][j]
            rgba = cmap(norm(value))
            ax.text(j, i, str(value), ha="center", va="center", color=text_color(rgba), fontsize=8)
    ax.set_xticks(range(len(PIPE_COLS)))
    ax.set_xticklabels([name.replace("_", " ") for name in PIPE_COLS], rotation=35, ha="right")
    ax.set_yticks(range(len(HUMAN_ROWS)))
    ax.set_yticklabels([name.replace("_", " ") for name in HUMAN_ROWS])
    ax.set_xlabel("Pipeline category")
    ax.set_ylabel("Human label (JADX)")
    despine(ax)
    save_figure(fig, "fig1_validation_matrix")

    data_rows = []
    for human in HUMAN_ROWS:
        for pipe in PIPE_COLS:
            data_rows.append(
                {
                    "human_label": human,
                    "pipeline_category": pipe,
                    "count": counts[(human, pipe)],
                    "source_file": "%s | %s" % (LABELS, KEY),
                    "source_column": "human_label | category",
                }
            )
    write_csv(
        OUT / "fig1_data.csv",
        ["human_label", "pipeline_category", "count", "source_file", "source_column"],
        data_rows,
    )
    return {
        "status": "OK",
        "source_files": [str(LABELS), str(KEY)],
        "columns": ["item_id", "human_label", "category"],
        "n_merged": 200,
    }, None


def load_primary():
    rows = read_csv(HYPOTHESES)
    needed = ["hypothesis", "rho", "rho_p", "ci99_low", "ci99_high", "ci95_low", "ci95_high"]
    if not rows or any(col not in rows[0] for col in needed):
        return None
    found = {}
    for rec in rows:
        if rec["hypothesis"] in HYPS:
            found[rec["hypothesis"]] = rec
    if any(hyp not in found for hyp in HYPS):
        return None
    return found


def figure2(primary):
    if primary is None:
        return {"status": "SKIPPED: primary partial rho or BCa intervals not in hypotheses.csv"}, None
    values = []
    for hyp in HYPS:
        rec = primary[hyp]
        rho_p = float(rec["rho_p"])
        lo99 = float(rec["ci99_low"])
        hi99 = float(rec["ci99_high"])
        lo95 = float(rec["ci95_low"])
        hi95 = float(rec["ci95_high"])
        exp_lo, exp_hi = EXPECTED_CI99[hyp]
        rho_ok = abs(round(rho_p, 3) - EXPECTED_RHO_P[hyp]) <= 0.001 and abs(rho_p - EXPECTED_RHO_P[hyp]) <= 0.001
        ci_ok = abs(lo99 - exp_lo) <= 0.006 and abs(hi99 - exp_hi) <= 0.006
        values.append((hyp, rec, rho_p, lo99, hi99, lo95, hi95, rho_ok, ci_ok))
    if not all(item[7] and item[8] for item in values):
        lines = ["STOP fig2 assert failed"]
        for hyp, rec, rho_p, lo99, hi99, lo95, hi95, _rho_ok, _ci_ok in values:
            lines.append(
                "%s rho_p=%s rounded=%s ci99=[%s, %s] ci95=[%s, %s]"
                % (hyp, rec["rho_p"], round(rho_p, 3), rec["ci99_low"], rec["ci99_high"], rec["ci95_low"], rec["ci95_high"])
            )
        stop("\n".join(lines))

    ys = list(range(len(HYPS) - 1, -1, -1))
    fig, ax = plt.subplots(figsize=(3.5, 2.0))
    for x in (-0.5, -0.3, -0.1, 0.1, 0.3, 0.5):
        ax.axvline(x, color=GREY, linewidth=0.6, linestyle=(0, (1, 1)), zorder=0)
    ax.axvline(0, color=BLACK, linewidth=0.6, zorder=1)
    for y, (_hyp, _rec, rho_p, lo99, hi99, lo95, hi95, _a, _b) in zip(ys, values):
        ax.plot([lo99, hi99], [y, y], color=NAVY, linewidth=0.6, solid_capstyle="butt", zorder=2)
        ax.plot([lo95, hi95], [y, y], color=NAVY, linewidth=1.8, solid_capstyle="butt", zorder=3)
        ax.plot([rho_p], [y], marker="o", color=NAVY, markersize=4.5, linestyle="none", zorder=4)
    ax.set_yticks(ys)
    ax.set_yticklabels(YLABELS)
    ax.set_xlim(-0.5, 0.6)
    ax.set_ylim(-0.6, len(HYPS) - 0.4)
    ax.set_xlabel(r"Partial Spearman correlation with D ($\rho_p$)")
    despine(ax)
    save_figure(fig, "fig2_primary_forest")
    write_csv(
        OUT / "fig2_data.csv",
        ["hypothesis", "label", "rho_p", "ci99_low", "ci99_high", "ci95_low", "ci95_high", "source_file", "source_column"],
        [
            {
                "hypothesis": hyp,
                "label": label,
                "rho_p": rec["rho_p"],
                "ci99_low": rec["ci99_low"],
                "ci99_high": rec["ci99_high"],
                "ci95_low": rec["ci95_low"],
                "ci95_high": rec["ci95_high"],
                "source_file": str(HYPOTHESES),
                "source_column": "rho_p,ci99_low,ci99_high,ci95_low,ci95_high",
            }
            for (hyp, rec, _rho_p, _lo99, _hi99, _lo95, _hi95, _a, _b), label in zip(values, YLABELS)
        ],
    )
    return {
        "status": "OK",
        "source_files": [str(HYPOTHESES)],
        "columns": ["hypothesis", "rho_p", "ci99_low", "ci99_high", "ci95_low", "ci95_high"],
    }, None


def figure3(primary):
    if primary is None or any(not str(primary[hyp].get("rho", "")).strip() for hyp in HYPS):
        return {"status": "SKIPPED: unadjusted rho not in hypotheses.csv"}, None
    parsed = []
    for hyp in HYPS:
        rec = primary[hyp]
        rho = float(rec["rho"])
        rho_p = float(rec["rho_p"])
        ok = abs(round(rho, 3) - EXPECTED_RHO[hyp]) <= 0.001 and abs(rho - EXPECTED_RHO[hyp]) <= 0.001
        parsed.append((hyp, rec, rho, rho_p, ok))
    if not all(item[4] for item in parsed):
        lines = ["STOP fig3 assert failed"]
        for hyp, rec, rho, _rho_p, _ok in parsed:
            lines.append("%s rho=%s rounded=%s" % (hyp, rec["rho"], round(rho, 3)))
        stop("\n".join(lines))

    ys = list(range(len(HYPS) - 1, -1, -1))
    fig, ax = plt.subplots(figsize=(3.5, 2.0))
    ax.axvline(0, color=BLACK, linewidth=0.6, zorder=1)
    unadj = ax.plot([], [], marker="o", markerfacecolor="none", markeredgecolor=GREY, color=GREY, linestyle="none", label="Unadjusted")[0]
    adj = ax.plot([], [], marker="o", color=NAVY, linestyle="none", label="Adjusted for methods and APK size")[0]
    for y, (_hyp, _rec, rho, rho_p, _ok) in zip(ys, parsed):
        ax.plot([rho, rho_p], [y, y], color=GREY, linewidth=0.6, zorder=2)
        ax.plot([rho], [y], marker="o", markerfacecolor="none", markeredgecolor=GREY, markeredgewidth=0.8, color=GREY, markersize=4.5, linestyle="none", zorder=3)
        ax.plot([rho_p], [y], marker="o", color=NAVY, markersize=4.5, linestyle="none", zorder=4)
    ax.set_yticks(ys)
    ax.set_yticklabels(YLABELS)
    ax.set_ylim(-0.6, len(HYPS) - 0.4)
    ax.set_xlabel("Spearman correlation with D")
    ax.legend(handles=[unadj, adj], loc="upper center", bbox_to_anchor=(0.5, -0.28), ncol=2, frameon=False)
    despine(ax)
    save_figure(fig, "fig3_size_adjustment")
    write_csv(
        OUT / "fig3_data.csv",
        ["hypothesis", "label", "rho", "rho_p", "source_file", "source_column"],
        [
            {
                "hypothesis": hyp,
                "label": label,
                "rho": rec["rho"],
                "rho_p": rec["rho_p"],
                "source_file": str(HYPOTHESES),
                "source_column": "rho,rho_p",
            }
            for (hyp, rec, _rho, _rho_p, _ok), label in zip(parsed, YLABELS)
        ],
    )
    return {
        "status": "OK",
        "source_files": [str(HYPOTHESES)],
        "columns": ["hypothesis", "rho", "rho_p"],
    }, None


def figure4(primary):
    if primary is None:
        return {"status": "SKIPPED: primary rho_p not in hypotheses.csv"}, None
    if not SENSITIVITY.is_file() or not ROBUSTNESS.is_file():
        return {"status": "SKIPPED: sensitivity.csv or robustness.csv missing"}, None
    sens_rows = read_csv(SENSITIVITY)
    rob_rows = read_csv(ROBUSTNESS)
    if not sens_rows or "rho_p" not in sens_rows[0] or not rob_rows or "rho_p" not in rob_rows[0]:
        return {"status": "SKIPPED: rho_p column missing from sensitivity.csv or robustness.csv"}, None
    sens = index_by_hypothesis(sens_rows)
    rob = {hyp: [] for hyp in HYPS}
    for rec in rob_rows:
        label = rec.get("label", "")
        outcome = rec.get("outcome", "")
        if rec.get("hypothesis") == "exploratory":
            continue
        if "M_flags" in label or outcome == "M_flags":
            continue
        if rec.get("hypothesis") in rob:
            rob[rec["hypothesis"]].append(rec)

    obf = [rec for rec in rob["H01"] if rec.get("label") == "exclude_obfuscation_top_quartile"]
    if len(obf) != 1:
        stop("STOP fig4 exclude_obfuscation_top_quartile H01 rows found: %s" % len(obf))
    obf_rho = float(obf[0]["rho_p"])
    obf_n = int(float(obf[0]["n"]))
    if abs(obf_rho - 0.296) > 0.001 or obf_n != 945:
        stop(
            "STOP fig4 assert failed exclude_obfuscation_top_quartile H01 rho_p=%s n=%s"
            % (obf[0]["rho_p"], obf[0]["n"])
        )

    rng = np.random.default_rng(42)
    points = []
    plotted_y = []
    for xpos, hyp in enumerate(HYPS):
        primary_rho = float(primary[hyp]["rho_p"])
        analyses = []
        for rec in sens[hyp]:
            analyses.append(("sensitivity", rec, SENSITIVITY))
        for rec in rob[hyp]:
            analyses.append(("robustness", rec, ROBUSTNESS))
        for kind, rec, source in analyses:
            jitter = float(rng.uniform(-0.18, 0.18))
            rho_p = float(rec["rho_p"])
            opposite = (primary_rho > 0 and rho_p < 0) or (primary_rho < 0 and rho_p > 0)
            if rec.get("label") == "stratified_fisher_pooled":
                marker = "hollow_square"
            elif rec.get("exposure") == "footprint_strict_nontoolchain_pct":
                marker = "hollow_triangle"
            else:
                marker = "grey_dot"
            points.append(
                {
                    "hypothesis": hyp,
                    "analysis_label": rec.get("label", ""),
                    "analysis_set": kind,
                    "marker": marker,
                    "rho_p_text": rec["rho_p"],
                    "rho_p": rho_p,
                    "x": xpos + jitter,
                    "y": rho_p,
                    "n": rec.get("n", ""),
                    "exposure": rec.get("exposure", ""),
                    "source_file": str(source),
                    "source_column": "rho_p",
                    "opposite_sign": opposite,
                }
            )
            plotted_y.append(rho_p)
        points.append(
            {
                "hypothesis": hyp,
                "analysis_label": "primary",
                "analysis_set": "primary",
                "marker": "navy_diamond",
                "rho_p_text": primary[hyp]["rho_p"],
                "rho_p": primary_rho,
                "x": float(xpos),
                "y": primary_rho,
                "n": primary[hyp].get("n", ""),
                "exposure": primary[hyp].get("exposure", "D"),
                "source_file": str(HYPOTHESES),
                "source_column": "rho_p",
                "opposite_sign": False,
            }
        )
        plotted_y.append(primary_rho)

    ymin = min(plotted_y)
    ymax = max(plotted_y)
    pad = 0.08 * (ymax - ymin)
    fig, ax = plt.subplots(figsize=(7.16, 2.9))
    ax.axhline(0, color=BLACK, linewidth=0.6, zorder=1)
    for point in points:
        if point["marker"] == "grey_dot":
            ax.plot(point["x"], point["y"], marker="o", color=GREY, markersize=3.0, linestyle="none", zorder=2)
        elif point["marker"] == "hollow_square":
            ax.plot(
                point["x"],
                point["y"],
                marker="s",
                markerfacecolor="none",
                markeredgecolor=GREY,
                markeredgewidth=0.8,
                markersize=5,
                linestyle="none",
                zorder=3,
            )
        elif point["marker"] == "hollow_triangle":
            ax.plot(
                point["x"],
                point["y"],
                marker="^",
                markerfacecolor="none",
                markeredgecolor=NAVY,
                markeredgewidth=0.8,
                markersize=5,
                linestyle="none",
                zorder=3,
            )
        else:
            ax.plot(point["x"], point["y"], marker="D", color=NAVY, markersize=6, linestyle="none", zorder=4)
    primary_handle = ax.plot([], [], marker="D", color=NAVY, markersize=6, linestyle="none")[0]
    other_handle = ax.plot([], [], marker="o", color=GREY, markersize=3.0, linestyle="none")[0]
    nont_handle = ax.plot(
        [],
        [],
        marker="^",
        markerfacecolor="none",
        markeredgecolor=NAVY,
        markeredgewidth=0.8,
        markersize=5,
        linestyle="none",
    )[0]
    pooled_handle = ax.plot(
        [],
        [],
        marker="s",
        markerfacecolor="none",
        markeredgecolor=GREY,
        markeredgewidth=0.8,
        markersize=5,
        linestyle="none",
    )[0]
    ax.legend(
        [primary_handle, other_handle, nont_handle, pooled_handle],
        [
            "Primary estimate",
            "Sensitivity/robustness analysis",
            "Non-toolchain footprint",
            "Stratified pooled (unadjusted)",
        ],
        loc="lower center",
        bbox_to_anchor=(0.5, 1.02),
        ncol=4,
        frameon=False,
        borderaxespad=0.0,
    )
    ax.set_xticks(range(len(HYPS)))
    ax.set_xticklabels(HYPS)
    ax.set_xlim(-0.55, len(HYPS) - 0.45)
    ax.set_ylim(ymin - pad, ymax + pad)
    ax.set_xlabel("Hypothesis")
    ax.set_ylabel(r"Partial Spearman correlation with D ($\rho_p$)")
    despine(ax)
    save_figure(fig, "fig4_robustness")
    write_csv(
        OUT / "fig4_data.csv",
        [
            "hypothesis",
            "analysis_label",
            "analysis_set",
            "marker",
            "rho_p",
            "x",
            "n",
            "exposure",
            "opposite_sign",
            "source_file",
            "source_column",
        ],
        [
            {
                "hypothesis": point["hypothesis"],
                "analysis_label": point["analysis_label"],
                "analysis_set": point["analysis_set"],
                "marker": point["marker"],
                "rho_p": point["rho_p_text"],
                "x": "%.10f" % point["x"],
                "n": point["n"],
                "exposure": point["exposure"],
                "opposite_sign": point["opposite_sign"],
                "source_file": point["source_file"],
                "source_column": point["source_column"],
            }
            for point in points
        ],
    )
    per_hyp = {}
    opposite = {}
    for hyp in HYPS:
        subset = [point for point in points if point["hypothesis"] == hyp and point["analysis_set"] != "primary"]
        per_hyp[hyp] = len(subset)
        opposite[hyp] = sum(1 for point in subset if point["opposite_sign"])
    return {
        "status": "OK",
        "source_files": [str(HYPOTHESES), str(SENSITIVITY), str(ROBUSTNESS)],
        "columns": ["hypothesis", "label", "exposure", "outcome", "n", "rho_p"],
        "n_plotted_analyses_per_hypothesis": per_hyp,
        "n_opposite_sign_to_primary": opposite,
        "primary_marker_included_in_counts": False,
    }, None


def quintile_groups(rows, column):
    groups = {name: [] for name in QUINTILES}
    for rec in rows:
        suffix = str(rec["stratum"])[-2:]
        if suffix not in groups:
            stop("STOP stratum suffix %s is not a size quintile" % suffix)
        value = float(rec[column])
        if not np.isfinite(value):
            stop("STOP non-finite %s" % column)
        groups[suffix].append(value)
    return groups


def style_boxes(bp):
    for box in bp["boxes"]:
        box.set_facecolor(FILL)
        box.set_edgecolor(NAVY)
        box.set_linewidth(0.6)
    for median in bp["medians"]:
        median.set_color(NAVY)
        median.set_linewidth(0.8)
    for whisker in bp["whiskers"]:
        whisker.set_color(NAVY)
        whisker.set_linewidth(0.6)
    for cap in bp["caps"]:
        cap.set_color(NAVY)
        cap.set_linewidth(0.6)
    for flier in bp["fliers"]:
        flier.set_marker("o")
        flier.set_markersize(2)
        flier.set_markerfacecolor(GREY)
        flier.set_markeredgecolor(GREY)
        flier.set_linestyle("none")


def draw_boxes(ax, groups):
    stats = []
    for name in QUINTILES:
        values = np.asarray(groups[name], dtype=float)
        if len(values) != 252:
            stop("STOP quintile %s n=%s expected 252" % (name, len(values)))
        stat = cbook.boxplot_stats(values, whis=1.5)[0]
        stat["label"] = name
        stats.append(stat)
    bp = ax.bxp(
        stats,
        patch_artist=True,
        showfliers=True,
        medianprops={"color": NAVY, "linewidth": 0.8},
        whiskerprops={"color": NAVY, "linewidth": 0.6},
        capprops={"color": NAVY, "linewidth": 0.6},
        flierprops={
            "marker": "o",
            "markersize": 2,
            "markerfacecolor": GREY,
            "markeredgecolor": GREY,
            "linestyle": "none",
        },
        boxprops={"facecolor": FILL, "edgecolor": NAVY, "linewidth": 0.6},
    )
    style_boxes(bp)
    ax.set_xlabel("APK-size quintile")
    despine(ax)
    return stats


def figure5(rows):
    if any(col not in rows[0] for col in ("stratum", "obfuscation_share", "D")):
        return {"status": "SKIPPED: stratum, obfuscation_share or D not in analysis_dataset.csv"}, None
    obf_groups = quintile_groups(rows, "obfuscation_share")
    d_values = [float(rec["D"]) for rec in rows]
    obf_values = [float(rec["obfuscation_share"]) for rec in rows]
    stats = []
    for name in QUINTILES:
        values = np.asarray(obf_groups[name], dtype=float)
        if len(values) != 252:
            stop("STOP quintile %s n=%s expected 252" % (name, len(values)))
        stat = cbook.boxplot_stats(values, whis=1.5)[0]
        stat["label"] = name
        stats.append(stat)
    fig, axes = plt.subplots(1, 2, figsize=(7.16, 2.4))
    rng = np.random.default_rng(42)
    for i, stat in enumerate(stats):
        for value in obf_groups[stat["label"]]:
            jitter = float(rng.uniform(-0.25, 0.25))
            axes[0].plot(
                i + jitter,
                value,
                marker="o",
                color=NAVY,
                markersize=3,
                alpha=0.25,
                linestyle="none",
                markeredgewidth=0,
            )
        axes[0].plot(
            i,
            stat["mean"],
            marker="D",
            markerfacecolor="white",
            markeredgecolor=NAVY,
            markeredgewidth=1.2,
            markersize=7,
            linestyle="none",
            zorder=4,
        )
    axes[0].set_xticks(range(len(QUINTILES)))
    axes[0].set_xticklabels(QUINTILES)
    axes[0].set_xlim(-0.55, len(QUINTILES) - 0.45)
    axes[0].set_ylim(0, 0.85)
    axes[0].set_xlabel("APK-size quintile")
    axes[0].set_ylabel("Obfuscated share of packages")
    despine(axes[0])
    axes[0].text(-0.02, 1.04, "(a)", transform=axes[0].transAxes, ha="right", va="bottom", fontsize=8, color=BLACK)
    axes[1].scatter(obf_values, d_values, s=4, c=NAVY, alpha=0.35, linewidths=0)
    axes[1].set_xlabel("Obfuscated share of packages")
    axes[1].set_ylabel("SDK footprint D (%)")
    axes[1].text(-0.02, 1.04, "(b)", transform=axes[1].transAxes, ha="right", va="bottom", fontsize=8, color=BLACK)
    despine(axes[1])
    fig.subplots_adjust(wspace=0.35)
    save_figure(fig, "fig5_obfuscation")

    data_rows = []
    for stat in stats:
        values = np.asarray(obf_groups[stat["label"]], dtype=float)
        n_gt = int(np.sum(values > 0))
        data_rows.append(
            {
                "element": "box",
                "panel": "a",
                "quintile": stat["label"],
                "n": len(values),
                "median": stat["med"],
                "mean": stat["mean"],
                "q1": stat["q1"],
                "q3": stat["q3"],
                "fraction_gt_0": n_gt / len(values),
                "whisker_low": stat["whislo"],
                "whisker_high": stat["whishi"],
                "flier": "",
                "obfuscation_share": "",
                "D": "",
                "source_file": str(DATASET),
                "source_column": "stratum,obfuscation_share",
            }
        )
        data_rows.append(
            {
                "element": "mean",
                "panel": "a",
                "quintile": stat["label"],
                "n": "",
                "median": "",
                "mean": stat["mean"],
                "q1": "",
                "q3": "",
                "fraction_gt_0": "",
                "whisker_low": "",
                "whisker_high": "",
                "flier": "",
                "obfuscation_share": stat["mean"],
                "D": "",
                "source_file": str(DATASET),
                "source_column": "stratum,obfuscation_share",
            }
        )
    for rec in rows:
        data_rows.append(
            {
                "element": "point",
                "panel": "b",
                "quintile": str(rec["stratum"])[-2:],
                "n": "",
                "median": "",
                "mean": "",
                "q1": "",
                "q3": "",
                "fraction_gt_0": "",
                "whisker_low": "",
                "whisker_high": "",
                "flier": "",
                "obfuscation_share": rec["obfuscation_share"],
                "D": rec["D"],
                "source_file": str(DATASET),
                "source_column": "obfuscation_share,D",
            }
        )
    write_csv(
        OUT / "fig5_data.csv",
        [
            "element",
            "panel",
            "quintile",
            "n",
            "median",
            "mean",
            "q1",
            "q3",
            "fraction_gt_0",
            "whisker_low",
            "whisker_high",
            "flier",
            "obfuscation_share",
            "D",
            "source_file",
            "source_column",
        ],
        data_rows,
    )
    return {
        "status": "OK",
        "source_files": [str(DATASET)],
        "columns": ["included", "stratum", "obfuscation_share", "D"],
        "n": 1260,
    }, None


def figure6(rows):
    if any(col not in rows[0] for col in ("stratum", "D")):
        return {"status": "SKIPPED: stratum or D not in analysis_dataset.csv"}, None
    groups = quintile_groups(rows, "D")
    fig, ax = plt.subplots(figsize=(3.5, 2.2))
    stats = draw_boxes(ax, groups)
    ax.set_ylabel("SDK footprint D (%)")
    save_figure(fig, "fig6_footprint_by_size")
    data_rows = []
    for stat in stats:
        values = np.asarray(groups[stat["label"]], dtype=float)
        data_rows.append(
            {
                "element": "box",
                "quintile": stat["label"],
                "n": int(values.size),
                "median": stat["med"],
                "q1": stat["q1"],
                "q3": stat["q3"],
                "minimum": float(np.min(values)),
                "maximum": float(np.max(values)),
                "whisker_low": stat["whislo"],
                "whisker_high": stat["whishi"],
                "flier": "",
                "source_file": str(DATASET),
                "source_column": "stratum,D",
            }
        )
        for flier in np.atleast_1d(stat["fliers"]):
            if np.size(stat["fliers"]) == 0:
                continue
            data_rows.append(
                {
                    "element": "flier",
                    "quintile": stat["label"],
                    "n": "",
                    "median": "",
                    "q1": "",
                    "q3": "",
                    "minimum": "",
                    "maximum": "",
                    "whisker_low": "",
                    "whisker_high": "",
                    "flier": float(flier),
                    "source_file": str(DATASET),
                    "source_column": "stratum,D",
                }
            )
    write_csv(
        OUT / "fig6_data.csv",
        [
            "element",
            "quintile",
            "n",
            "median",
            "q1",
            "q3",
            "minimum",
            "maximum",
            "whisker_low",
            "whisker_high",
            "flier",
            "source_file",
            "source_column",
        ],
        data_rows,
    )
    return {
        "status": "OK",
        "source_files": [str(DATASET)],
        "columns": ["included", "stratum", "D"],
        "n_per_quintile": 252,
    }, None


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    font_name = choose_font()
    apply_style(font_name)
    input_sha = check_hashes()
    for path in (HYPOTHESES, SENSITIVITY, ROBUSTNESS):
        input_sha[str(path)] = sha256(path)

    included = load_included()
    primary = load_primary()
    figure_meta = {}
    figure_meta["fig1_validation_matrix"], _skip = figure1()
    figure_meta["fig2_primary_forest"], _skip = figure2(primary)
    figure_meta["fig3_size_adjustment"], _skip = figure3(primary)
    figure_meta["fig4_robustness"], _skip = figure4(primary)
    figure_meta["fig5_obfuscation"], _skip = figure5(included)
    figure_meta["fig6_footprint_by_size"], _skip = figure6(included)

    output_paths = sorted(path for path in OUT.iterdir() if path.is_file() and path.name != "figures_manifest.json")
    output_sha = {str(path): sha256(path) for path in output_paths}
    manifest = {
        "run_timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python_version": platform.python_version(),
        "matplotlib_version": matplotlib.__version__,
        "font": font_name,
        "input_sha256": input_sha,
        "output_sha256": output_sha,
        "figures": figure_meta,
    }
    manifest_path = OUT / "figures_manifest.json"
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")
    print("MANIFEST", manifest_path)
    for name, meta in figure_meta.items():
        print(name, meta.get("status"))


if __name__ == "__main__":
    main()
