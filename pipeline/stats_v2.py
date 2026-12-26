import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

import numpy as np
from scipy.stats import bootstrap, rankdata, shapiro, spearmanr, t as student_t

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg
import indicators_v2 as ind
from classify_v2 import load_catalog

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATS_DIR = os.path.join(ind.RESULTS, "stats")
SUPP_CSV = os.path.join(ind.RESULTS, "indicators_supp", "indicators_supp_v2.csv")
DATASET = os.path.join(STATS_DIR, "analysis_dataset.csv")
FREEZE_PATH = os.path.join(STATS_DIR, "stats_freeze.json")
N_RESAMPLES = 10000
UNRECOVERABLE_NSC_SHA = ind.UNRECOVERABLE_NSC_SHA
INDICATOR_FROM_CSV = list(ind.INDICATOR_COLUMNS) + ["m_exp_anomalies", "notes"]


def rank(x):
    return rankdata(np.asarray(x, dtype=float), method="average")


def _as_float(a):
    return np.asarray(a, dtype=float)


def _complete_mask(*cols):
    mask = np.ones(len(cols[0]), dtype=bool)
    for c in cols:
        mask &= np.isfinite(_as_float(c))
    return mask


def partial_spearman(x, y, covariates):
    x = _as_float(x)
    y = _as_float(y)
    covs = [_as_float(c) for c in covariates]
    mask = _complete_mask(x, y, *covs)
    x = x[mask]
    y = y[mask]
    covs = [c[mask] for c in covs]
    n = int(x.size)
    k = len(covs)
    rx = rank(x)
    ry = rank(y)
    if k == 0:
        X = np.ones((n, 1), dtype=float)
    else:
        rcovs = [rank(c) for c in covs]
        X = np.column_stack([np.ones(n, dtype=float)] + rcovs)
    bx, *_ = np.linalg.lstsq(X, rx, rcond=None)
    by, *_ = np.linalg.lstsq(X, ry, rcond=None)
    resid_x = rx - X.dot(bx)
    resid_y = ry - X.dot(by)
    sx = np.std(resid_x, ddof=0)
    sy = np.std(resid_y, ddof=0)
    if sx == 0.0 or sy == 0.0:
        r = float("nan")
    else:
        r = float(np.corrcoef(resid_x, resid_y)[0, 1])
    df = n - 2 - k
    if not np.isfinite(r) or abs(r) >= 1.0 or df <= 0:
        t_stat = float("inf") if (np.isfinite(r) and abs(r) >= 1.0 and df > 0) else float("nan")
    else:
        t_stat = float(r * np.sqrt(df / (1.0 - r * r)))
    if not np.isfinite(t_stat) or df <= 0:
        p_two = float("nan")
        p_greater = float("nan")
    else:
        p_two = float(2.0 * student_t.sf(abs(t_stat), df))
        p_greater = float(student_t.sf(t_stat, df))
    return {
        "r": r,
        "t": t_stat,
        "df": df,
        "p_two": p_two,
        "p_greater": p_greater,
        "n": n,
        "k": k,
    }


def bootstrap_ci(statistic, n, level):
    data = (np.arange(n),)

    def wrapped(idx):
        idx = np.asarray(idx, dtype=int).reshape(-1)
        return float(statistic(idx))

    def _run(method):
        rng = np.random.default_rng(42)
        res = bootstrap(
            data,
            wrapped,
            n_resamples=N_RESAMPLES,
            confidence_level=level,
            method=method,
            random_state=rng,
            vectorized=False,
        )
        lo = float(res.confidence_interval.low)
        hi = float(res.confidence_interval.high)
        return lo, hi

    try:
        lo, hi = _run("BCa")
        if np.isnan(lo) or np.isnan(hi):
            raise ValueError("BCa returned NaN")
        return lo, hi, False
    except Exception:
        lo, hi = _run("percentile")
        return lo, hi, True


def percentile_rank(x):
    x = np.asarray(x, dtype=float)
    out = np.full(x.shape, np.nan, dtype=float)
    ok = np.isfinite(x)
    if not np.any(ok):
        return out
    n = int(np.sum(ok))
    out[ok] = rankdata(x[ok], method="average") / float(n)
    return out


def vif(ranked_p, ranked_a, ranked_n):
    cols = {
        "P": _as_float(ranked_p),
        "A": _as_float(ranked_a),
        "N": _as_float(ranked_n),
    }
    names = ["P", "A", "N"]
    out = {}
    for name in names:
        y = cols[name]
        others = [cols[o] for o in names if o != name]
        mask = _complete_mask(y, *others)
        y = y[mask]
        X = np.column_stack([np.ones(y.size)] + [o[mask] for o in others])
        b, *_ = np.linalg.lstsq(X, y, rcond=None)
        pred = X.dot(b)
        ss_res = float(np.sum((y - pred) ** 2))
        ss_tot = float(np.sum((y - np.mean(y)) ** 2))
        r2 = 1.0 - ss_res / ss_tot if ss_tot != 0.0 else float("nan")
        out[name] = float("inf") if r2 >= 1.0 else float(1.0 / (1.0 - r2))
    return out


def cronbach_alpha(ranked_p, ranked_a, ranked_n):
    items = np.column_stack(
        [_as_float(ranked_p), _as_float(ranked_a), _as_float(ranked_n)]
    )
    mask = np.all(np.isfinite(items), axis=1)
    items = items[mask]
    k = items.shape[1]
    item_vars = np.var(items, axis=0, ddof=1)
    total_var = np.var(np.sum(items, axis=1), ddof=1)
    if total_var == 0.0:
        return float("nan")
    return float((k / (k - 1.0)) * (1.0 - np.sum(item_vars) / total_var))


def fisher_pool(pairs):
    used = []
    skipped = []
    for r, n in pairs:
        if n < 4:
            skipped.append((r, n))
            continue
        used.append((float(r), int(n)))
    if not used:
        return {
            "r": float("nan"),
            "ci_low": float("nan"),
            "ci_high": float("nan"),
            "n_strata": 0,
            "n_total": 0,
            "skipped": skipped,
        }
    zs = []
    weights = []
    n_total = 0
    for r, n in used:
        r_clip = min(max(r, -1.0 + 1e-15), 1.0 - 1e-15)
        zs.append(np.arctanh(r_clip))
        weights.append(n - 3)
        n_total += n
    zs = np.asarray(zs, dtype=float)
    weights = np.asarray(weights, dtype=float)
    z_bar = float(np.sum(weights * zs) / np.sum(weights))
    se = float(1.0 / np.sqrt(np.sum(weights)))
    return {
        "r": float(np.tanh(z_bar)),
        "ci_low": float(np.tanh(z_bar - 1.959963984540054 * se)),
        "ci_high": float(np.tanh(z_bar + 1.959963984540054 * se)),
        "n_strata": len(used),
        "n_total": n_total,
        "skipped": skipped,
    }


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _to_num(v):
    if v is None:
        return np.nan
    s = str(v).strip()
    if s == "":
        return np.nan
    try:
        return float(s)
    except ValueError:
        return np.nan


def _fmt(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "True" if v else "False"
    if isinstance(v, (int, np.integer)):
        return str(int(v))
    if isinstance(v, (float, np.floating)):
        if np.isnan(v):
            return ""
        return repr(float(v))
    return str(v)


def write_csv(path, fieldnames, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: _fmt(row.get(k, "")) for k in fieldnames})


def load_csv_map(path, key="sha256"):
    out = {}
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            out[str(row[key]).upper()] = row
    return out


def load_nsc_recovered_shas():
    shas = set()
    path = os.path.join(ind.RESULTS, "supp2", "nsc_recovery_log.csv")
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            shas.add(str(row["sha256"]).upper())
    shas.add(UNRECOVERABLE_NSC_SHA)
    return shas


def white_label_value(sha, pkg, comps):
    launchers = []
    for c in comps.get(sha, []):
        if ind.is_true(c.get("is_launcher")):
            launchers.append(c.get("name") or "")
    if not launchers:
        return ""
    prefix = (pkg or "") + "."
    if any(name.startswith(prefix) for name in launchers):
        return False
    return True


def build_analysis_dataset():
    os.makedirs(STATS_DIR, exist_ok=True)
    sample_rows = []
    with open(os.path.join(ind.RESULTS, "analytic_sample.csv"), encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            sample_rows.append(row)
    apk_rows, _ = ind.load_apk_level()
    comps = ind.load_grouped_csv(os.path.join(ind.RESULTS, "components_long.csv"))
    frozen = load_csv_map(os.path.join(ind.RESULTS, "indicators", "indicators_v2.csv"))
    supp = load_csv_map(SUPP_CSV)
    nsc_rec = load_nsc_recovered_shas()

    included_shas = []
    lt2_shas = []
    for row in sample_rows:
        sha = str(row["sha256"]).upper()
        if str(row["included"]) in ind.INCLUDED_VALUES:
            included_shas.append(sha)
        if (
            str(row.get("role", "")).strip().lower() == "primary"
            and str(row.get("exclusion_reason", "")).strip() == "lt2_sdk_namespaces"
        ):
            lt2_shas.append(sha)
    keep = included_shas + lt2_shas
    keep_set = set(keep)
    sample_by = {str(r["sha256"]).upper(): r for r in sample_rows}

    fields = [
        "sha256",
        "role",
        "included",
        "in_eligibility_sample",
        "stratum",
        "D",
        "footprint_inclusive_pct",
        "footprint_strict_nontoolchain_pct",
        "footprint_service_pct",
        "n_methods_defined",
        "apk_bytes_disk",
        "apk_size_androzoo",
    ] + [c for c in INDICATOR_FROM_CSV if c != "D"] + [
        "N_audited",
        "framework_present",
        "obfuscation_share",
        "white_label_proxy",
        "nsc_recovered_apktool",
    ]

    n_size_ne = 0
    n_fw_true = 0
    n_wl = Counter()
    out_rows = []
    for sha in keep:
        srow = sample_by[sha]
        apk = apk_rows[sha]
        role = srow["role"]
        included = str(srow["included"]) in ind.INCLUDED_VALUES
        in_elig = (
            str(role).strip().lower() == "primary"
            and str(srow.get("exclusion_reason", "")).strip() != "parse_failure"
        )
        apk_path = os.path.join(cfg.APK_DIR, sha + ".apk")
        apk_bytes = os.path.getsize(apk_path)
        androzoo = _to_num(apk.get("apk_size"))
        if np.isfinite(androzoo) and float(apk_bytes) != float(androzoo):
            n_size_ne += 1
        n_fw = _to_num(apk.get("n_packages_framework"))
        n_obf = _to_num(apk.get("n_packages_obfuscated"))
        n_tot = _to_num(apk.get("n_packages_total"))
        fw_present = bool(n_fw > 0) if np.isfinite(n_fw) else ""
        if fw_present is True:
            n_fw_true += 1
        if not np.isfinite(n_tot) or n_tot == 0:
            raise RuntimeError("n_packages_total missing or zero for %s" % sha)
        obf_share = float(n_obf / n_tot)
        wl = white_label_value(sha, apk.get("package") or "", comps)
        if wl is True:
            n_wl["True"] += 1
        elif wl is False:
            n_wl["False"] += 1
        else:
            n_wl["empty"] += 1
        if included:
            src = frozen[sha]
        else:
            src = supp[sha]
        rec = {
            "sha256": sha,
            "role": role,
            "included": included,
            "in_eligibility_sample": in_elig,
            "stratum": srow["stratum"],
            "D": src.get("D", apk.get(ind.D_COLUMN)),
            "footprint_inclusive_pct": apk.get("footprint_inclusive_pct"),
            "footprint_strict_nontoolchain_pct": apk.get(
                "footprint_strict_nontoolchain_pct"
            ),
            "footprint_service_pct": apk.get("footprint_service_pct"),
            "n_methods_defined": apk.get("n_methods_defined"),
            "apk_bytes_disk": apk_bytes,
            "apk_size_androzoo": apk.get("apk_size"),
            "N_audited": supp[sha]["N_audited"],
            "framework_present": fw_present,
            "obfuscation_share": obf_share,
            "white_label_proxy": wl,
            "nsc_recovered_apktool": sha in nsc_rec,
        }
        for col in INDICATOR_FROM_CSV:
            if col == "D":
                continue
            rec[col] = src.get(col, "")
        out_rows.append(rec)
    write_csv(DATASET, fields, out_rows)
    print("ANALYSIS_DATASET_N", len(out_rows))
    print("APK_BYTES_DISK_NE_ANDROZOO", n_size_ne)
    print("FRAMEWORK_PRESENT_TRUE", n_fw_true)
    print("WHITE_LABEL_PROXY_TRUE", n_wl["True"])
    print("WHITE_LABEL_PROXY_FALSE", n_wl["False"])
    print("WHITE_LABEL_PROXY_EMPTY", n_wl["empty"])
    print("N_INCLUDED_IN_DATASET", sum(1 for r in out_rows if r["included"] is True))
    print("N_ELIGIBILITY_TRUE", sum(1 for r in out_rows if r["in_eligibility_sample"] is True))
    return out_rows


def _col(rows, name):
    return np.asarray([_to_num(r.get(name)) for r in rows], dtype=float)


def _bool_col(rows, name, true=True):
    out = []
    for r in rows:
        v = r.get(name)
        if v is True or str(v) == "True":
            out.append(1.0 if true else 0.0)
        elif v is False or str(v) == "False":
            out.append(0.0 if true else 1.0)
        else:
            out.append(np.nan)
    return np.asarray(out, dtype=float)


def unadjusted_spearman(x, y):
    mask = _complete_mask(x, y)
    if int(np.sum(mask)) < 2:
        return float("nan"), float("nan"), int(np.sum(mask))
    res = spearmanr(_as_float(x)[mask], _as_float(y)[mask])
    return float(res.statistic), float(res.pvalue), int(np.sum(mask))


def run_rho_p(x, y, covs, levels):
    mask = _complete_mask(x, y, *covs)
    x2 = _as_float(x)[mask]
    y2 = _as_float(y)[mask]
    covs2 = [_as_float(c)[mask] for c in covs]
    res = partial_spearman(x2, y2, covs2)
    n = res["n"]

    def stat(idx):
        return float(
            partial_spearman(x2[idx], y2[idx], [c[idx] for c in covs2])["r"]
        )

    out = dict(res)
    rho, p_s, n_s = unadjusted_spearman(x2, y2)
    out["rho"] = rho
    out["p_spearman"] = p_s
    out["n_spearman"] = n_s
    for level in levels:
        lo, hi, fb = bootstrap_ci(stat, n, level)
        key = "%s" % level
        out["ci_%s_low" % key] = lo
        out["ci_%s_high" % key] = hi
        out["ci_%s_fallback" % key] = fb
    return out


def _weights_perturb(which, factor):
    names = ["P", "A", "N"]
    w = {n: 1.0 / 3.0 for n in names}
    w[which] = (1.0 / 3.0) * factor
    remain = 1.0 - w[which]
    others = [n for n in names if n != which]
    for n in others:
        w[n] = remain / 2.0
    return w


def _composite(pr, weights):
    out = np.zeros(len(next(iter(pr.values()))), dtype=float)
    miss = np.zeros(out.shape, dtype=bool)
    for name, w in weights.items():
        arr = pr[name]
        miss |= ~np.isfinite(arr)
        out = out + w * np.where(np.isfinite(arr), arr, 0.0)
    out[miss] = np.nan
    return out


def load_dataset_rows():
    rows = []
    with open(DATASET, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            rec = dict(row)
            rec["included"] = str(rec["included"]) in ("True", "true", "1")
            rec["in_eligibility_sample"] = str(rec["in_eligibility_sample"]) in (
                "True",
                "true",
                "1",
            )
            wl = rec.get("white_label_proxy", "")
            if wl == "True":
                rec["white_label_proxy"] = True
            elif wl == "False":
                rec["white_label_proxy"] = False
            else:
                rec["white_label_proxy"] = ""
            rec["framework_present"] = str(rec.get("framework_present")) in (
                "True",
                "true",
                "1",
            )
            rec["nsc_recovered_apktool"] = str(rec.get("nsc_recovered_apktool")) in (
                "True",
                "true",
                "1",
            )
            rows.append(rec)
    return rows


def call_site_counts(included_shas):
    catalog = load_catalog()
    primary, _axp, _cond = ind.load_api_maps()
    counts = Counter()
    apk_rows, _ = ind.load_apk_level()
    for sha in included_shas:
        raw_path = os.path.join(cfg.RAW_DIR, sha + ".json")
        obj = ind.load_json(raw_path)
        app_id = obj.get("package") or ""
        cache = {}
        for cr in ind.load_raw_calls(sha):
            key = (cr["target_class"], cr["target_method"])
            if key not in primary:
                continue
            cat, _n, _c, _fw = ind.classify_cached(
                cr.get("caller_package") or "", app_id, catalog, cache
            )
            counts[cat] += int(cr["n_callsites"])
    total = sum(counts.values())
    rows = []
    for cat in sorted(counts):
        n = counts[cat]
        rows.append(
            {
                "analysis": "sensitive_api_callsites_by_attribution",
                "category": cat,
                "count": n,
                "share": (n / total) if total else float("nan"),
                "total": total,
            }
        )
    return rows, total


def run_plan(log_lines):
    rows_all = load_dataset_rows()
    included = [r for r in rows_all if r["included"]]
    if len(included) != 1260:
        raise RuntimeError("included n=%s expected 1260" % len(included))
    log_lines.append("N_INCLUDED %s" % len(included))

    d = _col(included, "D")
    rmd = _col(included, "R_minusD")
    p = _col(included, "P")
    a = _col(included, "A")
    n = _col(included, "N")
    m_sdk = _col(included, "M_exp_sdk")
    m_exp = _col(included, "M_exp")
    methods = _col(included, "n_methods_defined")
    apk_bytes = _col(included, "apk_bytes_disk")
    covs2 = [methods, apk_bytes]

    # 5.1
    norm_vars = [
        ("D", d),
        ("R_minusD", rmd),
        ("P", p),
        ("A", a),
        ("N", n),
        ("M_exp_sdk", m_sdk),
        ("M_exp", m_exp),
        ("n_methods_defined", methods),
        ("apk_bytes_disk", apk_bytes),
    ]
    norm_rows = []
    for name, arr in norm_vars:
        ok = arr[np.isfinite(arr)]
        w, pv = shapiro(ok)
        norm_rows.append(
            {
                "variable": name,
                "n": int(ok.size),
                "W": float(w),
                "p": float(pv),
            }
        )
        log_lines.append("SHAPIRO %s n=%s W=%s p=%s" % (name, ok.size, w, pv))
    write_csv(
        os.path.join(STATS_DIR, "normality.csv"),
        ["variable", "n", "W", "p"],
        norm_rows,
    )

    hyps = [
        ("H01", "R_minusD", rmd),
        ("H02", "P", p),
        ("H03", "A", a),
        ("H04", "N", n),
        ("H06", "M_exp_sdk", m_sdk),
    ]
    primary = {}
    hyp_rows = []
    for hid, oname, y in hyps:
        res = run_rho_p(d, y, covs2, (0.99, 0.95))
        p_bon = min(1.0, 5.0 * res["p_two"]) if np.isfinite(res["p_two"]) else float("nan")
        sig = bool(res["p_two"] < 0.01) if np.isfinite(res["p_two"]) else False
        rec = {
            "hypothesis": hid,
            "exposure": "D",
            "outcome": oname,
            "n": res["n"],
            "rho": res["rho"],
            "p_spearman": res["p_spearman"],
            "rho_p": res["r"],
            "t": res["t"],
            "df": res["df"],
            "p_two_sided": res["p_two"],
            "p_bonferroni": p_bon,
            "significant": sig,
            "ci99_low": res["ci_0.99_low"],
            "ci99_high": res["ci_0.99_high"],
            "ci99_fallback": res["ci_0.99_fallback"],
            "ci95_low": res["ci_0.95_low"],
            "ci95_high": res["ci_0.95_high"],
            "ci95_fallback": res["ci_0.95_fallback"],
        }
        primary[hid] = rec
        hyp_rows.append(rec)
        log_lines.append(
            "HYP %s rho=%s rho_p=%s p_two=%s p_bonf=%s sig=%s"
            % (hid, rec["rho"], rec["rho_p"], rec["p_two_sided"], p_bon, sig)
        )
    write_csv(
        os.path.join(STATS_DIR, "hypotheses.csv"),
        [
            "hypothesis",
            "exposure",
            "outcome",
            "n",
            "rho",
            "p_spearman",
            "rho_p",
            "t",
            "df",
            "p_two_sided",
            "p_bonferroni",
            "significant",
            "ci99_low",
            "ci99_high",
            "ci99_fallback",
            "ci95_low",
            "ci95_high",
            "ci95_fallback",
        ],
        hyp_rows,
    )

    # 5.3
    pr_p = percentile_rank(p)
    pr_a = percentile_rank(a)
    pr_n = percentile_rank(n)
    vif_vals = vif(rank(p), rank(a), rank(n))
    vif_ok = all(v < 3.3 for v in vif_vals.values())
    h05 = run_rho_p(rmd, m_exp, covs2, (0.95,))
    h05_sig = bool(h05["p_greater"] < 0.05) if np.isfinite(h05["p_greater"]) else False
    alpha = cronbach_alpha(rank(p), rank(a), rank(n))
    construct_rows = [
        {
            "check": "VIF_P",
            "value": vif_vals["P"],
            "criterion": "all_VIF<3.3",
            "criterion_met": vif_ok,
        },
        {
            "check": "VIF_A",
            "value": vif_vals["A"],
            "criterion": "all_VIF<3.3",
            "criterion_met": vif_ok,
        },
        {
            "check": "VIF_N",
            "value": vif_vals["N"],
            "criterion": "all_VIF<3.3",
            "criterion_met": vif_ok,
        },
        {
            "check": "VIF_all_lt_3.3",
            "value": vif_ok,
            "criterion": "all_VIF<3.3",
            "criterion_met": vif_ok,
        },
        {
            "check": "H05_H15_rho_p_RminusD_M_exp",
            "value": h05["r"],
            "n": h05["n"],
            "t": h05["t"],
            "df": h05["df"],
            "p_greater": h05["p_greater"],
            "significant_0.05": h05_sig,
            "ci95_low": h05["ci_0.95_low"],
            "ci95_high": h05["ci_0.95_high"],
            "ci95_fallback": h05["ci_0.95_fallback"],
        },
        {
            "check": "cronbach_alpha_ranked_P_A_N",
            "value": alpha,
        },
    ]
    write_csv(
        os.path.join(STATS_DIR, "construct_validity.csv"),
        [
            "check",
            "value",
            "n",
            "t",
            "df",
            "p_greater",
            "significant_0.05",
            "ci95_low",
            "ci95_high",
            "ci95_fallback",
            "criterion",
            "criterion_met",
        ],
        construct_rows,
    )
    log_lines.append("VIF %s criterion_met=%s" % (vif_vals, vif_ok))
    log_lines.append(
        "H05 rho_p=%s p_greater=%s sig=%s" % (h05["r"], h05["p_greater"], h05_sig)
    )
    log_lines.append("CRONBACH %s" % alpha)

    pr = {"P": pr_p, "A": pr_a, "N": pr_n}
    sens_rows = []
    applicable = defaultdict(list)

    def add_sens(label, hid, exposure, outcome, x, y, covs=None):
        if covs is None:
            covs = covs2
        res = run_rho_p(x, y, covs, (0.95,))
        rec = {
            "label": label,
            "hypothesis": hid,
            "exposure": exposure,
            "outcome": outcome,
            "n": res["n"],
            "rho_p": res["r"],
            "ci95_low": res["ci_0.95_low"],
            "ci95_high": res["ci_0.95_high"],
            "fallback": res["ci_0.95_fallback"],
        }
        sens_rows.append(rec)
        applicable[hid].append(rec)
        log_lines.append(
            "SENS %s %s rho_p=%s n=%s" % (label, hid, res["r"], res["n"])
        )
        return rec

    for which in ("P", "A", "N"):
        for factor, tag in ((1.1, "plus10"), (0.9, "minus10")):
            w = _weights_perturb(which, factor)
            y = _composite(pr, w)
            add_sens(
                "RminusD_weight_%s_%s" % (which, tag),
                "H01",
                "D",
                "R_minusD_weight_%s_%s" % (which, tag),
                d,
                y,
            )
    for left_out, kept in (
        ("N", ("P", "A")),
        ("A", ("P", "N")),
        ("P", ("A", "N")),
    ):
        w = {k: 0.5 for k in kept}
        y = _composite(pr, w)
        add_sens(
            "RminusD_loo_without_%s" % left_out,
            "H01",
            "D",
            "R_minusD_loo_without_%s" % left_out,
            d,
            y,
        )

    variant_map = {
        "H02": [("P_ext", _col(included, "P_ext")), ("P_declared", _col(included, "P_declared")), ("P_no_storage", _col(included, "P_no_storage"))],
        "H03": [("A_union", _col(included, "A_union")), ("A_noncond", _col(included, "A_noncond")), ("A_calls", _col(included, "A_calls"))],
        "H04": [("N_frozen", _col(included, "N_frozen")), ("N_reg", _col(included, "N_reg")), ("N_audited", _col(included, "N_audited"))],
    }
    base_pr_name = {"H02": "P", "H03": "A", "H04": "N"}
    for hid, variants in variant_map.items():
        for vname, varr in variants:
            add_sens(
                "variant_%s_in_%s" % (vname, hid),
                hid,
                "D",
                vname,
                d,
                varr,
            )
            pr_alt = dict(pr)
            pr_alt[base_pr_name[hid]] = percentile_rank(varr)
            y = _composite(pr_alt, {"P": 1.0 / 3.0, "A": 1.0 / 3.0, "N": 1.0 / 3.0})
            add_sens(
                "H01_RminusD_with_%s" % vname,
                "H01",
                "D",
                "R_minusD_with_%s" % vname,
                d,
                y,
            )
    add_sens("variant_M_exp_in_H06", "H06", "D", "M_exp", d, m_exp)

    for exp_name in (
        "footprint_inclusive_pct",
        "footprint_strict_nontoolchain_pct",
        "footprint_service_pct",
    ):
        x = _col(included, exp_name)
        for hid, oname, y in hyps:
            add_sens(
                "exposure_%s_in_%s" % (exp_name, hid),
                hid,
                exp_name,
                oname,
                x,
                y,
            )

    write_csv(
        os.path.join(STATS_DIR, "sensitivity.csv"),
        [
            "label",
            "hypothesis",
            "exposure",
            "outcome",
            "n",
            "rho_p",
            "ci95_low",
            "ci95_high",
            "fallback",
        ],
        sens_rows,
    )

    # 5.5
    rob_rows = []
    strat_rows = []

    def add_rob(label, hid, exposure, outcome, x, y, covs=None):
        if covs is None:
            covs = covs2
        res = run_rho_p(x, y, covs, (0.95,))
        rec = {
            "label": label,
            "hypothesis": hid,
            "exposure": exposure,
            "outcome": outcome,
            "n": res["n"],
            "rho_p": res["r"],
            "ci95_low": res["ci_0.95_low"],
            "ci95_high": res["ci_0.95_high"],
            "fallback": res["ci_0.95_fallback"],
        }
        rob_rows.append(rec)
        if not label.startswith("M_flags"):
            applicable[hid].append(rec)
        log_lines.append(
            "ROB %s %s rho_p=%s n=%s" % (label, hid, res["r"], res["n"])
        )
        return rec

    native = [r for r in included if r["framework_present"] is False]
    log_lines.append("N_NATIVE_ONLY %s" % len(native))
    fw_rank_cov = _bool_col(included, "framework_present")
    obf = _col(included, "obfuscation_share")
    p75 = float(np.percentile(obf, 75))
    log_lines.append("OBFUSCATION_P75 %s" % p75)
    no_obf = [r for r, v in zip(included, obf) if np.isfinite(v) and v <= p75]
    no_wl = [r for r in included if r["white_label_proxy"] is not True]
    elig = [r for r in rows_all if r["in_eligibility_sample"]]
    log_lines.append("N_ELIGIBILITY %s" % len(elig))
    log_lines.append("N_EXCLUDE_OBF_TOPQ %s" % len(no_obf))
    log_lines.append("N_EXCLUDE_WHITELABEL_TRUE %s" % len(no_wl))

    def pack(subset, names):
        return {name: _col(subset, name) for name in names}

    for hid, oname, _y in hyps:
        yname = oname
        add_rob(
            "native_only",
            hid,
            "D",
            yname,
            _col(native, "D"),
            _col(native, yname),
            [_col(native, "n_methods_defined"), _col(native, "apk_bytes_disk")],
        )
        add_rob(
            "framework_covariate",
            hid,
            "D",
            yname,
            d,
            _col(included, yname),
            [methods, apk_bytes, fw_rank_cov],
        )
        add_rob(
            "exclude_obfuscation_top_quartile",
            hid,
            "D",
            yname,
            _col(no_obf, "D"),
            _col(no_obf, yname),
            [_col(no_obf, "n_methods_defined"), _col(no_obf, "apk_bytes_disk")],
        )
        add_rob(
            "exclude_white_label_proxy_true",
            hid,
            "D",
            yname,
            _col(no_wl, "D"),
            _col(no_wl, yname),
            [_col(no_wl, "n_methods_defined"), _col(no_wl, "apk_bytes_disk")],
        )

    strata = sorted(set(r["stratum"] for r in included))
    log_lines.append("N_STRATA %s" % len(strata))
    for hid, oname, _y in hyps:
        pairs = []
        for st in strata:
            sub = [r for r in included if r["stratum"] == st]
            rho, p_s, n_s = unadjusted_spearman(_col(sub, "D"), _col(sub, oname))
            pairs.append((rho, n_s))
            strat_rows.append(
                {
                    "hypothesis": hid,
                    "outcome": oname,
                    "stratum": st,
                    "r": rho,
                    "p_spearman": p_s,
                    "n": n_s,
                    "pooled": False,
                }
            )
        pooled = fisher_pool(pairs)
        rec = {
            "label": "stratified_fisher_pooled",
            "hypothesis": hid,
            "exposure": "D",
            "outcome": oname,
            "n": pooled["n_total"],
            "rho_p": pooled["r"],
            "ci95_low": pooled["ci_low"],
            "ci95_high": pooled["ci_high"],
            "fallback": False,
            "n_strata": pooled["n_strata"],
            "n_skipped_lt4": len(pooled["skipped"]),
        }
        rob_rows.append(rec)
        applicable[hid].append(rec)
        strat_rows.append(
            {
                "hypothesis": hid,
                "outcome": oname,
                "stratum": "POOLED",
                "r": pooled["r"],
                "p_spearman": "",
                "n": pooled["n_total"],
                "pooled": True,
                "ci95_low": pooled["ci_low"],
                "ci95_high": pooled["ci_high"],
                "n_strata": pooled["n_strata"],
                "n_skipped_lt4": len(pooled["skipped"]),
            }
        )
        log_lines.append(
            "STRAT_POOLED %s r=%s n=%s skipped=%s"
            % (hid, pooled["r"], pooled["n_total"], pooled["skipped"])
        )

    elig_pr_p = percentile_rank(_col(elig, "P"))
    elig_pr_a = percentile_rank(_col(elig, "A"))
    elig_pr_n = percentile_rank(_col(elig, "N"))
    elig_rmd = _composite(
        {"P": elig_pr_p, "A": elig_pr_a, "N": elig_pr_n},
        {"P": 1.0 / 3.0, "A": 1.0 / 3.0, "N": 1.0 / 3.0},
    )
    elig_y = {
        "H01": elig_rmd,
        "H02": _col(elig, "P"),
        "H03": _col(elig, "A"),
        "H04": _col(elig, "N"),
        "H06": _col(elig, "M_exp_sdk"),
    }
    elig_d = _col(elig, "D")
    elig_covs = [_col(elig, "n_methods_defined"), _col(elig, "apk_bytes_disk")]
    for hid, oname, _y in hyps:
        add_rob(
            "eligibility_sample",
            hid,
            "D",
            oname if hid != "H01" else "R_minusD_eligibility",
            elig_d,
            elig_y[hid],
            elig_covs,
        )

    m_flags = _col(included, "M_flags")
    add_rob("M_flags_all_1260", "exploratory", "D", "M_flags", d, m_flags, covs2)
    no_nsc = [r for r in included if r["nsc_recovered_apktool"] is not True]
    log_lines.append("N_EXCLUDE_NSC_RECOVERED %s" % len(no_nsc))
    add_rob(
        "M_flags_exclude_nsc_recovered_apktool",
        "exploratory",
        "D",
        "M_flags",
        _col(no_nsc, "D"),
        _col(no_nsc, "M_flags"),
        [_col(no_nsc, "n_methods_defined"), _col(no_nsc, "apk_bytes_disk")],
    )

    write_csv(
        os.path.join(STATS_DIR, "robustness.csv"),
        [
            "label",
            "hypothesis",
            "exposure",
            "outcome",
            "n",
            "rho_p",
            "ci95_low",
            "ci95_high",
            "fallback",
            "n_strata",
            "n_skipped_lt4",
        ],
        rob_rows,
    )
    write_csv(
        os.path.join(STATS_DIR, "stratified.csv"),
        [
            "hypothesis",
            "outcome",
            "stratum",
            "r",
            "p_spearman",
            "n",
            "pooled",
            "ci95_low",
            "ci95_high",
            "n_strata",
            "n_skipped_lt4",
        ],
        strat_rows,
    )

    # 5.6
    interp_rows = []
    for hid, _oname, _y in hyps:
        prim_r = primary[hid]["rho_p"]
        prim_sign = np.sign(prim_r) if np.isfinite(prim_r) else float("nan")
        same = 0
        diffs = []
        analyses = applicable[hid]
        for rec in analyses:
            r = rec["rho_p"]
            sgn = np.sign(r) if np.isfinite(r) else float("nan")
            if np.isfinite(prim_sign) and np.isfinite(sgn) and sgn == prim_sign:
                same += 1
            else:
                diffs.append("%s=%s" % (rec["label"], r))
        interp_rows.append(
            {
                "hypothesis": hid,
                "primary_rho_p": prim_r,
                "n_analyses": len(analyses),
                "n_same_sign": same,
                "n_different_sign": len(diffs),
                "different_sign_analyses": ";".join(diffs),
            }
        )
        log_lines.append(
            "INTERP %s n=%s same=%s diff=%s"
            % (hid, len(analyses), same, diffs)
        )
    write_csv(
        os.path.join(STATS_DIR, "interpretation_rule.csv"),
        [
            "hypothesis",
            "primary_rho_p",
            "n_analyses",
            "n_same_sign",
            "n_different_sign",
            "different_sign_analyses",
        ],
        interp_rows,
    )

    # 5.7
    expl_rows = []
    for oname, y in (
        ("M_flags", m_flags),
        ("A_all", _col(included, "A_all")),
        ("N_all", _col(included, "N_all")),
    ):
        res = run_rho_p(d, y, covs2, (0.95,))
        expl_rows.append(
            {
                "analysis": "rho_p_D_%s" % oname,
                "exposure": "D",
                "outcome": oname,
                "n": res["n"],
                "rho_p": res["r"],
                "ci95_low": res["ci_0.95_low"],
                "ci95_high": res["ci_0.95_high"],
                "fallback": res["ci_0.95_fallback"],
            }
        )
        log_lines.append("EXPL rho_p D %s = %s" % (oname, res["r"]))
    call_rows, call_total = call_site_counts([r["sha256"] for r in included])
    log_lines.append("CALLSITES_MAPPED_TOTAL %s" % call_total)
    for cr in call_rows:
        expl_rows.append(cr)
        log_lines.append(
            "CALLSITES %s count=%s share=%s"
            % (cr["category"], cr["count"], cr["share"])
        )
    write_csv(
        os.path.join(STATS_DIR, "exploratory.csv"),
        [
            "analysis",
            "exposure",
            "outcome",
            "n",
            "rho_p",
            "ci95_low",
            "ci95_high",
            "fallback",
            "category",
            "count",
            "share",
            "total",
        ],
        expl_rows,
    )
    return log_lines


def write_stats_freeze():
    if os.path.exists(FREEZE_PATH):
        raise RuntimeError("stats_freeze.json already exists")
    files = {
        os.path.join(ind.PIPELINE_DIR, "compute_supp_v2.py"): None,
        os.path.join(ind.PIPELINE_DIR, "stats_v2.py"): None,
        os.path.join(ind.PIPELINE_DIR, "test_stats_v2.py"): None,
        SUPP_CSV: None,
        DATASET: None,
        os.path.join(STATS_DIR, "normality.csv"): None,
        os.path.join(STATS_DIR, "hypotheses.csv"): None,
        os.path.join(STATS_DIR, "construct_validity.csv"): None,
        os.path.join(STATS_DIR, "sensitivity.csv"): None,
        os.path.join(STATS_DIR, "robustness.csv"): None,
        os.path.join(STATS_DIR, "stratified.csv"): None,
        os.path.join(STATS_DIR, "interpretation_rule.csv"): None,
        os.path.join(STATS_DIR, "exploratory.csv"): None,
        os.path.join(STATS_DIR, "run_log.txt"): None,
    }
    hashed = {}
    for path in files:
        hashed[path] = file_sha256(path)
    rec = {
        "freeze_timestamp_iso": datetime.now(timezone.utc).isoformat(),
        "file_sha256": hashed,
        "statement": "Analyses run as specified in the frozen statistical analysis plan (D-029).",
    }
    with open(FREEZE_PATH, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2)
        f.write("\n")
    return rec


def main():
    os.makedirs(STATS_DIR, exist_ok=True)
    if os.path.exists(FREEZE_PATH):
        raise RuntimeError("stats_freeze.json already exists")
    print("=== STEP3 ===")
    build_analysis_dataset()
    print("=== STEP5 ===")
    log_lines = []
    run_plan(log_lines)
    log_path = os.path.join(STATS_DIR, "run_log.txt")
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")
    print("WROTE", log_path)
    print("=== STEP6 ===")
    rec = write_stats_freeze()
    print(json.dumps(rec, indent=2))


if __name__ == "__main__":
    main()
