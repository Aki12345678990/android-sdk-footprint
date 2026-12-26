"""Independent recomputation of the published estimates.

Written on 26 December 2026, after the results were final. It is a new
implementation of the check recorded as D-031. The code used for the original
check on 31 October 2026 was not kept.

It uses the Python standard library only and shares no code with
pipeline/stats_v2.py. The method also differs:

  pipeline   partial Spearman from regression residuals; BCa bootstrap (SciPy)
  this file  partial Spearman from the inverse of the Spearman correlation
             matrix; percentile bootstrap; composites summed as exact integers

It checks the hypothesis tests, construct validity, every sensitivity and
robustness analysis, and the whole-application exploratory correlations. It
does not recompute the indicators from APKs, the Shapiro-Wilk tests, the
sensitive API call-site counts or the attribution validation.

Usage
  python recompute_independent.py <analysis_dataset.csv> <results folder>
Output
  recomputation_results.csv beside this file (aggregate values only)
"""
import csv
import hashlib
import math
import os
import random
import sys
import time

DATASET_SHA256 = "2a8f6a5d62d3172a09303b8e87810f357d1a292026d967fc9bf3ed0f4b88999b"
# Results are reported to three decimals, so agreement means within half a unit
# in the third decimal. Set before this file was run on the study data. Small
# differences are expected in analyses that use R_minusD, because the pipeline
# stores it as a floating-point sum and tied values can rank differently (D-031).
TOLERANCE = 5e-4
RESAMPLES = 10000
SEED = 20261226
SIZE = ["n_methods_defined", "apk_bytes_disk"]
OUTCOMES = [("H01", "R_minusD"), ("H02", "P"), ("H03", "A"), ("H04", "N"),
            ("H06", "M_exp_sdk")]


def ranks2(values):
    """Twice the average rank, so that tied ranks stay integers."""
    order = sorted(range(len(values)), key=values.__getitem__)
    out = [0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = i + j + 2
        i = j + 1
    return out


def pearson(a, b):
    """Exact integer sums; the only rounding is in the last step."""
    n = len(a)
    sa, sb = sum(a), sum(b)
    saa = n * sum(x * x for x in a) - sa * sa
    sbb = n * sum(x * x for x in b) - sb * sb
    sab = n * sum(x * y for x, y in zip(a, b)) - sa * sb
    return sab / math.sqrt(saa * sbb)


def inverse(m):
    n = len(m)
    a = [list(map(float, r)) + [float(i == j) for j in range(n)]
         for i, r in enumerate(m)]
    for c in range(n):
        p = max(range(c, n), key=lambda r: abs(a[r][c]))
        a[c], a[p] = a[p], a[c]
        d = a[c][c]
        a[c] = [v / d for v in a[c]]
        for r in range(n):
            if r != c:
                f = a[r][c]
                a[r] = [v - f * w for v, w in zip(a[r], a[c])]
    return [r[n:] for r in a]


def corr_matrix(cols):
    n = len(cols)
    m = [[1.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i):
            m[i][j] = m[j][i] = pearson(cols[i], cols[j])
    return m


def partial(x, y, covs):
    om = inverse(corr_matrix([ranks2(v) for v in [x, y] + covs]))
    return -om[0][1] / math.sqrt(om[0][0] * om[1][1])


def composite(p, a, n, w=(1, 1, 1)):
    """Integer-weighted sum of doubled ranks. A constant factor does not
    change ranks, so dividing by n and by the total weight is not needed."""
    return [w[0] * i + w[1] * j + w[2] * k
            for i, j, k in zip(ranks2(p), ranks2(a), ranks2(n))]


def percentile(sorted_values, q):
    pos = q * (len(sorted_values) - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(sorted_values) - 1)
    return sorted_values[lo] + (pos - lo) * (sorted_values[hi] - sorted_values[lo])


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def yes(v):
    return str(v) in ("True", "true", "1")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    data_path, results = sys.argv[1], sys.argv[2]
    with open(data_path, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if digest != DATASET_SHA256 and os.environ.get("RECOMPUTE_TEST") != "1":
        sys.exit("STOP: the dataset does not match the frozen digest.\n" + digest)
    print("dataset SHA-256", digest)

    rows = read(data_path)
    inc = [r for r in rows if yes(r["included"])]
    col = lambda rs, c: [float(r[c]) for r in rs]
    size = lambda rs: [col(rs, c) for c in SIZE]
    print("included applications", len(inc))

    d, p, a, n = (col(inc, c) for c in ("D", "P", "A", "N"))
    rmd = composite(p, a, n)
    y = {"R_minusD": rmd, "P": p, "A": a, "N": n,
         "M_exp_sdk": col(inc, "M_exp_sdk")}
    cov = size(inc)
    out = []

    def check(source, label, hyp, published, value, tol=TOLERANCE):
        published = float(published)
        diff = abs(published - value)
        out.append([source, label, hyp, "%.6f" % published, "%.6f" % value,
                    "%.1e" % diff, "agree" if diff <= tol else "DIFFERENT"])

    # 1. Primary tests
    for r in read(os.path.join(results, "hypotheses.csv")):
        v = y[r["outcome"]]
        rho = pearson(ranks2(d), ranks2(v))
        rp = partial(d, v, cov)
        df = len(d) - 4
        check("hypotheses", "rho", r["hypothesis"], r["rho"], rho)
        check("hypotheses", "rho_p", r["hypothesis"], r["rho_p"], rp)
        check("hypotheses", "t", r["hypothesis"], r["t"],
              rp * math.sqrt(df / (1 - rp * rp)), tol=5e-3)

    # 2. Construct validity
    rk = [ranks2(v) for v in (p, a, n)]
    vif = inverse(corr_matrix(rk))
    var = lambda v: sum(x * x for x in v) / len(v) - (sum(v) / len(v)) ** 2
    total = [i + j + k for i, j, k in zip(*rk)]
    cv = {"VIF_P": vif[0][0], "VIF_A": vif[1][1], "VIF_N": vif[2][2],
          "H05_H15_rho_p_RminusD_M_exp": partial(rmd, col(inc, "M_exp"), cov),
          "cronbach_alpha_ranked_P_A_N":
              1.5 * (1 - sum(map(var, rk)) / var(total))}
    for r in read(os.path.join(results, "construct_validity.csv")):
        if r["check"] in cv:
            check("construct_validity", r["check"], "H05", r["value"], cv[r["check"]])

    # 3. Sensitivity. +10% on one weight is 110:95:95 and -10% is 90:105:105.
    def sensitivity(label, exposure, outcome):
        if label.startswith("RminusD_weight_"):
            which, sign = label.split("_")[2:]
            w = [95, 95, 95] if sign == "plus10" else [105, 105, 105]
            w["PAN".index(which)] = 110 if sign == "plus10" else 90
            return d, composite(p, a, n, w)
        if label.startswith("RminusD_loo_without_"):
            w = [1, 1, 1]
            w["PAN".index(label[-1])] = 0
            return d, composite(p, a, n, w)
        if label.startswith("H01_RminusD_with_"):
            name = label[len("H01_RminusD_with_"):]
            base = {"P": p, "A": a, "N": n}
            base[name[0]] = col(inc, name)
            return d, composite(base["P"], base["A"], base["N"])
        if label.startswith("variant_"):
            return d, col(inc, outcome)
        if label.startswith("exposure_"):
            return col(inc, exposure), y[outcome]
        raise ValueError("unknown analysis " + label)

    for r in read(os.path.join(results, "sensitivity.csv")):
        x, v = sensitivity(r["label"], r["exposure"], r["outcome"])
        check("sensitivity", r["label"], r["hypothesis"], r["rho_p"],
              partial(x, v, cov))

    # 4. Robustness
    pos = range(len(inc))
    obf = col(inc, "obfuscation_share")
    cut = percentile(sorted(obf), 0.75)
    subset = {
        "native_only": [i for i in pos if not yes(inc[i]["framework_present"])],
        "exclude_obfuscation_top_quartile": [i for i in pos if obf[i] <= cut],
        "exclude_white_label_proxy_true":
            [i for i in pos if not yes(inc[i]["white_label_proxy"])],
        "M_flags_exclude_nsc_recovered_apktool":
            [i for i in pos if not yes(inc[i]["nsc_recovered_apktool"])],
        "M_flags_all_1260": list(pos)}
    el = [r for r in rows if yes(r["in_eligibility_sample"])]
    y["M_flags"] = col(inc, "M_flags")
    for r in read(os.path.join(results, "robustness.csv")):
        lab = r["label"]
        if lab in subset:
            ix = subset[lab]
            pick = lambda v: [v[i] for i in ix]
            size_n = len(ix)
            val = partial(pick(d), pick(y[r["outcome"]]), [pick(c) for c in cov])
        elif lab == "framework_covariate":
            size_n = len(inc)
            fw = [int(yes(q["framework_present"])) for q in inc]
            val = partial(d, y[r["outcome"]], cov + [fw])
        elif lab == "eligibility_sample":
            size_n = len(el)
            v = (composite(col(el, "P"), col(el, "A"), col(el, "N"))
                 if r["hypothesis"] == "H01" else col(el, r["outcome"]))
            val = partial(col(el, "D"), v, size(el))
        elif lab == "stratified_fisher_pooled":
            size_n = len(inc)
            num = den = 0.0
            for s in sorted({q["stratum"] for q in inc}):
                ix = [i for i in pos if inc[i]["stratum"] == s]
                q = pearson(ranks2([d[i] for i in ix]),
                            ranks2([y[r["outcome"]][i] for i in ix]))
                num += (len(ix) - 3) * math.atanh(q)
                den += len(ix) - 3
            val = math.tanh(num / den)
        else:
            raise ValueError("unknown analysis " + lab)
        check("robustness", lab, r["hypothesis"], r["rho_p"], val)
        check("robustness", lab + " n", r["hypothesis"], r["n"], size_n, tol=0)

    # 5. Whole-application exploratory correlations
    for r in read(os.path.join(results, "exploratory.csv")):
        if r["analysis"].startswith("rho_p_D_"):
            check("exploratory", r["analysis"], "", r["rho_p"],
                  partial(d, col(inc, r["outcome"]), cov))

    # 6. Percentile bootstrap intervals for the primary tests
    print("bootstrap: %d resamples, this takes a few minutes" % RESAMPLES)
    names = [o for _, o in OUTCOMES]
    cols = [d] + cov + [y[o] for o in names]
    dense = [ranks2(c) for c in cols]
    rng = random.Random(SEED)
    boot = {o: [] for o in names}
    m = len(inc)
    start = time.time()
    for b in range(RESAMPLES):
        ix = rng.choices(range(m), k=m)
        rk = [ranks2([c[i] for i in ix]) for c in dense]
        base = corr_matrix(rk[:3])
        for k, o in enumerate(names):
            c = [pearson(rk[q], rk[3 + k]) for q in range(3)]
            om = inverse([[1.0, c[0], base[0][1], base[0][2]],
                          [c[0], 1.0, c[1], c[2]],
                          [base[0][1], c[1], 1.0, base[1][2]],
                          [base[0][2], c[2], base[1][2], 1.0]])
            boot[o].append(-om[0][1] / math.sqrt(om[0][0] * om[1][1]))
        if (b + 1) % 1000 == 0:
            print("  %d done, %.0f s" % (b + 1, time.time() - start))
    worst = 0.0
    for r in read(os.path.join(results, "hypotheses.csv")):
        s = sorted(boot[r["outcome"]])
        for c, q in (("ci99_low", .005), ("ci99_high", .995),
                     ("ci95_low", .025), ("ci95_high", .975)):
            v = percentile(s, q)
            diff = abs(float(r[c]) - v)
            worst = max(worst, diff)
            out.append(["bootstrap", c + " (BCa vs percentile)", r["hypothesis"],
                        "%.6f" % float(r[c]), "%.6f" % v, "%.1e" % diff,
                        "different method, not a pass/fail check"])

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "recomputation_results.csv")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["source", "quantity", "hypothesis", "published",
                    "recomputed", "abs_difference", "result"])
        w.writerows(out)
    bad = [r for r in out if r[-1] == "DIFFERENT"]
    good = sum(r[-1] == "agree" for r in out)
    print("\nCHECKS THAT AGREE  %d of %d" % (good, good + len(bad)))
    for r in bad:
        print("DIFFERENT", r)
    print("LARGEST INTERVAL-LIMIT DIFFERENCE  %.4f" % worst)
    print("written to", path)


if __name__ == "__main__":
    main()
