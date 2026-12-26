import math
import unittest

import numpy as np
from scipy.stats import spearmanr, t as student_t

import stats_v2 as st


class TestStatsV2(unittest.TestCase):
    def test_partial_spearman_one_covariate_closed_form(self):
        rng = np.random.default_rng(1)
        z = rng.normal(size=40)
        x = z + rng.normal(size=40)
        y = z + rng.normal(size=40)
        got = st.partial_spearman(x, y, [z])["r"]
        r_xy = spearmanr(x, y).statistic
        r_xz = spearmanr(x, z).statistic
        r_yz = spearmanr(y, z).statistic
        expected = (r_xy - r_xz * r_yz) / math.sqrt(
            (1.0 - r_xz ** 2) * (1.0 - r_yz ** 2)
        )
        self.assertTrue(math.isfinite(got))
        self.assertAlmostEqual(got, expected, delta=1e-10)

    def test_partial_spearman_two_covariates_precision_matrix(self):
        rng = np.random.default_rng(2)
        z1 = rng.normal(size=50)
        z2 = rng.normal(size=50)
        x = z1 + 0.4 * z2 + rng.normal(size=50)
        y = z1 - 0.3 * z2 + rng.normal(size=50)
        got = st.partial_spearman(x, y, [z1, z2])["r"]
        mat = np.column_stack([x, y, z1, z2])
        ranks = np.column_stack([st.rank(mat[:, i]) for i in range(4)])
        corr = np.corrcoef(ranks, rowvar=False)
        prec = np.linalg.inv(corr)
        expected = -prec[0, 1] / math.sqrt(prec[0, 0] * prec[1, 1])
        self.assertAlmostEqual(got, expected, delta=1e-10)

    def test_partial_spearman_invariant_to_log_covariate(self):
        rng = np.random.default_rng(3)
        z = rng.uniform(0.5, 5.0, size=45)
        x = z + rng.normal(size=45)
        y = 2 * z + rng.normal(size=45)
        r1 = st.partial_spearman(x, y, [z])["r"]
        r2 = st.partial_spearman(x, y, [np.log(z)])["r"]
        self.assertAlmostEqual(r1, r2, delta=1e-10)

    def test_pvalues_match_scipy_t(self):
        rng = np.random.default_rng(4)
        x = rng.normal(size=30)
        y = 0.4 * x + rng.normal(size=30)
        z = rng.normal(size=30)
        res = st.partial_spearman(x, y, [z])
        expected_two = 2.0 * student_t.sf(abs(res["t"]), res["df"])
        expected_one = student_t.sf(res["t"], res["df"])
        self.assertAlmostEqual(res["p_two"], expected_two, delta=1e-12)
        self.assertAlmostEqual(res["p_greater"], expected_one, delta=1e-12)
        known_t = 2.5
        known_df = 17
        self.assertAlmostEqual(
            2.0 * student_t.sf(abs(known_t), known_df),
            2.0 * student_t.sf(2.5, 17),
            delta=1e-15,
        )

    def test_bootstrap_ci_reproducible(self):
        rng = np.random.default_rng(5)
        x = rng.normal(size=18)
        y = 0.5 * x + rng.normal(size=18)

        def stat(idx):
            return float(st.partial_spearman(x[idx], y[idx], [])["r"])

        a = st.bootstrap_ci(stat, 18, 0.95)
        b = st.bootstrap_ci(stat, 18, 0.95)
        self.assertEqual(a, b)

    def test_vif_independent_and_collinear(self):
        rng = np.random.default_rng(6)
        p = rng.normal(size=200)
        a = rng.normal(size=200)
        n = rng.normal(size=200)
        indep = st.vif(st.rank(p), st.rank(a), st.rank(n))
        for v in indep.values():
            self.assertGreater(v, 0.8)
            self.assertLess(v, 1.3)
        base = rng.normal(size=200)
        p2 = base + rng.normal(size=200) * 1e-8
        a2 = base + rng.normal(size=200) * 1e-8
        n2 = base + rng.normal(size=200) * 1e-8
        coll = st.vif(st.rank(p2), st.rank(a2), st.rank(n2))
        for v in coll.values():
            self.assertGreater(v, 50.0)

    def test_cronbach_alpha_hand_example(self):
        p = np.array([1.0, 2.0, 3.0, 4.0], dtype=float)
        a = np.array([1.0, 3.0, 2.0, 4.0], dtype=float)
        n = np.array([2.0, 2.0, 3.0, 5.0], dtype=float)
        items = np.column_stack([p, a, n])
        k = 3.0
        item_vars = np.var(items, axis=0, ddof=1)
        total_var = np.var(np.sum(items, axis=1), ddof=1)
        expected = (k / (k - 1.0)) * (1.0 - np.sum(item_vars) / total_var)
        got = st.cronbach_alpha(p, a, n)
        self.assertAlmostEqual(got, float(expected), delta=1e-12)

    def test_fisher_pool_equal_r(self):
        r = 0.31
        got = st.fisher_pool([(r, 10), (r, 12), (r, 20)])
        self.assertAlmostEqual(got["r"], r, delta=1e-12)
        skipped = st.fisher_pool([(r, 3), (r, 10)])
        self.assertEqual(len(skipped["skipped"]), 1)
        self.assertEqual(skipped["skipped"][0][1], 3)
        self.assertAlmostEqual(skipped["r"], r, delta=1e-12)

    def test_percentile_rank_ties_and_missing(self):
        x = np.array([1.0, 2.0, 2.0, np.nan, 4.0])
        got = st.percentile_rank(x)
        self.assertTrue(np.isnan(got[3]))
        self.assertAlmostEqual(got[0], 1.0 / 4.0)
        self.assertAlmostEqual(got[1], 2.5 / 4.0)
        self.assertAlmostEqual(got[2], 2.5 / 4.0)
        self.assertAlmostEqual(got[4], 4.0 / 4.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
