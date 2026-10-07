"""XAI Task 5 — grouped permutation Shapley engine (nids/xai.py).

Pins (spec docs/superpowers/specs/2026-10-07-xai-design.md §6.2):
  - grouped_shapley: exact on additive functions, symmetric split of a
    pure interaction, ONE batched value-function call per explanation
    (all coalition rows + xs as the last row), additivity_error below
    ADDITIVITY_TOL on the real fused score, identical output for
    identical seeds, input validation refusing (never guessing) a
    non-partitioning group list / wrong background width / n_perm < 1;
  - pick_background: without replacement, seeded, XaiDataError when too
    few rows;
  - order_unresolved: only ADJACENT neighbours in phi-descending order
    whose CIs overlap are marked (non-adjacent overlap is NOT listed);
  - detector/fused value functions: exactly score_matrix(mn + Xs*span)
    on the batched path; unknown detector name refused.
"""
import time
import unittest

import numpy as np

from nids.explain import XaiDataError, family_index, training_rows
from nids.xai import (ADDITIVITY_TOL, N_BG, N_PERM, SEED_BG, SEED_PERM,
                      detector_value_function, fused_value_function,
                      grouped_shapley, order_unresolved, pick_background)
from tests.xai_fixtures import real_scorer


class TestGroupedShapleySynthetic(unittest.TestCase):
    """Synthetic value functions — exact laws, no scorer needed."""

    @staticmethod
    def _groups6():
        return [np.array([0, 1]), np.array([2, 3]), np.array([4, 5])]

    def test_exact_on_additive_synthetic_function(self):
        groups = self._groups6()
        xs = np.array([0.9, 0.8, 0.7, 0.6, 0.5, 0.4])
        bg = np.random.default_rng(0).random((16, 6))
        weights = [2.0, -1.0, 0.0]

        def f(X):
            return 2.0 * X[:, 0:2].sum(1) - 1.0 * X[:, 2:4].sum(1)

        r = grouped_shapley(f, xs, bg, groups, n_perm=64, seed=SEED_PERM)
        mean_bg = bg.mean(axis=0)
        for g in range(3):
            want = weights[g] * (xs[groups[g]] - mean_bg[groups[g]]).sum()
            self.assertAlmostEqual(float(r["phi"][g]), want, delta=1e-12)
        self.assertLess(r["additivity_error"], 1e-12)

    def test_additive_se_zero_only_for_identical_background(self):
        # se is the spread over permutation x background samples: > 0
        # for a varying background, exactly 0 when all bg rows match.
        groups = self._groups6()
        xs = np.array([0.9, 0.8, 0.7, 0.6, 0.5, 0.4])

        def f(X):
            return 2.0 * X[:, 0:2].sum(1) - X[:, 2:4].sum(1)

        bg_var = np.random.default_rng(1).random((4, 6))
        r_var = grouped_shapley(f, xs, bg_var, groups, n_perm=32)
        self.assertGreater(float(r_var["se"][0]), 0.0)
        bg_same = np.repeat(
            np.random.default_rng(2).random((1, 6)), 4, axis=0)
        r_same = grouped_shapley(f, xs, bg_same, groups, n_perm=32)
        np.testing.assert_allclose(r_same["se"], 0.0, atol=1e-15)

    def test_interaction_split(self):
        groups = [np.array([0]), np.array([1])]
        xs = np.array([0.7, 0.4])
        product = float(xs[0] * xs[1])
        bg = np.zeros((1, 2))

        def f(X):
            return X[:, 0] * X[:, 1]

        r = grouped_shapley(f, xs, bg, groups, n_perm=256, seed=SEED_PERM)
        self.assertAlmostEqual(float(r["phi"][0] + r["phi"][1]),
                               product, delta=1e-12)
        self.assertLessEqual(abs(float(r["phi"][0]) - product / 2),
                             0.15 * product)
        self.assertLessEqual(abs(float(r["phi"][1]) - product / 2),
                             0.15 * product)

    def test_same_seed_identical_output(self):
        groups = self._groups6()
        xs = np.array([0.9, 0.8, 0.7, 0.6, 0.5, 0.4])
        bg = np.random.default_rng(3).random((8, 6))

        def f(X):                                   # non-additive on purpose
            return np.sin(X).sum(1) * X[:, 0]

        a = grouped_shapley(f, xs, bg, groups, n_perm=64, seed=12345)
        b = grouped_shapley(f, xs, bg, groups, n_perm=64, seed=12345)
        np.testing.assert_array_equal(a["phi"], b["phi"])
        np.testing.assert_array_equal(a["se"], b["se"])
        np.testing.assert_array_equal(a["ci95"], b["ci95"])
        self.assertEqual(a["fx"], b["fx"])
        self.assertEqual(a["baseline"], b["baseline"])
        self.assertEqual(a["additivity_error"], b["additivity_error"])

    def test_different_seed_different_phi_on_non_additive_f(self):
        groups = [np.array([0]), np.array([1])]
        xs = np.array([0.7, 0.4])
        bg = np.array([[0.3, 0.2], [0.6, 0.5]])

        def f(X):
            return X[:, 0] * X[:, 1]

        a = grouped_shapley(f, xs, bg, groups, n_perm=8, seed=SEED_PERM)
        b = grouped_shapley(f, xs, bg, groups, n_perm=8, seed=99991)
        self.assertNotEqual(float(a["phi"][0]), float(b["phi"][0]))

    def test_position_dependent_f_keeps_additivity_exact(self):
        """Regression (2026-10-08): the real batched scorer is not
        row-position invariant (BLAS noise + ECDF steps). An f whose
        value depends on the row's position in the batch must still
        give exact additivity, because identical rows are evaluated
        once and share one value."""
        groups = self._groups6()
        xs = np.arange(6, dtype=float) / 6.0
        bg = np.random.default_rng(3).random((4, 6))

        def f(X):          # value depends on batch position
            return X.sum(1) + 1e-4 * np.arange(len(X))

        res = grouped_shapley(f, xs, bg, groups, n_perm=7, seed=5)
        self.assertLess(res["additivity_error"], 1e-12)

    def test_single_batched_call(self):
        groups = self._groups6()
        xs = np.arange(6, dtype=float) / 6.0
        bg = np.zeros((3, 6))
        seen = {"n": 0, "shape": None, "last": None}

        def f(X):
            seen["n"] += 1
            seen["shape"] = X.shape
            seen["last"] = X[-1].copy()
            return X.sum(1)

        n_perm = 5
        grouped_shapley(f, xs, bg, groups, n_perm=n_perm, seed=SEED_PERM)
        self.assertEqual(seen["n"], 1)
        # distinct rows only (review fix 2026-10-08): never more than the
        # full coalition matrix, and xs (all full-coalition rows) once
        self.assertLessEqual(seen["shape"][0],
                             n_perm * bg.shape[0] * (len(groups) + 1) + 1)
        self.assertEqual(seen["shape"][1], 6)
        np.testing.assert_array_equal(seen["last"], xs)  # xs is the last row

    def test_order_unresolved_marks_only_overlapping_adjacent(self):
        names = ["a", "b", "c"]
        phi = np.array([0.5, 0.4, 0.3])
        # a-b overlap and b-c overlap, but also a-c overlap: the
        # non-adjacent a-c overlap must NOT be listed
        ci = np.array([[0.0, 1.0],
                       [0.35, 0.45],
                       [0.2, 0.9]])
        out = order_unresolved(phi, ci, names)
        self.assertEqual([i["family"] for i in out], names)
        self.assertEqual(out[0]["ci95"], [0.0, 1.0])
        self.assertEqual(out[0]["order_unresolved_with"], ["b"])
        self.assertEqual(out[1]["order_unresolved_with"], ["a", "c"])
        self.assertEqual(out[2]["order_unresolved_with"], ["b"])
        # fully separated: all lists empty
        ci_sep = np.array([[0.9, 1.0], [0.5, 0.6], [0.0, 0.1]])
        out_sep = order_unresolved(phi, ci_sep, names)
        self.assertEqual([i["order_unresolved_with"] for i in out_sep],
                         [[], [], []])
        # phi ties sort by name ascending
        out_tie = order_unresolved(np.array([0.5, 0.5]),
                                   np.array([[0.0, 1.0], [0.0, 1.0]]),
                                   ["z", "a"])
        self.assertEqual([i["family"] for i in out_tie], ["a", "z"])
        self.assertEqual(out_tie[0]["order_unresolved_with"], ["z"])

    def test_pick_background_without_replacement_and_seeded(self):
        rows = np.random.default_rng(4).random((100, 5))
        a = pick_background(rows, n=N_BG, seed=SEED_BG)
        b = pick_background(rows, n=N_BG, seed=SEED_BG)
        self.assertEqual(a.shape, (N_BG, 5))
        self.assertEqual(len({row.tobytes() for row in a}), N_BG)
        np.testing.assert_array_equal(a, b)
        c = pick_background(rows, n=N_BG, seed=SEED_BG + 1)
        self.assertFalse(np.array_equal(a, c))
        with self.assertRaises(XaiDataError):
            pick_background(rows, n=101, seed=SEED_BG)

    def test_input_validation(self):
        xs = np.array([0.1, 0.2, 0.3, 0.4])
        bg = np.zeros((2, 4))
        good = [np.array([0, 1]), np.array([2, 3])]

        def f(X):
            return X.sum(1)

        grouped_shapley(f, xs, bg, good, n_perm=2)      # sanity: passes
        with self.assertRaises(XaiDataError):           # duplicate index
            grouped_shapley(f, xs, bg,
                            [np.array([0, 1]), np.array([1, 3])], n_perm=2)
        with self.assertRaises(XaiDataError):           # missing index
            grouped_shapley(f, xs, bg,
                            [np.array([0]), np.array([2, 3])], n_perm=2)
        with self.assertRaises(XaiDataError):           # out of range
            grouped_shapley(f, xs, bg,
                            [np.array([0, 1]), np.array([2, 9])], n_perm=2)
        with self.assertRaises(XaiDataError):           # width mismatch
            grouped_shapley(f, xs, np.zeros((2, 3)), good, n_perm=2)
        with self.assertRaises(ValueError):             # n_perm 0
            grouped_shapley(f, xs, bg, good, n_perm=0)


class TestRealScorerShapley(unittest.TestCase):
    """Against the real promoted scorer (shared fixture, loaded once)."""

    @classmethod
    def setUpClass(cls):
        cls.s = real_scorer()
        cls.groups = list(family_index(list(cls.s.features)).values())

    def _perturbed_row(self, k):
        xs = training_rows(self.s)[[0, 1000, 3000]][k].copy()
        xs[self.groups[k][:3]] = 1.0        # a few features pushed to 1.0
        return xs

    def test_additivity_error_below_tol_on_real_fused(self):
        bg = pick_background(training_rows(self.s), n=N_BG, seed=SEED_BG)
        f = fused_value_function(self.s)
        for k in range(3):
            r = grouped_shapley(f, self._perturbed_row(k), bg, self.groups,
                                n_perm=16, seed=SEED_PERM)
            self.assertLess(r["additivity_error"], ADDITIVITY_TOL)

    def test_detector_value_function_matches_score_matrix(self):
        Xs = training_rows(self.s)[:5]
        ref = self.s.score_matrix(self.s.mn + Xs * self.s.span)
        np.testing.assert_array_equal(
            detector_value_function(self.s, "gmm_5")(Xs),
            ref["pcts"]["gmm_5"])
        np.testing.assert_array_equal(
            fused_value_function(self.s)(Xs), ref["fused"])
        with self.assertRaises(ValueError):
            detector_value_function(self.s, "multimodz")

    def test_full_scale_call_under_10s(self):
        bg = pick_background(training_rows(self.s), n=N_BG, seed=SEED_BG)
        f = fused_value_function(self.s)
        t0 = time.perf_counter()
        r = grouped_shapley(f, self._perturbed_row(0), bg, self.groups,
                            n_perm=N_PERM, seed=SEED_PERM)
        dt = time.perf_counter() - t0
        self.assertLess(dt, 10.0)
        self.assertEqual(r["phi"].shape, (len(self.groups),))
        self.assertEqual(r["ci95"].shape, (len(self.groups), 2))


if __name__ == "__main__":
    unittest.main()
