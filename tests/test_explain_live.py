"""XAI Task 2 — live per-decision explainer (spec §5.1/§5.2/§5.5).

Pins:
  - multimodz "top" is the exact arg-max of |z| that produced the
    multimodz score (zoo_score law), in RAW units, ties by lower index;
  - cluster_constant iff mad <= 1e-6; no z or sigma number is emitted;
  - fused_terms = pcts[n] * fusion.WEIGHTS[n] (weights read from the
    nids.fusion module at call time, never a literal) and sum to fused;
  - ood_features = first 5 by index of the same OOD test as ood_frac;
  - the three deterministic summary templates (§5.2);
  - every emitted JSON number is finite: non-finite -> null (review
    focus 1), json.dumps(..., allow_nan=False) never raises;
  - exactness against the real promoted scorer on fit rows + outliers,
    and p95 explain latency < 1 ms over 1,000 rows (§2 live budget).
"""
import json
import time
import unittest
from unittest import mock
from types import SimpleNamespace

import numpy as np

from nids import fusion
from nids.explain import LiveExplainer, finite_or_none
from nids.features import clip_scale
from nids.scoring import zoo_score
from tests.xai_fixtures import real_scorer

# --- fake scorer: 4 features, hand-built 2-cluster med/mad, a stub gm
# whose predict returns the fixed cluster 0 ---------------------------------

FEATS = ["f0", "f1", "f2", "f3"]
MN = np.zeros(4)
SPAN = np.ones(4)


def _fake_scorer():
    med = np.zeros((2, 4))
    med[1] = 0.5                          # cluster-1 medians (unused below)
    mad = np.ones((2, 4))
    mad[0, 2] = 0.5e-6                    # f2: cluster-constant in cluster 0
    mad[0, 3] = 2e-6                      # f3: just above MAD_CONST_EPS
    gm = SimpleNamespace(predict=lambda X: np.zeros(len(X), dtype=int))
    return SimpleNamespace(
        features=list(FEATS), mn=MN, span=SPAN,
        states={"multimodz": {"gm": gm, "med": med, "mad": mad}})


def _s(pcts, fused, core_alert, mm):
    return {"pcts": pcts, "fused": fused, "core_alert": core_alert,
            "spec_alarms": {"multimodz": mm}}


PCTS = {"lof": 0.9, "gmm_5": 0.8, "gmm_50": 0.7, "gmm_10": 0.6,
        "multimodz": 0.99}
WEIGHTS = {"lof": 0.35, "gmm_5": 0.25, "gmm_50": 0.20, "gmm_10": 0.20}


class TestFakeScorer(unittest.TestCase):
    """Exact field law on a hand-built state (fast, no model load)."""

    def setUp(self):
        self.ex = LiveExplainer(_fake_scorer())
        # explain() reads fusion.WEIGHTS at call time; the fake tests
        # never load the promoted artifact, so patch known values
        p = mock.patch.object(fusion, "WEIGHTS", WEIGHTS)
        p.start()
        self.addCleanup(p.stop)

    def test_multimodz_top_is_argmax_abs_z_in_raw_units(self):
        # z = xs/mad[c] -> f2: 1.0/0.5e-6 = 2e6, f0: 0.3, f3: 1e-7/2e-6
        x_raw = np.array([0.3, 0.0, 3.0, 1e-7])   # xs clips f2 to 1.0
        e = self.ex.explain(x_raw, _s(PCTS, 0.725, False, True))
        top = e["multimodz"]["top"]
        self.assertEqual([t["feature"] for t in top], ["f2", "f0", "f3"])
        self.assertEqual(top[0]["value"], x_raw[2])            # raw 3.0, NOT xs 1.0
        self.assertEqual(top[0]["normal"],
                         MN[2] + 0.0 * SPAN[2])                # med[c][2] == 0
        self.assertEqual(e["multimodz"]["cluster"], 0)
        self.assertTrue(e["multimodz"]["alarm"])

    def test_cluster_constant_flag_iff_mad_le_1e6(self):
        x_raw = np.array([0.3, 0.0, 3.0, 0.1])
        e = self.ex.explain(x_raw, _s(PCTS, 0.725, False, True))
        flags = {t["feature"]: t["cluster_constant"]
                 for t in e["multimodz"]["top"]}
        self.assertFalse(flags["f0"])          # mad 1.0
        self.assertTrue(flags["f2"])           # mad 0.5e-6 <= 1e-6
        self.assertFalse(flags["f3"])          # mad 2e-6 > 1e-6
        # boundary: mad exactly 1e-6 -> constant
        fake = _fake_scorer()
        fake.states["multimodz"]["mad"][0, 2] = 1e-6
        e = LiveExplainer(fake).explain(x_raw, _s(PCTS, 0.725, False, True))
        self.assertTrue(e["multimodz"]["top"][0]["cluster_constant"])

    def test_ties_broken_by_lower_feature_index(self):
        fake = _fake_scorer()
        fake.states["multimodz"]["mad"][0] = 1.0    # all mads equal
        ex = LiveExplainer(fake)
        x_raw = np.array([0.5, 0.5, 0.5, 0.1])      # |z| ties f0/f1/f2
        e = ex.explain(x_raw, _s(PCTS, 0.725, False, True))
        self.assertEqual([t["feature"] for t in e["multimodz"]["top"]],
                         ["f0", "f1", "f2"])

    def test_no_z_or_sigma_emitted(self):
        e = self.ex.explain(np.array([0.3, 0.0, 3.0, 0.1]),
                            _s(PCTS, 0.725, False, True))
        self.assertNotIn("z", json.dumps(e["multimodz"]))
        self.assertNotIn("sigma", json.dumps(e))

    def test_multimodz_block_always_present_and_law_fields_pinned(self):
        e = self.ex.explain(np.array([0.3, 0.0, 0.1, 0.1]),
                            _s(PCTS, 0.725, False, False))
        self.assertEqual(list(e),
                         ["method", "drivers", "fused_terms", "multimodz",
                          "ood_features", "feature_attribution", "summary"])
        self.assertEqual(e["method"], "native-v1")
        self.assertEqual(e["feature_attribution"], "offline")
        self.assertIn("multimodz", e)
        self.assertFalse(e["multimodz"]["alarm"])

    def test_fused_terms_sum_to_fused(self):
        fused = 0.9 * 0.35 + 0.8 * 0.25 + 0.7 * 0.20 + 0.6 * 0.20
        e = self.ex.explain(np.array([0.3, 0.0, 3.0, 0.1]),
                            _s(PCTS, fused, True, False))
        self.assertEqual(sorted(e["fused_terms"]),
                         ["gmm_10", "gmm_5", "gmm_50", "lof"])
        # output terms are rounded to 4 dp: 4 terms x 0.5e-4 max error
        self.assertLessEqual(abs(sum(e["fused_terms"].values()) - fused),
                             2e-4)
        # drivers = all five pcts, rounded to 4 dp, same order
        self.assertEqual(e["drivers"],
                         {n: round(v, 4) for n, v in PCTS.items()})
        self.assertEqual(list(e["drivers"]), list(PCTS))

    def test_ood_features_first5_by_index_matching_ood_test(self):
        # 7-feature fake: 6 OOD features -> the FIRST 5 BY INDEX survive
        n = 7
        gm = SimpleNamespace(predict=lambda X: np.zeros(len(X), dtype=int))
        ex = LiveExplainer(SimpleNamespace(
            features=[f"f{j}" for j in range(n)], mn=np.zeros(n),
            span=np.ones(n),
            states={"multimodz": {"gm": gm, "med": np.zeros((2, n)),
                                  "mad": np.ones((2, n))}}))
        x_raw = np.array([-1.0, 0.5, 3.0, -1.0, 1.5, -1.0, -0.5])
        e = ex.explain(x_raw, _s(PCTS, 0.725, False, False))
        want = [f"f{j}" for j in np.flatnonzero(
            (x_raw < 0.0) | (x_raw > 1.0))[:5]]
        self.assertEqual(want, ["f0", "f2", "f3", "f4", "f5"])
        self.assertEqual(e["ood_features"], want)
        self.assertNotIn("f6", e["ood_features"])   # 6th OOD, dropped
        # 4-feature fake: fewer than 5 OOD -> all of them, by index
        x_raw = np.array([-1.0, 0.5, 3.0, 2.0])
        e = self.ex.explain(x_raw, _s(PCTS, 0.725, False, False))
        self.assertEqual(e["ood_features"], ["f0", "f2", "f3"])

    def test_summary_templates(self):
        # multimodz alarm, cluster_constant
        x = np.array([0.0, 0.0, 65535.0, 0.0])
        e = self.ex.explain(x, _s(PCTS, 0.725, False, True))
        self.assertEqual(
            e["summary"],
            "multimodz: f2=65535 (normally constant 0 in this traffic "
            "cluster)")
        # multimodz alarm, not constant
        fake = _fake_scorer()
        fake.states["multimodz"]["mad"][0, 2] = 0.5
        e = LiveExplainer(fake).explain(x, _s(PCTS, 0.725, False, True))
        self.assertEqual(
            e["summary"],
            "multimodz: f2=65535 (normally 0 in this traffic cluster)")
        # core only: two largest fused_terms, printing the PCTS values
        pcts = {"lof": 0.72, "gmm_5": 0.991, "gmm_50": 0.5, "gmm_10": 0.5,
                "multimodz": 0.5}
        with mock.patch.object(fusion, "WEIGHTS",
                               {"lof": 0.1, "gmm_5": 0.9, "gmm_50": 0.0,
                                "gmm_10": 0.0}):
            e = self.ex.explain(x, _s(pcts, 0.9637, True, False))
        self.assertEqual(
            e["summary"],
            "core detectors: gmm_5 0.991, lof 0.72 — feature attribution: "
            "nids.cli explain")
        # both: multimodz sentence + core fused
        with mock.patch.object(fusion, "WEIGHTS", WEIGHTS):
            e = self.ex.explain(x, _s(PCTS, 0.9924, True, True))
        self.assertEqual(
            e["summary"],
            "multimodz: f2=65535 (normally constant 0 in this traffic "
            "cluster); core fused 0.9924")

    def test_non_finite_values_serialize_as_null(self):   # review focus 1
        x_raw = np.array([0.3, 0.0, np.inf, 0.1])
        e = self.ex.explain(x_raw, _s(PCTS, 0.725, True, True))
        self.assertIsNone(e["multimodz"]["top"][0]["value"])   # raw inf
        self.assertEqual(e["multimodz"]["top"][0]["normal"], 0.0)
        json.loads(json.dumps(e, allow_nan=False))     # must not raise

    def test_finite_or_none_law(self):
        self.assertEqual(finite_or_none(1.234), 1.234)
        self.assertEqual(finite_or_none(np.float64(2.0)), 2.0)
        self.assertIsNone(finite_or_none(float("inf")))
        self.assertIsNone(finite_or_none(float("-inf")))
        self.assertIsNone(finite_or_none(float("nan")))


class TestRealScorerExactness(unittest.TestCase):
    """Against the real promoted scorer (shared fixture, loaded once)."""

    @classmethod
    def setUpClass(cls):
        cls.s = real_scorer()
        cls.ex = LiveExplainer(cls.s)
        cls.feat = list(cls.s.features)
        rng = np.random.default_rng(20071007)
        raw = cls.s.mn + cls.s.fit_Xs[:50] * cls.s.span
        outliers = rng.uniform(-1e4, 1e4, size=(10, len(cls.feat)))
        cls.rows = np.vstack([raw, outliers])

    def test_top1_is_exact_zoo_argmax_and_score(self):
        st = self.s.states["multimodz"]
        for x in self.rows:
            xs = clip_scale(x, self.s.mn, self.s.span)
            c = st["gm"].predict(xs[None, :])[0]
            z = np.abs((xs - st["med"][c]) / st["mad"][c])
            j = int(np.argmax(z))                     # ties -> lowest index
            srec = self.s.score_row(x)
            e = self.ex.explain(x, srec)
            self.assertEqual(e["multimodz"]["top"][0]["feature"],
                             self.feat[j])
            # the multimodz score IS max_j |z_j|: recomputing |z| at the
            # top feature must equal zoo_score exactly (same numpy ops)
            self.assertEqual(
                z[j], float(zoo_score("multimodz", st, xs[None, :])[0]))
            self.assertEqual(e["multimodz"]["cluster"], int(c))
            self.assertEqual(e["multimodz"]["alarm"],
                             srec["spec_alarms"]["multimodz"])

    def test_ood_features_consistent_with_ood_frac(self):
        for x in self.rows:
            srec = self.s.score_row(x)
            e = self.ex.explain(x, srec)
            mask = (x < self.s.mn) | (x > self.s.mn + self.s.span)
            self.assertEqual(float(mask.mean()), srec["ood_frac"])
            want = [self.feat[j] for j in np.flatnonzero(mask)[:5]]
            self.assertEqual(e["ood_features"], want)
            self.assertLessEqual(len(e["ood_features"]), 5)


class TestLatencyBudget(unittest.TestCase):
    """§2 live budget: < 1 ms p95 per attack decision."""

    def test_p95_explain_latency_under_1ms_over_1000_rows(self):
        s = real_scorer()
        ex = LiveExplainer(s)
        rng = np.random.default_rng(42)
        rows = s.mn + s.fit_Xs[rng.integers(0, s.n_fit, size=1000)] * s.span
        srec = s.score_row(rows[0])
        for x in rows[:50]:        # warm-up: the live budget (§2) is the
            ex.explain(x, srec)    # steady-state cost of a warm pipeline
        lat = []
        for x in rows:
            t0 = time.perf_counter()
            ex.explain(x, srec)
            lat.append((time.perf_counter() - t0) * 1000.0)
        p95 = float(np.percentile(lat, 95))
        self.assertLess(p95, 1.0, f"p95 explain latency {p95:.4f} ms")


if __name__ == "__main__":
    unittest.main()
