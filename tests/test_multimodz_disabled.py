"""Change list item 1 (2026-10-13): the multimodz specialist is disabled.

The promoted artifact sets specialists.multimodz.status = "disabled". The
model is still fit and its percentile still reported, but its OR-gate
never makes a decision an attack. Core-4 fusion is unchanged.
"""
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

PRODUCT = Path(__file__).resolve().parent.parent
ARTIFACT = PRODUCT / "models" / "d28_fusion.json"


def _artifact_with_status(td, status):
    art = json.loads(ARTIFACT.read_text())
    art["specialists"]["multimodz"]["status"] = status
    p = Path(td) / "d28_fusion.json"
    p.write_text(json.dumps(art))
    return p


class FusionSpecStatus(unittest.TestCase):
    def tearDown(self):
        from nids import fusion
        fusion.load_fusion_artifact(ARTIFACT)

    def test_promoted_artifact_disables_multimodz(self):
        from nids import fusion
        art = fusion.load_fusion_artifact(ARTIFACT)
        self.assertEqual(art["specialists"]["multimodz"]["status"],
                         "disabled")
        self.assertEqual(fusion.SPEC_ENABLED, {"multimodz": False})

    def test_pinned_status_still_enables_the_gate(self):
        from nids import fusion
        with tempfile.TemporaryDirectory() as td:
            fusion.load_fusion_artifact(_artifact_with_status(td, "pinned"))
        self.assertEqual(fusion.SPEC_ENABLED, {"multimodz": True})

    def test_unknown_status_is_refused(self):
        from nids import fusion
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(fusion.ArtifactError):
                fusion.load_fusion_artifact(
                    _artifact_with_status(td, "maybe"))

    def test_weights_and_thresholds_unchanged(self):
        from nids import fusion
        fusion.load_fusion_artifact(ARTIFACT)
        self.assertEqual(fusion.WEIGHTS, {"lof": 0.35, "gmm_5": 0.25,
                                          "gmm_50": 0.20, "gmm_10": 0.20})
        self.assertEqual(fusion.TAU["att"], 0.99)
        self.assertEqual(fusion.TAU["spec_multimodz"], 0.9920124251164855)


class ScorerIgnoresMultimodz(unittest.TestCase):
    """Real promoted scorer: rows the specialist alone would have flagged
    are now normal; the multimodz percentile is still reported."""

    @classmethod
    def setUpClass(cls):
        from nids.scoring import D28Scorer
        cls.s = D28Scorer(PRODUCT / "models")
        cls.s.load()

    def test_model_set_reports_disabled(self):
        self.assertEqual(self.s.model_set["specialists"]["multimodz"],
                         "disabled")

    def test_specialist_only_rows_are_not_attacks(self):
        s = self.s
        mm_only = np.flatnonzero(
            (s.pcts_fit["multimodz"] >= s.tau["spec_multimodz"])
            & (s.ref_fused < s.tau["att"]))
        self.assertGreater(len(mm_only), 0,
                           "fit set has no specialist-only rows to test")
        mn, span = s.mn, s.span
        for i in mm_only[:10]:
            x_raw = mn + s.fit_Xs[i] * span      # undo clip_scale
            out = s.score_row(x_raw)
            self.assertGreaterEqual(out["pcts"]["multimodz"],
                                    s.tau["spec_multimodz"])
            self.assertFalse(out["spec_alarms"]["multimodz"])
            self.assertFalse(out["fusion_pred"])

    def test_core_alert_still_fires(self):
        s = self.s
        core = np.flatnonzero(s.ref_fused >= s.tau["att"])
        self.assertGreater(len(core), 0)
        out = s.score_row(s.mn + s.fit_Xs[core[0]] * s.span)
        self.assertTrue(out["core_alert"])
        self.assertTrue(out["fusion_pred"])


if __name__ == "__main__":
    unittest.main()
