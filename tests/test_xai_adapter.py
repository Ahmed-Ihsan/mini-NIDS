"""XAI Task 1 — training-data adapter, pinned feature families, fit_Xs.

Pins (spec docs/superpowers/specs/2026-10-07-xai-design.md §6.0/§6.1):
  - D28Scorer.fit_Xs is the exact scaled fit matrix (clip_scale of the
    promoted payload's fit_X), shared with the fitters, and read-only;
  - LOF was fitted on those same rows (test-only private access —
    product code never touches a '_' attribute of a model, §9
    criterion 7);
  - explain.FAMILIES partitions the 59 scorer features exactly
    (16/5/4/16/9/3/6, each feature in exactly one family);
  - explain.family_index / explain.training_rows refuse (XaiDataError,
    never a silent fallback or substitute dataset) on every malformed
    input, with a message naming the failed check.
"""
import ast
import pickle
import unittest
from types import SimpleNamespace

import numpy as np

from nids.cli import MODELS
from nids.explain import FAMILIES, XaiDataError, family_index, training_rows
from nids.features import clip_scale
from nids.scoring import D28Scorer

# The scorer's exact 59-feature contract order (models/feature_contract.json).
CONTRACT_59 = [
    "flow_duration", "flow_byts_s", "flow_pkts_s", "fwd_pkts_s",
    "bwd_pkts_s", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts",
    "totlen_bwd_pkts", "fwd_pkt_len_max", "fwd_pkt_len_min",
    "fwd_pkt_len_mean", "fwd_pkt_len_std", "bwd_pkt_len_max",
    "bwd_pkt_len_min", "bwd_pkt_len_mean", "bwd_pkt_len_std",
    "pkt_len_max", "pkt_len_min", "pkt_len_mean", "pkt_len_std",
    "pkt_len_var", "fwd_header_len", "bwd_header_len", "fwd_act_data_pkts",
    "flow_iat_mean", "flow_iat_max", "flow_iat_min", "flow_iat_std",
    "fwd_iat_tot", "fwd_iat_max", "fwd_iat_min", "fwd_iat_mean",
    "fwd_iat_std", "bwd_iat_tot", "bwd_iat_max", "bwd_iat_min",
    "bwd_iat_mean", "bwd_iat_std", "fwd_psh_flags", "bwd_psh_flags",
    "fwd_urg_flags", "fin_flag_cnt", "syn_flag_cnt", "rst_flag_cnt",
    "psh_flag_cnt", "ack_flag_cnt", "urg_flag_cnt", "down_up_ratio",
    "pkt_size_avg", "init_fwd_win_byts", "init_bwd_win_byts",
    "active_mean", "fwd_byts_b_avg", "fwd_pkts_b_avg", "bwd_byts_b_avg",
    "bwd_pkts_b_avg", "fwd_blk_rate_avg", "bwd_blk_rate_avg",
]


class TestScorerFitXsAndFamilies(unittest.TestCase):
    """Against the real promoted scorer (loaded ONCE, ~30 s)."""

    @classmethod
    def setUpClass(cls):
        cls.s = D28Scorer(models_dir=MODELS)
        cls.s.load()

    def test_fit_Xs_is_exact_payload_fit_matrix(self):
        with open(MODELS / "live_trial.pkl", "rb") as fh:
            p = pickle.load(fh)
        want = clip_scale(np.asarray(p["fit_X"], float),
                          self.s.mn, self.s.span)
        self.assertTrue(np.array_equal(training_rows(self.s), want))
        self.assertEqual(list(p["features"]), list(self.s.features))

    def test_lof_fitted_on_same_rows(self):          # test-only private access
        self.assertTrue(np.array_equal(
            self.s.states["lof"]["model"]._fit_X, self.s.fit_Xs))

    def test_fit_Xs_read_only(self):
        with self.assertRaises(ValueError):
            self.s.fit_Xs[0, 0] = 1.0

    def test_families_partition_the_59_features(self):
        idx = family_index(list(self.s.features))
        self.assertEqual(list(idx), ["timing", "rates", "volume",
                                     "pkt_size", "tcp_flags", "tcp_window",
                                     "bulk"])
        self.assertEqual([len(v) for v in idx.values()],
                         [16, 5, 4, 16, 9, 3, 6])
        self.assertEqual(sorted(np.concatenate(list(idx.values()))),
                         list(range(59)))


class TestAdapterRefusals(unittest.TestCase):
    """XaiDataError — never a silent fallback (no scorer load needed)."""

    def _fake(self, **kw):
        base = dict(fit_Xs=np.zeros((3, 59)), n_fit=3,
                    features=list(CONTRACT_59), models_dir=MODELS)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_family_index_refuses_unknown_or_missing_feature(self):
        with self.assertRaisesRegex(XaiDataError, "not_a_feature"):
            family_index(CONTRACT_59 + ["not_a_feature"])   # unknown feature
        with self.assertRaisesRegex(XaiDataError, "bwd_blk_rate_avg"):
            family_index(CONTRACT_59[:-1])                  # missing member
        with self.assertRaisesRegex(XaiDataError, "duplicate"):
            family_index(CONTRACT_59[:-1] + [CONTRACT_59[0]])

    def test_training_rows_refusals(self):
        with self.assertRaisesRegex(XaiDataError, "fit_Xs present"):
            training_rows(SimpleNamespace(n_fit=3, features=list(CONTRACT_59)))
        with self.assertRaisesRegex(XaiDataError, "2-D"):
            training_rows(self._fake(fit_Xs=np.zeros(59)))
        with self.assertRaisesRegex(XaiDataError, "shape"):
            training_rows(self._fake(fit_Xs=np.zeros((2, 59))))
        x = np.zeros((3, 59)); x[0, 0] = np.nan
        with self.assertRaisesRegex(XaiDataError, "finite"):
            training_rows(self._fake(fit_Xs=x))
        x = np.zeros((3, 59)); x[0, 0] = 1.5
        with self.assertRaisesRegex(XaiDataError, "range"):
            training_rows(self._fake(fit_Xs=x))
        with self.assertRaisesRegex(XaiDataError, "families"):
            # Not the 59-feature contract list: fails the partition.
            training_rows(self._fake(
                features=list(CONTRACT_59)[:-1] + ["not_the_contract"]))
        # spec §6.0: a PERMUTATION of the 59 names partitions the
        # families but is not the contract order -> refused
        permuted = list(CONTRACT_59)
        permuted[0], permuted[1] = permuted[1], permuted[0]
        with self.assertRaisesRegex(XaiDataError, "contract order"):
            training_rows(self._fake(features=permuted))
        with self.assertRaisesRegex(XaiDataError, "contract readable"):
            training_rows(self._fake(models_dir=MODELS / "nonexistent"))
        fake = self._fake(); del fake.models_dir
        with self.assertRaisesRegex(XaiDataError, "contract readable"):
            training_rows(fake)
        # the happy fake passes every check
        self.assertEqual(training_rows(self._fake()).shape, (3, 59))

    def test_no_private_model_attribute_access_in_product_xai(self):
        for name in ("explain.py", "xai.py"):
            path = MODELS.parent / "nids" / name
            if not path.is_file():
                continue
            src = path.read_text()
            self.assertNotIn("_fit_X", src)   # §9 criterion 7, belt and braces
            tree = ast.parse(src)
            bad = [ast.unparse(n) for n in ast.walk(tree)
                   if isinstance(n, ast.Attribute)
                   and n.attr.startswith("_")
                   and not (isinstance(n.value, ast.Name)
                            and n.value.id == "self")]
            self.assertEqual(
                bad, [], f"{name}: '_'-prefixed attribute access {bad}")


if __name__ == "__main__":
    unittest.main()
