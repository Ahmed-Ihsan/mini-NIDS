"""XAI Task 6 — `nids.cli explain` single mode (decision / incident).

Pins (spec docs/superpowers/specs/2026-10-07-xai-design.md §6.2-§6.5):
  - key explains: the §6.2 note header, recorded fused vs batch fx and
    their difference, additivity_error < ADDITIVITY_TOL, exit 0;
  - incident mode: the first INC_MAX = 20 of the incident's
    decision_keys, "explained 20 of 37 recorded";
  - refusals BEFORE the scorer load (exit 2): missing/no x_raw (names
    --record-features), wrong x_raw length ("58 != 59"), unknown
    key/incident, --key with --incident or neither, missing --run,
    missing decisions.jsonl(.gz);
  - .gz-only runs read transparently (nids.queue._open_stream);
  - duplicate keys: FIRST emission wins (A1);
  - non-finite x_raw/recorded values -> JSON valid under
    allow_nan=False (nulls, never Infinity — §9 review focus 1);
  - read-only over the run dir (GateSim._snapshot pattern);
  - text output marks "order unresolved" and the NOT FAITHFUL banner;
  - reproducibility: same inputs + pinned seeds -> byte-identical
    stdout (the real pinned N_PERM = 256, end to end);
  - --per-detector adds exactly lof, gmm_5, gmm_10, gmm_50.

Synthetic run dirs land in tempfile dirs only; x_raw rows are REAL fit
rows mapped back to raw (mn + fit_Xs[i]*span) so no live data is
needed. cli._scorer is patched to return the shared real scorer (no
second ~30 s load). Tests that do not pin numbers shrink N_PERM via
mock.patch of nids.xai.N_PERM (explain_decision reads it at call
time); exactly one test runs the real pinned N_PERM = 256.
"""
import contextlib
import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from nids.explain import FAMILIES, XaiDataError
from nids.xai import (ADDITIVITY_TOL, NOTE, find_decisions)
from tests.xai_fixtures import real_scorer

N_FAST = 4    # shrunken permutation count for tests that pin no numbers

# Real fit rows used as recorded x_raw. Any rows work: the engine
# evaluates DISTINCT rows once (xai._eval_distinct), so the batched
# scorer's row-position noise can no longer break additivity (review
# fix 2026-10-08). Rows 7, 8, 11, 15, 17 used to sit on an ECDF step and
# trip exit 1 — they are included on purpose.
FIT_ROWS = list(range(30))


def _fast_perm():
    return mock.patch("nids.xai.N_PERM", N_FAST)


class ExplainCLITest(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.s = real_scorer()
        cls.mn = np.asarray(cls.s.mn, dtype=np.float64)
        cls.span = np.asarray(cls.s.span, dtype=np.float64)
        cls.fit = np.asarray(cls.s.fit_Xs, dtype=np.float64)

    # -- fixtures ------------------------------------------------------
    def raw_row(self, i):
        return self.mn + self.fit[i] * self.span

    def decision(self, key, row=0, fused=0.87, x_raw=True, **extra):
        rec = {"type": "decision", "key": key, "ts": "1000.0",
               "verdict": "attack", "fused": fused,
               "fusion_pred": True, "core_alert": True,
               "reason": "core_threshold", "route": "confident_attack",
               "attrs": {"src_ip": "10.0.0.1", "src_port": "40000",
                         "dst_ip": "10.9.9.9", "dst_port": "443",
                         "protocol": "tcp"}}
        if x_raw is True:
            rec["x_raw"] = [float(v) for v in self.raw_row(row)]
        elif x_raw is not False:
            rec["x_raw"] = x_raw
        rec.update(extra)
        return rec

    def write_run(self, root, decisions, incidents=None, gz=False,
                  name="run-a"):
        d = Path(root) / name
        d.mkdir(parents=True)
        payload = "".join(json.dumps(r) + "\n" for r in decisions)
        if gz:
            with gzip.open(d / "decisions.jsonl.gz", "wt") as f:
                f.write(payload)
        else:
            (d / "decisions.jsonl").write_text(payload)
        if incidents is not None:
            (d / "incidents.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in incidents))
        return d

    def run_cli(self, argv, expect_scorer=True, fast=True):
        import nids.cli as cli
        out, err = io.StringIO(), io.StringIO()
        if expect_scorer:
            patch = mock.patch.object(cli, "_scorer",
                                      return_value=self.s)
        else:
            patch = mock.patch.object(
                cli, "_scorer",
                side_effect=AssertionError("scorer loaded!"))
        ctx = _fast_perm() if fast else contextlib.nullcontext()
        with patch, ctx:
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    @staticmethod
    def _snapshot(root):
        out = {}
        for p in sorted(Path(root).rglob("*")):
            if p.is_file():
                out[str(p.relative_to(root))] = p.read_bytes()
            else:
                out[str(p.relative_to(root)) + "/"] = b""
        return out

    # -- key mode ------------------------------------------------------
    def test_key_explains_with_header_note_and_additivity(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("k1", row=5)])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "k1"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(out.splitlines()[0], NOTE)
            self.assertIn("k1", out.splitlines()[1])
            self.assertIn("fused(recorded) 0.87", out.splitlines()[1])
            self.assertIn("attribution fx", out.splitlines()[1])
            self.assertIn("baseline", out.splitlines()[1])
            self.assertIn("how it differs from nearest normal flows"
                          " (descriptive, not attribution):", out)
            self.assertIn("faithfulness (sanity check):", out)
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "k1", "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["key"], "k1")
            self.assertEqual(res["fused"], 0.87)
            self.assertIsNotNone(res["fx"])
            self.assertAlmostEqual(res["fx_minus_recorded"],
                                   res["fx"] - res["fused"], places=12)
            self.assertEqual(res["attribution_function"], "d28_fused")
            self.assertEqual(res["unit"], "fused-score points")
            self.assertEqual(res["note"], NOTE)
            self.assertLess(res["additivity_error"], ADDITIVITY_TOL)
            self.assertEqual(res["top_family_description"]["top_family"],
                             max(res["families"],
                                 key=lambda it: it["phi"])["family"])
            # families sorted by phi descending (order_unresolved law)
            phis = [it["phi"] for it in res["families"]]
            self.assertEqual(phis, sorted(phis, reverse=True))
            self.assertNotIn("per_detector", res)

    def test_duplicate_key_uses_first_emission(self):
        with tempfile.TemporaryDirectory() as td:
            first = self.decision("dup", row=0, fused=0.5)
            second = self.decision("dup", row=1, fused=0.9)
            d = self.write_run(td, [first, second])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "dup", "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["fused"], 0.5)     # FIRST emission (A1)
            # fx must match the FIRST emission's x_raw, not the second
            from nids.xai import explain_decision
            want = explain_decision(self.s, first, n_perm=N_FAST)
            self.assertEqual(res["fx"], want["fx"])

    def test_reads_gz_archived_run(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("gzk", row=3)],
                               gz=True)
            self.assertFalse((d / "decisions.jsonl").exists())
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "gzk", "--json"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["key"], "gzk")

    def test_per_detector_adds_exactly_four_detectors(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("pd1",
                                                  row=FIT_ROWS[5])])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "pd1",
                 "--per-detector", "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(set(res["per_detector"]),
                             {"lof", "gmm_5", "gmm_10", "gmm_50"})
            for fams in res["per_detector"].values():
                phis = [it["phi"] for it in fams]
                self.assertEqual(phis, sorted(phis, reverse=True))

    def test_non_finite_raw_values_emit_null(self):
        with tempfile.TemporaryDirectory() as td:
            x = [float(v) for v in self.raw_row(2)]
            x[0] = float("inf")          # ~0-duration flow inf rate
            d = self.write_run(td, [self.decision("infk", x_raw=x,
                                                  fused=1e999)])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "infk", "--json"])
            self.assertEqual(rc, 0, err)
            self.assertNotIn("Infinity", out)
            self.assertNotIn("NaN", out)
            res = json.loads(out)        # strict parse
            json.dumps(res, allow_nan=False)   # must never raise
            self.assertIsNone(res["fused"])    # recorded inf -> null
            self.assertIsNone(res["fx_minus_recorded"])

    def test_read_only_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(
                td, [self.decision("ro1", row=1)],
                incidents=[{"incident_id": "INC-000001",
                            "decision_keys": ["ro1"]}])
            before = self._snapshot(td)
            for argv in (["explain", "--run", str(d), "--key", "ro1"],
                         ["explain", "--run", str(d),
                          "--incident", "INC-000001"]):
                rc, out, err = self.run_cli(argv)
                self.assertEqual(rc, 0, err)
            self.assertEqual(self._snapshot(td), before)

    # -- incident mode -------------------------------------------------
    def test_incident_explains_first_20_keys_and_reports_counts(self):
        keys = ["k%02d" % i for i in range(37)]
        rows = {k: FIT_ROWS[i % len(FIT_ROWS)]
                for i, k in enumerate(keys)}   # explained prefix: quiet
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(
                td, [self.decision(k, row=rows[k]) for k in keys],
                incidents=[{"incident_id": "INC-000001",
                            "decision_keys": keys}])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--incident",
                 "INC-000001", "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["incident_id"], "INC-000001")
            self.assertEqual(res["explained"], 20)
            self.assertEqual(res["recorded"], 37)
            self.assertEqual(len(res["decisions"]), 20)
            self.assertEqual([x["key"] for x in res["decisions"]],
                             keys[:20])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--incident",
                 "INC-000001"])
            self.assertEqual(rc, 0, err)
            self.assertIn("explained 20 of 37 recorded", out)

    # -- refusals (exit 2, scorer never loaded) ------------------------
    def test_refuse_missing_x_raw(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("nox", x_raw=False)])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "nox"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("--record-features", err)
            # V1.11: app-log console lines share stderr (async) — the
            # refusal print itself is unchanged, so it is asserted
            # present, not first
            self.assertIn("nids: explain: ", err)

    def test_refuse_recorded_null_x_raw(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("nullx", x_raw=None)])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "nullx"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("--record-features", err)

    def test_refuse_wrong_x_raw_length(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(
                td, [self.decision("short", x_raw=[0.5] * 58)])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "short"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("58 != 59", err)

    def test_refuse_unknown_key_and_unknown_incident(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(
                td, [self.decision("k1", row=0)],
                incidents=[{"incident_id": "INC-000001",
                            "decision_keys": ["k1"]}])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "nope"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("key not found", err)
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--incident", "INC-999999"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("incident not found", err)

    def test_refuse_incident_with_no_found_keys(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(
                td, [self.decision("k1", row=0)],
                incidents=[{"incident_id": "INC-000001",
                            "decision_keys": ["gone"]}])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--incident", "INC-000001"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("none of its", err)

    def test_refuse_key_and_incident_together_or_neither(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("k1", row=0)])
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "k1",
                 "--incident", "INC-000001"], expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("exactly one", err)
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d)], expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("exactly one", err)

    def test_refuse_missing_run(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("k1", row=0)])
            rc, out, err = self.run_cli(
                ["explain", "--key", "k1"], expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("--run", err)

    def test_missing_decisions_file_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "run-empty"
            d.mkdir()
            rc, out, err = self.run_cli(
                ["explain", "--run", str(d), "--key", "k1"],
                expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("no decisions.jsonl", err)
            rc, out, err = self.run_cli(
                ["explain", "--run", str(Path(td) / "nope"),
                 "--key", "k1"], expect_scorer=False)
            self.assertEqual(rc, 2)
            self.assertIn("no decisions.jsonl", err)

    # -- text laws -----------------------------------------------------
    def test_text_output_marks_order_unresolved_and_unfaithful(self):
        import nids.xai as xai
        G = 7
        fake = {"phi": np.linspace(0.5, 0.05, G),
                "se": np.zeros(G),
                "ci95": np.tile(np.array([0.0, 1.0]), (G, 1)),
                "fx": 0.9, "baseline": 0.1, "additivity_error": 0.0}
        unfaithful = {"drop_top": -0.5, "drop_rand": 0.1,
                      "faithful": False}
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("k1", row=4)])
            with mock.patch.object(xai, "grouped_shapley",
                                   return_value=fake), \
                    mock.patch.object(xai, "faithfulness",
                                      return_value=unfaithful):
                rc, out, err = self.run_cli(
                    ["explain", "--run", str(d), "--key", "k1"])
            self.assertEqual(rc, 0, err)
            self.assertIn("order unresolved with", out)
            self.assertIn("NOT FAITHFUL", out)

    def test_additivity_failure_prints_report_exits_1(self):
        import nids.xai as xai
        G = 7
        fake = {"phi": np.linspace(0.5, 0.05, G),
                "se": np.zeros(G),
                "ci95": np.tile(np.array([0.4, 0.6]), (G, 1)),
                "fx": 0.9, "baseline": 0.1, "additivity_error": 1e-6}
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("k1", row=4)])
            with mock.patch.object(xai, "grouped_shapley",
                                   return_value=fake):
                rc, out, err = self.run_cli(
                    ["explain", "--run", str(d), "--key", "k1"])
            self.assertEqual(rc, 1)
            self.assertIn("how it differs from nearest normal flows",
                          out)                  # report still printed
            self.assertIn("additivity check failed", err)

    # -- reproducibility (real pinned N_PERM = 256, end to end) --------
    def test_reproducible_byte_identical_stdout(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("k1", row=9)])
            argv = ["explain", "--run", str(d), "--key", "k1"]
            rc1, out1, err1 = self.run_cli(argv, fast=False)
            rc2, out2, err2 = self.run_cli(argv, fast=False)
            self.assertEqual(rc1, 0, err1)
            self.assertEqual(rc2, 0, err2)
            self.assertEqual(out1, out2)
            self.assertNotEqual(out1, "")

    # -- engine-adjacent unit pins --------------------------------------
    def test_find_decisions_first_emission_early_stop_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            d = self.write_run(td, [self.decision("a", row=0, fused=0.1),
                                    self.decision("a", row=1, fused=0.2),
                                    self.decision("b", row=2)])
            got = find_decisions(d, ["b", "a", "a"])
            self.assertEqual(list(got), ["b", "a"])
            self.assertEqual(got["a"]["fused"], 0.1)   # first wins
            self.assertEqual(got["b"]["key"], "b")
            self.assertEqual(find_decisions(d, ["missing"]), {})
            with self.assertRaises(XaiDataError):
                find_decisions(Path(td) / "empty", ["a"])


if __name__ == "__main__":
    unittest.main()


class TestReviewFixes20261008(unittest.TestCase):
    """Orchestrator review fixes on Task 6 (2026-10-08)."""

    def test_formerly_boundary_rows_now_additive(self):
        from nids import xai
        sc = real_scorer()
        for row in (7, 8, 11, 15, 17):
            x_raw = sc.mn + sc.fit_Xs[row] * sc.span
            rec = {"key": "k%d" % row, "fused": None,
                   "x_raw": [float(v) for v in x_raw]}
            out = xai.explain_decision(sc, rec, n_perm=4)
            self.assertLess(out["additivity_error"], xai.ADDITIVITY_TOL,
                            "row %d" % row)

    def test_nearest_normal_shows_recorded_out_of_range_value(self):
        from nids import xai
        from nids.explain import family_index
        from nids.features import clip_scale
        sc = real_scorer()
        x_raw = (sc.mn + sc.fit_Xs[0] * sc.span).copy()
        j = list(sc.features).index("fwd_pkts_s")
        x_raw[j] = 26.5e6                       # far above the training max
        xs = clip_scale(x_raw, sc.mn, sc.span)
        fam = family_index(sc.features)["rates"]
        got = {d["feature"]: d["value"] for d in xai.nearest_normal(
            xs, sc.fit_Xs, sc, fam, x_raw=x_raw)}
        self.assertEqual(got["fwd_pkts_s"], 26.5e6)

    def test_scorer_load_line_goes_to_stderr(self):
        """--json stdout must be pure JSON and reproducible: the real
        _scorer() prints load timings, which must land on stderr."""
        import nids.cli as cli
        sc = real_scorer()

        def noisy_scorer():
            print("scorer loaded (promoted models): {'load_s': 31.2}")
            return sc
        with tempfile.TemporaryDirectory() as td:
            x_raw = [float(v) for v in sc.mn + sc.fit_Xs[0] * sc.span]
            with open(Path(td) / "decisions.jsonl", "w") as fh:
                fh.write(json.dumps({"key": "k0", "verdict": "attack",
                                     "fused": 0.5, "x_raw": x_raw}) + "\n")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(cli, "_scorer", noisy_scorer), \
                    mock.patch("nids.xai.N_PERM", 2), \
                    contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = cli.main(["explain", "--run", td, "--key", "k0",
                               "--json"])
        self.assertEqual(rc, 0)
        json.loads(out.getvalue())                 # pure JSON
        self.assertIn("scorer loaded", err.getvalue())

    def test_family_line_sign_format(self):
        import nids.cli as cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._print_family_lines([
                {"family": "timing", "phi": 0.1273, "ci95": [0.12, 0.13],
                 "order_unresolved_with": []},
                {"family": "bulk", "phi": -0.0125, "ci95": [-0.013, -0.012],
                 "order_unresolved_with": []}])
        lines = out.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("  timing +0.1273 ±"), lines[0])
        self.assertTrue(lines[1].startswith("  bulk -0.0125 ±"), lines[1])
        self.assertNotIn("<", out.getvalue())
