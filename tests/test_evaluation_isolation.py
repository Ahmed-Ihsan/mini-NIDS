#!/usr/bin/env python3
"""V1.9 evaluation isolation tests — one crashing scenario must never
abort the evaluation.

Run:  python3 tests/test_evaluation_isolation.py -v   (stdlib unittest)
run_evaluation's docstring promises "a failed scenario is recorded and
never blocks the others": an exception inside run_replay (e.g. a
corrupt mixed.pcap), scenario.json parsing or scoring is recorded on
that scenario's entry (fixtures_verified stays True, error + run_dir
set), the remaining scenarios still run, evaluation_report.json is
still written, and the CLI's exit law fails on scenario_errors.
Faking approach mirrors tests/test_correlation.py's
test_regression_fails_the_scenario_and_the_cli.
"""
import json
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

import nids.cli as cli_mod  # noqa: E402
import nids.evaluation as ev_mod  # noqa: E402
import nids.runtime as rt_mod  # noqa: E402
from nids.cli import cmd_evaluate  # noqa: E402


def _fake_replay(pcaps, run_dir, scorer, teacher=None):
    """Stub replay: an empty but well-formed run directory."""
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "decisions.jsonl").write_text("")
    (run_dir / "incidents.jsonl").write_text("")
    (run_dir / "live_report.json").write_text("{}")


class ScenarioIsolation(unittest.TestCase):
    SC = {"scenario": "T", "shifted_windows": []}

    def setUp(self):
        self._orig = (ev_mod.verify_scenario_fixtures,
                      rt_mod.run_replay, ev_mod.evaluate_run)
        ev_mod.verify_scenario_fixtures = lambda *a, **k: (True, "")
        rt_mod.run_replay = _fake_replay
        real = ev_mod.evaluate_run

        def evaluate_run_maybe_boom(run_dir, scenario, *a, **k):
            if scenario.get("scenario") == "SA":
                raise RuntimeError("boom: corrupt mixed.pcap")
            return real(run_dir, scenario, *a, **k)

        ev_mod.evaluate_run = evaluate_run_maybe_boom

    def tearDown(self):
        (ev_mod.verify_scenario_fixtures, rt_mod.run_replay,
         ev_mod.evaluate_run) = self._orig

    def _fixtures(self, td):
        for name in ("SA", "SB"):
            sdir = Path(td) / "fx" / "scenarios" / name
            sdir.mkdir(parents=True)
            (sdir / "scenario.json").write_text(
                json.dumps(dict(self.SC, scenario=name)))
            (sdir / "mixed.pcap").write_bytes(b"")

    def test_crashing_scenario_recorded_others_still_run(self):
        with tempfile.TemporaryDirectory() as td:
            self._fixtures(td)
            out = Path(td) / "out"
            merged = ev_mod.run_evaluation(
                Path(td) / "fx", ["SA", "SB"], out, scorer=None)
            self.assertEqual(sorted(merged["scenarios"]), ["SA", "SB"])
            sa = merged["scenarios"]["SA"]
            self.assertTrue(sa["fixtures_verified"])  # fixtures were fine
            self.assertIn("RuntimeError", sa["error"])
            self.assertIn("corrupt mixed.pcap", sa["error"])
            run_dir = Path(sa["run_dir"])             # recorded + created
            self.assertTrue(run_dir.is_dir())
            self.assertEqual(run_dir.parent, out / "SA")
            sb = merged["scenarios"]["SB"]            # SB still ran
            self.assertNotIn("error", sb)
            self.assertEqual(sb["scenario"], "SB")
            self.assertEqual(sb["windows_total"], 0)
            self.assertEqual(merged["scenario_errors"], 1)
            self.assertTrue(merged["all_fixtures_verified"])
            report = json.loads(
                (out / "evaluation_report.json").read_text())
            self.assertEqual(sorted(report["scenarios"]), ["SA", "SB"])
            self.assertEqual(report["scenario_errors"], 1)

    def test_cli_exits_1_on_scenario_errors_only(self):
        good = {"tool": "nids.evaluation",
                "scenarios": {"SB": {"scenario": "SB",
                                     "windows_total": 0}},
                "all_fixtures_verified": True,
                "regression_failed": False, "scenario_errors": 0}
        bad = dict(good, scenarios=dict(
            good["scenarios"],
            SA={"scenario": "SA", "fixtures_verified": True,
                "error": "RuntimeError: boom", "run_dir": "/x/run-1"}),
            scenario_errors=1)
        args = Namespace(fixtures="fx", scenarios=["SA", "SB"],
                         out="out", tol=0.05)
        with mock.patch.object(ev_mod, "run_evaluation",
                               lambda *a, **k: bad), \
                mock.patch.object(cli_mod, "_scorer", lambda: None):
            self.assertEqual(cmd_evaluate(args), 1)
        with mock.patch.object(ev_mod, "run_evaluation",
                               lambda *a, **k: good), \
                mock.patch.object(cli_mod, "_scorer", lambda: None):
            self.assertEqual(cmd_evaluate(args), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
