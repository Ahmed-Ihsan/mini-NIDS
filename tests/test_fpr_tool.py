"""Tests for the fpr.py measurement tool.

Round 1 — --window regression: the filter used to silently keep
everything (decisions carry `ts` as a LOCAL-time string, the old code
did datetime.fromtimestamp on it -> ValueError -> kept; incidents have
no `ts` at all -> KeyError -> kept; midnight-wrapping windows matched
nothing).

Round 2 — streaming, --all aggregation over a runs root, --exclude-ip,
--exclude-span, and the --breakdown per-reason service table.

fpr.py is not a package module — loaded from its path.
"""
import contextlib
import importlib.util
import io
import json
import sys
import unittest
from datetime import datetime
from pathlib import Path

PRODUCT = Path(__file__).resolve().parent.parent
FPR_PATH = PRODUCT / "docs" / "2026-09-22-limited-deployment" / "fpr.py"

_spec = importlib.util.spec_from_file_location("fpr_tool", FPR_PATH)
fpr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_spec and fpr)


def _local_epoch(y, mo, d, h, mi):
    """Epoch float whose LOCAL wall-clock time is the given naive time."""
    return datetime(y, mo, d, h, mi).timestamp()


def _decision(ts, verdict="benign", route="confirm", src="192.168.1.10",
              dst="10.0.0.1", port=443):
    return {
        "type": "decision",
        "ts": ts,
        "verdict": verdict,
        "route": route,
        "attrs": {"src_ip": src, "dst_ip": dst, "dst_port": port},
    }


def _flag_decision(ts, reason="specialist_multimodz", src="192.168.1.10",
                   dst="8.8.8.8", port=443, proto="6", fused=0.9, mm=0.9,
                   lof=0.9, g5=0.9, g10=0.9, g50=0.9,
                   pkts=10, nbytes=1000, dur=0.5):
    return {
        "type": "decision",
        "ts": ts,
        "verdict": "attack",
        "route": "confirm",
        "reason": reason,
        "fused": fused,
        "attrs": {"src_ip": src, "src_port": 40000, "dst_ip": dst,
                  "dst_port": port, "protocol": proto},
        "detector_context": {"lof": lof, "gmm_5": g5, "gmm_10": g10,
                             "gmm_50": g50, "multimodz": mm},
        "specialist_alarms": [],
        "flow": {"dur_s": dur, "bytes": nbytes, "pkts": pkts},
    }


def _incident(first_seen):
    return {
        "type": "incident",
        "incident_id": "INC-000001",
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "first_seen": first_seen,
        "last_seen": first_seen,
        "dst_ports_seen": [80],
    }


def _write_run(tmp, decisions, incidents):
    tmp.mkdir(parents=True, exist_ok=True)
    tmp.joinpath("decisions.jsonl").write_text(
        "".join(json.dumps(d) + "\n" for d in decisions))
    tmp.joinpath("incidents.jsonl").write_text(
        "".join(json.dumps(i) + "\n" for i in incidents))


def _write_runs_root(root, runs):
    for name, (decisions, incidents) in runs.items():
        _write_run(root / name, decisions, incidents)


def _run_main(argv):
    out, _ = _run_main_err(argv)
    return out


def _run_main_err(argv):
    old_argv = sys.argv
    sys.argv = ["fpr.py"] + argv
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                fpr.main()
            except SystemExit:
                pass  # argparse errors: caller asserts on captured stderr
    finally:
        sys.argv = old_argv
    return out.getvalue(), err.getvalue()


class WindowDecisionTests(unittest.TestCase):
    def test_iso_ts_inside_and_outside_window(self):
        rec = _decision("2026-09-29 21:12:24")
        self.assertTrue(fpr.in_window(rec, "21:00", "22:00"))
        self.assertFalse(fpr.in_window(rec, "22:00", "23:00"))

    def test_epoch_ts_inside_and_outside_window(self):
        rec = _decision(_local_epoch(2026, 9, 29, 23, 30))
        self.assertTrue(fpr.in_window(rec, "23:00", "23:59"))
        self.assertFalse(fpr.in_window(rec, "00:00", "01:00"))

    def test_unparsable_ts_excluded_with_window_included_without(self):
        rec = _decision("not-a-timestamp")
        self.assertFalse(fpr.in_window(rec, "01:00", "02:00"))
        self.assertTrue(fpr.in_window(rec, None, None))


class WindowIncidentTests(unittest.TestCase):
    def test_incident_filtered_by_first_seen(self):
        inc = _incident(_local_epoch(2026, 9, 29, 0, 30))
        self.assertTrue(fpr.in_window(inc, "23:00", "01:00"))
        self.assertFalse(fpr.in_window(inc, "02:00", "03:00"))


class WraparoundWindowTests(unittest.TestCase):
    def test_window_2300_0100_includes_night_excludes_noon(self):
        late = _decision(_local_epoch(2026, 9, 29, 23, 30))
        early = _decision(_local_epoch(2026, 9, 29, 0, 30))
        noon = _decision(_local_epoch(2026, 9, 29, 12, 0))
        self.assertTrue(fpr.in_window(late, "23:00", "01:00"))
        self.assertTrue(fpr.in_window(early, "23:00", "01:00"))
        self.assertFalse(fpr.in_window(noon, "23:00", "01:00"))


class MainEndToEndTests(unittest.TestCase):
    def test_window_filters_main_output_and_reports_unparsable(self):
        import tempfile

        decisions = [
            _decision("2026-09-29 23:30:00"),
            _decision(_local_epoch(2026, 9, 29, 0, 30),
                      verdict="attack", route="uncertain"),
            _decision("2026-09-29 12:00:00"),
            _decision("garbage"),
            _decision("2026-09-29 23:30:00", verdict="error"),
        ]
        incidents = [
            _incident(_local_epoch(2026, 9, 29, 23, 45)),
            _incident(_local_epoch(2026, 9, 29, 12, 0)),
        ]
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _write_run(tmp, decisions, incidents)

            out = _run_main(["--run", str(tmp), "--window", "23:00", "01:00"])
            self.assertIn("window (wall-clock): 23:00..01:00", out)
            self.assertIn("unparsable timestamps excluded: 1", out)
            self.assertIn("flows (non-error): 2", out)
            self.assertIn("incidents (sessionized): 1", out)

            out = _run_main(["--run", str(tmp)])
            self.assertNotIn("unparsable timestamps excluded", out)
            self.assertIn("flows (non-error): 4", out)
            self.assertIn("incidents (sessionized): 2", out)


class AllRunsTests(unittest.TestCase):
    def _root(self, tmp):
        root = tmp / "runs"
        _write_runs_root(root, {
            "run-a": (
                [_decision("2026-09-29 12:00:00"),
                 _decision("2026-09-29 12:01:00"),
                 _decision("2026-09-29 12:02:00"),
                 _flag_decision("2026-09-29 23:30:00")],
                [_incident(_local_epoch(2026, 9, 29, 23, 45))],
            ),
            "run-b": (
                [_decision("2026-09-29 12:00:00"),
                 _decision("2026-09-29 12:01:00"),
                 _flag_decision("2026-09-29 23:30:00",
                                reason="core_threshold")],
                [_incident(_local_epoch(2026, 9, 29, 12, 0)),
                 _incident(_local_epoch(2026, 9, 29, 12, 30))],
            ),
        })
        return root

    def test_all_aggregates_two_runs(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._root(Path(td))
            out = _run_main(["--all", "--root", str(root)])
            self.assertIn("flows (non-error): 7", out)
            self.assertIn("flagged attack : 2", out)
            self.assertIn("incidents (sessionized): 3", out)
            self.assertIn("run-a", out)
            self.assertIn("run-b", out)

            out = _run_main(["--all", "--root", str(root),
                             "--window", "23:00", "23:59"])
            self.assertIn("flows (non-error): 2", out)
            self.assertIn("incidents (sessionized): 1", out)

    def test_all_is_mutually_exclusive_with_run_and_adjudicate(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._root(Path(td))
            _, err = _run_main_err(["--all", "--root", str(root),
                                    "--run", str(root / "run-a")])
            self.assertIn("mutually exclusive", err)
            _, err = _run_main_err(["--all", "--root", str(root),
                                    "--adjudicate"])
            self.assertIn("mutually exclusive", err)


class ExcludeIpTests(unittest.TestCase):
    def test_exclude_ip_drops_touching_decisions_and_incidents(self):
        import tempfile
        X = "192.168.99.99"
        decisions = [
            _decision("2026-09-29 12:00:00", src=X),
            _decision("2026-09-29 12:01:00", dst=X),
            _decision("2026-09-29 12:02:00", src="10.9.9.9"),
        ]
        incidents = [_incident(0.0), _incident(1.0)]
        incidents[0]["src_ip"] = X
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _write_run(tmp, decisions, incidents)
            out = _run_main(["--run", str(tmp), "--exclude-ip", X])
            self.assertIn("flows (non-error): 1", out)
            self.assertIn("incidents (sessionized): 1", out)
            self.assertIn("excluded by --exclude-ip: "
                          "2 decision(s), 1 incident(s)", out)


class ExcludeSpanTests(unittest.TestCase):
    def test_exclude_span_drops_only_overlapping_records(self):
        import tempfile
        X = "192.168.99.99"
        decisions = [
            _decision("2026-09-29 10:00:00", src=X),   # before span: kept
            _decision("2026-09-29 12:00:00", src=X),   # inside span: dropped
            _decision("2026-09-29 12:00:00", src="10.9.9.9"),  # kept
        ]
        incidents = [
            _incident(_local_epoch(2026, 9, 29, 11, 30)),   # X inside: dropped
            _incident(_local_epoch(2026, 9, 29, 14, 0)),    # X after: kept
            _incident(_local_epoch(2026, 9, 29, 12, 0)),    # other ip: kept
        ]
        incidents[0]["src_ip"] = X
        incidents[1]["src_ip"] = X
        incidents[2]["src_ip"] = "10.9.9.9"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _write_run(tmp, decisions, incidents)
            out = _run_main(["--run", str(tmp), "--exclude-span", X,
                             "2026-09-29 11:00", "2026-09-29 13:00"])
            self.assertIn("flows (non-error): 2", out)
            self.assertIn("incidents (sessionized): 2", out)
            self.assertIn("excluded by --exclude-span: "
                          "1 decision(s), 1 incident(s)", out)


class BreakdownTests(unittest.TestCase):
    def _run_dir(self, td):
        tmp = Path(td)
        decisions = [
            _decision("2026-09-29 12:00:00"),
            _decision("2026-09-29 12:01:00"),
            _flag_decision("2026-09-29 12:02:00", reason="core_threshold",
                           src="10.0.0.1", dst="9.9.9.9", port=443,
                           fused=0.2, mm=0.1, lof=0.5, g5=0.5, g10=0.5,
                           g50=0.5, pkts=10, nbytes=100, dur=1.0),
            _flag_decision("2026-09-29 12:03:00", reason="core_threshold",
                           src="10.0.0.2", dst="9.9.9.9", port=443,
                           fused=0.4, mm=0.3, lof=0.5, g5=0.5, g10=0.5,
                           g50=0.5, pkts=20, nbytes=300, dur=3.0),
            _flag_decision("2026-09-29 12:04:00", reason="core_threshold",
                           dst="9.9.9.9", port=80),
            _flag_decision("2026-09-29 12:05:00",
                           reason="specialist_multimodz"),
            _flag_decision("2026-09-29 12:06:00",
                           reason="specialist_multimodz"),
        ]
        _write_run(tmp, decisions, [])
        return tmp

    def test_breakdown_groups_by_reason_then_service(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = self._run_dir(td)
            out = _run_main(["--run", str(tmp), "--breakdown"])
            self.assertIn("breakdown of 5 flagged decisions by reason", out)
            self.assertIn("core_threshold: 3 flags (60.0% of flagged)", out)
            self.assertIn("specialist_multimodz: 2 flags (40.0% of flagged)",
                          out)
            self.assertLess(out.index("core_threshold:"),
                            out.index("specialist_multimodz:"))
            row = next(l for l in out.splitlines() if "9.9.9.9:443/6" in l)
            for cell in (" 2", "66.7%", "0.300", "0.20", "0.50",
                         "15", "200", "2.000"):
                self.assertIn(cell, row)
            self.assertIn("9.9.9.9:80/6", out)

    def test_breakdown_top_truncates_service_list(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = self._run_dir(td)
            out = _run_main(["--run", str(tmp), "--breakdown", "--top", "1"])
            self.assertIn("9.9.9.9:443/6", out)
            self.assertNotIn("9.9.9.9:80/6", out)

    def test_no_flags_no_breakdown_section(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _write_run(tmp, [_decision("2026-09-29 12:00:00")], [])
            out = _run_main(["--run", str(tmp), "--breakdown"])
            self.assertNotIn("breakdown", out)
            self.assertIn("flows (non-error): 1", out)


class StreamingTests(unittest.TestCase):
    def test_iterators_are_lazy_generators(self):
        import tempfile
        import types
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _write_run(tmp, [_decision("2026-09-29 12:00:00")], [])
            self.assertIsInstance(fpr.iter_decisions(tmp),
                                  types.GeneratorType)
            self.assertIsInstance(fpr.iter_incidents(tmp),
                                  types.GeneratorType)

    def test_streaming_large_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            line = json.dumps(_decision("2026-09-29 12:00:00"))
            (tmp / "decisions.jsonl").write_text(
                "".join(line + "\n" for _ in range(20000)))
            (tmp / "incidents.jsonl").write_text("")
            out = _run_main(["--run", str(tmp)])
            self.assertIn("flows (non-error): 20000", out)


if __name__ == "__main__":
    unittest.main()
