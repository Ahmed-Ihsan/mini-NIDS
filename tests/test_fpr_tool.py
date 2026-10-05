"""Tests for the fpr.py --window filter.

Regression tests for the bug where `--window HH:MM HH:MM` silently
filtered NOTHING: decisions carry `ts` as a LOCAL-time string (the old
code did datetime.fromtimestamp on it -> ValueError -> kept), incidents
have no `ts` at all (KeyError -> kept), and midnight-wrapping windows
matched nothing. fpr.py is not a package module — loaded from its path.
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


def _decision(ts, verdict="benign", route="confirm"):
    return {
        "type": "decision",
        "ts": ts,
        "verdict": verdict,
        "route": route,
        "attrs": {"dst_ip": "10.0.0.1", "dst_port": 443},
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
    tmp.joinpath("decisions.jsonl").write_text(
        "".join(json.dumps(d) + "\n" for d in decisions))
    tmp.joinpath("incidents.jsonl").write_text(
        "".join(json.dumps(i) + "\n" for i in incidents))


def _run_main(argv):
    old_argv = sys.argv
    sys.argv = ["fpr.py"] + argv
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            fpr.main()
    finally:
        sys.argv = old_argv
    return buf.getvalue()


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


if __name__ == "__main__":
    unittest.main()
