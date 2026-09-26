"""D9 sweep per-flow isolation regression tests (robustness 2026-09-27).

Pre-fix: one flow whose get_data() (or latest_timestamp/duration read)
raised aborted the whole sweep pass; since the poisoned flow stayed in
session.flows, EVERY later sweep aborted at the same key and idle flows
were never emitted again.

No real capture/flows involved: fake session + fake flows only.
"""
import contextlib
import io
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.flow import sweep  # noqa: E402


class _PoisonedFlow:
    """Idle past the timeout; reading its data raises (the verified
    production failure shape)."""

    latest_timestamp = 0.0
    duration = 1e9

    def get_data(self, _):
        raise RuntimeError("unreadable flow state")


class _GoodIdleFlow:
    """Idle past the timeout; emits cleanly."""

    latest_timestamp = 0.0
    duration = 1e9

    def get_data(self, _):
        return {"key": "good"}


class _FreshFlow:
    """Well inside the timeout — must never be touched."""

    latest_timestamp = 1e12
    duration = 0.0

    def get_data(self, _):     # pragma: no cover — must not be reached
        raise AssertionError("fresh flow swept")


class _FakeSession:
    def __init__(self, flows):
        self._lock = threading.Lock()
        self.flows = flows


class SweepIsolation(unittest.TestCase):
    def test_poisoned_flow_dropped_good_flow_still_emits(self):
        emitted = []
        s = _FakeSession({
            "bad": _PoisonedFlow(),
            "good": _GoodIdleFlow(),
        })
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            n = sweep(s, now=1000.0, on_flow=lambda d, e: emitted.append(d))
        self.assertEqual(n, 1)                    # the good one emitted
        self.assertEqual(emitted, [{"key": "good"}])
        self.assertNotIn("bad", s.flows)          # poison removed...
        self.assertNotIn("good", s.flows)         # ...good swept as usual
        self.assertIn("sweep dropped unreadable flow bad", buf.getvalue())
        self.assertIn("RuntimeError('unreadable flow state')",
                      buf.getvalue())

    def test_later_sweeps_survive_after_drop(self):
        """The regression itself: pass 1 drops the poison, pass 2 must
        still emit a flow that went idle in between (pre-fix: every
        later sweep aborted at the same key)."""
        emitted = []
        s = _FakeSession({"bad": _PoisonedFlow()})
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            self.assertEqual(sweep(s, 1000.0,
                                   lambda d, e: emitted.append(d)), 0)
            s.flows["good"] = _GoodIdleFlow()
            self.assertEqual(sweep(s, 1001.0,
                                   lambda d, e: emitted.append(d)), 1)
        self.assertEqual(emitted, [{"key": "good"}])
        self.assertEqual(s.flows, {})             # both gone

    def test_fresh_flow_untouched_and_return_count(self):
        emitted = []
        s = _FakeSession({"fresh": _FreshFlow()})
        n = sweep(s, 1000.0, lambda d, e: emitted.append(d))
        self.assertEqual(n, 0)
        self.assertIn("fresh", s.flows)           # not timed out: stays
        self.assertEqual(emitted, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
