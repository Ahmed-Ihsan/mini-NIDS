"""D9 sweep per-flow isolation regression tests (robustness 2026-09-27).

Pre-fix: one flow whose get_data() (or latest_timestamp/duration read)
raised aborted the whole sweep pass; since the poisoned flow stayed in
session.flows, EVERY later sweep aborted at the same key and idle flows
were never emitted again.

A1 single ownership (2026-09-28): while the old sweep() ran get_data()
with the lock released, the key was still in session.flows and
cicflowmeter's own GC emitted the same flow (measured: 484 duplicate
keys / 4 h live run, 483 gc+sweep) — sweep() now decides AND pops under
_lock, so a flow has exactly one owner.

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


class _BlockingFlow:
    """Idle past the timeout; get_data() blocks until released (holds
    the race window open: cicflowmeter GC runs while sweep is inside
    get_data)."""

    latest_timestamp = 0.0
    duration = 1e9

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def get_data(self, _):
        self.entered.set()
        self.release.wait(timeout=10.0)
        return {"key": "raced"}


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


class SweepGcRace(unittest.TestCase):
    """A1 regression: the gc+sweep double emission measured on the 4 h
    live run (484 duplicate keys, 483 of them gc then sweep 1-2 s apart)
    — the flow must have exactly ONE owner."""

    def test_gc_during_get_data_emits_key_exactly_once(self):
        """While sweep() is inside get_data() (lock released), a GC
        thread scans session.flows under _lock. Pre-fix the key was
        still present -> GC emitted it too (['gc', 'sweep']); with the
        pop-under-the-lock fix GC finds nothing -> ONE emission."""
        flow = _BlockingFlow()
        s = _FakeSession({"raced": flow})
        emitted = []

        def _gc():                    # cicflowmeter GC mechanics
            self.assertTrue(flow.entered.wait(timeout=10.0))
            with s._lock:
                if "raced" in s.flows:
                    del s.flows["raced"]
                    emitted.append("gc")
            flow.release.set()

        t = threading.Thread(target=_gc)
        t.start()
        n = sweep(s, 1000.0, lambda d, e: emitted.append("sweep"))
        t.join(timeout=10.0)
        self.assertEqual(n, 1)
        self.assertEqual(emitted, ["sweep"])      # exactly ONE emission
        self.assertNotIn("raced", s.flows)


if __name__ == "__main__":
    unittest.main(verbosity=2)
