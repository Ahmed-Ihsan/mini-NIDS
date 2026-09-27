#!/usr/bin/env python3
"""V1.9 correlation GC tests — event-time garbage collection of the
post-detection channel.

Run:  python3 tests/test_correlation_gc.py -v   (stdlib unittest; no
new deps). The GC is a MEMORY bound only, never a detection input:
(a) runs whose event-time span exceeds 2*GC_HORIZON_S keep bounded
tables AND emit the same events as a GC-disabled reference run;
(b) an armed key is never collected; (c) a cooldown shields a key
until the horizon passes it; (d) the channel's in-memory enrich join
list shrinks while counters and correlation.jsonl keep counting.
No test sleeps: wall-clock is never a source of truth.
"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

import nids.correlation as corr_mod  # noqa: E402
from nids.correlation import (  # noqa: E402
    GC_EVERY, GC_HORIZON_S, CorrelationChannel, SweepCorrelator)


def _rec(ts, dport, src="10.0.0.9", dst="10.0.0.2", proto="tcp",
         verdict="normal"):
    """Minimal decision record (mirrors tests/test_correlation.py)."""
    return {
        "type": "decision", "verdict": verdict,
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": "confident_normal", "fused": 0.10,
        "reason": "confident_normal", "key": "k%s-%s" % (ts, dport),
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                  "dst_port": str(dport), "protocol": proto},
    }


def _drive(c, on_event):
    """5000 distinct (src,dst) pairs spread over > 2*GC_HORIZON_S of
    event time (pair i lands at i*1.5 s). The first 60 pairs also
    carry a 50-port burst that arms and emits one sweep event each;
    every pair ends with 2 inert filler decisions. Trailing fillers
    on one fresh key push the GC clock past the last cadence multiple
    so the tables settle."""
    dst = "10.200.0.1"
    for i in range(5000):
        src = "10.%d.%d.9" % (i // 250, i % 250)
        t0 = i * 1.5
        if i < 60:
            for j in range(50):            # arms: K_V distinct ports
                c.submit(_rec(t0 + j * 0.001, j + 1, src=src, dst=dst),
                         on_event)
            c.submit(_rec(t0 + 61.0, 1, src=src, dst=dst), on_event)
        c.submit(_rec(t0 + 61.001, 1, src=src, dst=dst), on_event)
        c.submit(_rec(t0 + 61.002, 2, src=src, dst=dst), on_event)
    for k in range(GC_EVERY):              # settle the GC clock
        c.submit(_rec(7560.0 + k * 0.001, 1, src="10.255.255.254",
                      dst=dst), on_event)


class SweepTableGC(unittest.TestCase):
    def test_tables_bounded_and_events_identical_to_gc_off(self):
        c = SweepCorrelator()
        events = []
        _drive(c, events.append)
        # tables bounded: far fewer than the 5000 driven keys survive
        self.assertLess(len(c._vert), 2500)
        self.assertLess(len(c._horiz), 2500)
        self.assertGreater(len(c._vert), 1000)   # survivors do exist
        with mock.patch.object(corr_mod, "GC_HORIZON_S",
                               float("inf")):   # reference: GC no-op
            ref = SweepCorrelator()
            ref_events = []
            _drive(ref, ref_events.append)
        self.assertGreater(len(ref._vert), 4999)  # unbounded baseline
        self.assertGreater(len(ref._horiz), 4999)
        # MEMORY-ONLY law: byte-identical emissions with and without GC
        self.assertEqual(events, ref_events)
        self.assertEqual(len(events), 60)

    def test_armed_key_never_collected_even_if_old(self):
        c = SweepCorrelator()
        events = []
        for j in range(50):
            c.submit(_rec(1000.0 + j * 0.001, j + 1), events.append)
        kid = next(iter(c._vert))
        sk = c._vert[kid]
        self.assertIsNotNone(sk.armed_since)
        # Any real submit far enough ahead would first flush this key
        # via _emit_due (quiet/period liveness) — the armed guard
        # protects the window between arming and that due check, so
        # the GC clock is advanced directly here.
        c._max_ts = 1000.049 + 10 * GC_HORIZON_S
        c._gc()
        self.assertIn(kid, c._vert)              # armed => never
        self.assertIs(c._vert[kid], sk)
        self.assertIsNotNone(c._vert[kid].armed_since)
        self.assertEqual(len(c._horiz), 0)       # inert key DID go

    def test_cooldown_shields_key_until_past_horizon(self):
        c = SweepCorrelator()
        events = []
        for j in range(50):
            c.submit(_rec(1000.0 + j * 0.001, j + 1), events.append)
        c.submit(_rec(1006.0, 1), events.append)  # quiet emit @1006
        self.assertEqual(len(events), 1)
        kid = next(iter(c._vert))
        sk = c._vert[kid]
        self.assertIsNone(sk.armed_since)         # inert again...
        self.assertEqual(sk.cooldown_until, 1066.0)
        self.assertEqual(sk.last_touch, 1006.0)
        c._max_ts = 1066.0 + GC_HORIZON_S - 1.0   # cooldown in horizon
        c._gc()
        self.assertIn(kid, c._vert)               # ...but shielded
        c._max_ts = 1066.0 + GC_HORIZON_S + 1.0   # cooldown past it
        c._gc()
        self.assertNotIn(kid, c._vert)            # provably inert now


class ChannelJoinListGC(unittest.TestCase):
    def test_events_pruned_while_counters_keep_counting(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(path)
            late = 1000.0 + GC_HORIZON_S
            for j in range(50):            # episode 1 arms ~1000.049
                ch.submit(_rec(1000.0 + j * 0.001, j + 1))
            ch.submit(_rec(1006.0, 1))     # quiet emit (COR-000001)
            for j in range(50):            # episode 2 arms ~late
                ch.submit(_rec(late + j * 0.001, j + 1))
            ch.submit(_rec(late + 6.0, 1))  # quiet emit (COR-000002)
            for k in range(GC_EVERY):      # drive the 1024 cadence
                ch.submit(_rec(late + 10.0 + k * 0.001, 1,
                               src="10.99.%d.%d" % (k // 256, k % 256),
                               dst="10.200.9.9"))
            self.assertEqual(ch._n_events, 2)      # counter untouched
            self.assertEqual(len(ch._events), 1)   # join list pruned
            self.assertEqual(ch._events[0]["event_id"], "COR-000002")
            lines = path.read_text().splitlines()  # file never shrinks
            self.assertEqual(len(lines), 2)
            self.assertEqual(ch.stop_flush()["sweep_events"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
