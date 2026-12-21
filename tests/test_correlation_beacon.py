#!/usr/bin/env python3
"""V1.10 beacon tests — B1 BeaconCorrelator (`beacon_pair` records),
B2 beacon join on incidents (`correlation.beacon_event_ids`), cooldown,
negatives, direction normalization, boundedness, isolation.

Run:  python3 tests/test_correlation_beacon.py -v   (stdlib unittest; no
new deps). Event-time only: no test sleeps for window logic. The
fixture is the orchestrator-built tests/fixtures/beacon_pairs.jsonl
(dnscat2 tunnel + benign near-threshold pairs from recorded service
runs, each line a decision record plus a `fixture_group` label).
Additive suite: tests/test_correlation.py is NOT touched by B1/B2.
"""
import contextlib
import json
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
    BEACON_COOLDOWN_S, BEACON_MAX_SD, BEACON_WINDOW, GC_EVERY,
    MAX_BEACON_PAIRS, MIN_FLOWS_BEACON, CorrelationChannel)

FIXTURE = HERE / "fixtures" / "beacon_pairs.jsonl"


def _flow(ts, fused, src="10.0.0.9", sport="50000", dst="10.0.0.2",
          dport="53", proto="17", key=None):
    """Minimal decision record (mirrors tests/test_correlation.py)."""
    return {
        "type": "decision", "verdict": "normal",
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": "uncertain", "fused": fused, "reason": "gray_zone",
        "key": key if key is not None else "k%s-%s-%s" % (ts, src, sport),
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
    }


def _records(path):
    return [json.loads(l) for l in path.read_text().splitlines()]


def _beacons(path):
    return [r for r in _records(path) if r["type"] == "beacon_pair"]


def _replay_fixture(path):
    ch = CorrelationChannel(path)
    with FIXTURE.open() as f:
        for line in f:                 # file order
            ch.submit(json.loads(line))
    return ch


class FixtureReplay(unittest.TestCase):
    def test_fires_only_for_the_dnscat2_pair(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            _replay_fixture(p)
            beacons = _beacons(p)
            # No other record type is produced by the fixture (its
            # pairs are single-port — far below the sweep thresholds).
            self.assertEqual([r["type"] for r in _records(p)],
                             ["beacon_pair"] * len(beacons))
            self.assertTrue(beacons)
            for b in beacons:
                # pair identity: client .111 -> server .116 :53/17
                self.assertEqual(b["client_ip"], "192.168.118.111")
                self.assertEqual(b["server_ip"], "192.168.118.116")
                self.assertEqual(b["service_port"], "53")
                self.assertEqual(b["protocol"], "17")
                # rule properties over the window at fire time
                self.assertGreaterEqual(b["n"], MIN_FLOWS_BEACON)
                self.assertLessEqual(b["n"], BEACON_WINDOW)
                self.assertGreaterEqual(b["median_fused"], 0.980)
                self.assertLess(b["median_fused"], 0.990)
                self.assertLess(b["sd_fused"], BEACON_MAX_SD)
                self.assertLessEqual(b["first_ts"], b["last_ts"])
                self.assertTrue(b["experimental"])
                self.assertEqual(len(b["decision_keys"]), b["n"])
            # own sequence, in fire order
            self.assertEqual([b["event_id"] for b in beacons],
                             ["BCN-%06d" % i
                              for i in range(1, len(beacons) + 1)])
            # The tunnel runs in bursts > BEACON_COOLDOWN_S apart, so
            # the pinned rule fires once per burst (cooldown re-arm;
            # semantics pinned by Cooldown below) — the first fire at
            # the 20th scored sample of the pair.
            self.assertEqual(len(beacons), 5)
            for prev, cur in zip(beacons, beacons[1:]):
                self.assertGreaterEqual(
                    cur["last_ts"] - prev["last_ts"], BEACON_COOLDOWN_S)
            # exact first-fire evidence (rule evaluated incl. the 20th
            # sample; median/sd over those 20 fused values)
            b0 = beacons[0]
            self.assertEqual(b0["n"], 20)
            self.assertAlmostEqual(b0["median_fused"], 0.983171, 6)
            self.assertAlmostEqual(b0["sd_fused"], 0.002845, 6)
            with FIXTURE.open() as f:
                first_key = json.loads(f.readline())["key"]
            self.assertEqual(b0["decision_keys"][0], first_key)

    def test_stop_flush_counts_and_params(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = _replay_fixture(p)
            s = ch.stop_flush()
            self.assertEqual(s["beacon_events"], 5)
            self.assertEqual(s["params"]["beacon"],
                             {"MIN_FLOWS": MIN_FLOWS_BEACON,
                              "BAND_LO": 0.980, "BAND_HI": 0.990,
                              "MAX_SD": BEACON_MAX_SD,
                              "WINDOW": BEACON_WINDOW,
                              "COOLDOWN_S": BEACON_COOLDOWN_S})
            # every pre-V1.10 key/value survives unchanged
            self.assertEqual(s["sweep_events"], 0)
            self.assertEqual(s["background_tags"], 0)
            for k, v in {"T_V_s": 60.0, "T_H_s": 60.0, "K_V": 50,
                         "K_H": 50, "N_BG": 5, "W_BG_s": 600.0,
                         "L_BG_s": 1800.0, "BG_IDLE_s": 1800.0,
                            "QUIET_s": 5.0}.items():
                self.assertEqual(s["params"][k], v)


class Determinism(unittest.TestCase):
    def test_fixture_replay_is_byte_identical(self):
        outs = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "correlation.jsonl"
                _replay_fixture(p)
                outs.append(p.read_bytes())
        self.assertEqual(outs[0], outs[1])
        self.assertTrue(outs[0])          # actually produced records


class Cooldown(unittest.TestCase):
    def test_stable_pair_fires_once_then_only_after_cooldown(self):
        # Stable synthetic pair: fused 0.985 +/- 0.0005 alternating
        # (median 0.985 in band, sd 0.0005), one flow every 30 s for
        # 3 h (flows at t = 0..10770). First fire at the 20th sample
        # (t = 570); then a fire on the first flow at/after each
        # cooldown expiry: 1470, 2370, ..., 10470 => 12 fires total.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(360):
                fused = 0.985 + (0.0005 if i % 2 == 0 else -0.0005)
                ch.submit(_flow(30.0 * i, fused, key="k%03d" % i))
            ch.stop_flush()
            beacons = _beacons(p)
        self.assertEqual(len(beacons), 12)
        self.assertEqual(beacons[0]["n"], 20)
        self.assertEqual(beacons[0]["first_ts"], 0.0)
        self.assertEqual(beacons[0]["last_ts"], 570.0)
        fires = [b["last_ts"] for b in beacons]
        self.assertEqual(fires, [570.0 + 900.0 * i for i in range(12)])
        for prev, cur in zip(fires, fires[1:]):
            self.assertGreaterEqual(cur - prev, BEACON_COOLDOWN_S)


class NegativeCases(unittest.TestCase):
    def _feed(self, fuseds):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i, fused in enumerate(fuseds):
                ch.submit(_flow(30.0 * i, fused, key="k%d" % i))
            ch.stop_flush()
            return _beacons(p)

    def test_median_below_band_never_fires(self):
        # median 0.975 (below BEACON_BAND_LO), sd 0.001
        self.assertEqual(self._feed(
            [0.975 + (0.001 if i % 2 == 0 else -0.001)
             for i in range(40)]), [])

    def test_median_at_band_top_never_fires(self):
        # median 0.995 (at/above BEACON_BAND_HI), sd 0.001
        self.assertEqual(self._feed(
            [0.995 + (0.001 if i % 2 == 0 else -0.001)
             for i in range(40)]), [])

    def test_in_band_median_with_wide_sd_never_fires(self):
        # median 0.9825 in band, sd 0.0175 >= BEACON_MAX_SD
        self.assertEqual(self._feed(
            [0.965 if i % 2 == 0 else 1.0 for i in range(40)]), [])

    def test_below_min_flows_never_fires(self):
        self.assertEqual(self._feed([0.985] * 19), [])   # one short
        # ... and the 20th scored flow crosses the threshold exactly
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(19):
                ch.submit(_flow(30.0 * i, 0.985, key="k%d" % i))
            self.assertEqual(_beacons(p), [])
            ch.submit(_flow(30.0 * 19, 0.985, key="k19"))
            self.assertEqual([b["n"] for b in _beacons(p)], [20])
            ch.stop_flush()

    def test_fused_none_and_unparseable_ts_records_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(10):            # 10 scored samples
                ch.submit(_flow(30.0 * i, 0.985, key="r%d" % i))
            for i in range(30):            # score-less: never counted
                ch.submit(_flow(30.0 * i, None, key="e%d" % i))
            self.assertEqual(_beacons(p), [])
            for i in range(10, 22):        # 12 more => 22 scored
                ch.submit(_flow(30.0 * i, 0.985, key="r%d" % i))
            # an unparseable-ts record for the same pair is ignored
            bad = _flow("not-a-ts", 0.985, key="bad")
            bad["decision_wall_ts"] = None
            ch.submit(bad)
            beacons = _beacons(p)
            self.assertEqual(len(beacons), 1)      # fired at n=20 only
            self.assertEqual(beacons[0]["n"], 20)
            self.assertNotIn("bad", beacons[0]["decision_keys"])
            ch.stop_flush()


class EpisodeGap(unittest.TestCase):
    """A pair silent for longer than GC_HORIZON_S starts a new episode:
    old samples never mix with fresh ones, whether or not a GC beat
    collected the pair in between (GC stays provably inert)."""

    def _run(self, gc_between):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            # 19 stable in-band flows: one short of firing
            for i in range(MIN_FLOWS_BEACON - 1):
                ch.submit(_flow(30.0 * i, 0.985, key="old%d" % i))
            if gc_between:
                ch._beacon._max_ts = 30.0 * 18 + corr_mod.GC_HORIZON_S + 1
                ch._beacon.gc()
            # resume after a gap longer than the horizon: 1 fresh flow
            t = 30.0 * 18 + corr_mod.GC_HORIZON_S + 60.0
            ch.submit(_flow(t, 0.985, key="new0"))
            ch.stop_flush()
            return _beacons(p), len(ch._beacon._pairs[
                ("10.0.0.9", "10.0.0.2", "53", "17")].samples)

    def test_gap_resets_episode_with_or_without_gc(self):
        no_gc, n_no_gc = self._run(gc_between=False)
        with_gc, n_with_gc = self._run(gc_between=True)
        # 19 old + 1 new would reach MIN_FLOWS_BEACON if they mixed
        self.assertEqual(no_gc, [])
        self.assertEqual(with_gc, [])
        self.assertEqual(n_no_gc, 1)
        self.assertEqual(n_with_gc, 1)


class DirectionNormalization(unittest.TestCase):
    def test_request_and_response_flows_are_one_pair(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            keys = []
            for i in range(11):
                # request: A:5xxxx -> B:53
                k1 = "req%d" % i
                ch.submit(_flow(1000.0 + i, 0.986, src="10.0.0.9",
                                sport=str(50000 + i), dst="10.0.0.2",
                                dport="53", key=k1))
                keys.append(k1)
                # response: B:53 -> A:5xxxx (mirrored endpoints)
                k2 = "resp%d" % i
                ch.submit(_flow(1000.0 + i + 0.5, 0.986, src="10.0.0.2",
                                sport="53", dst="10.0.0.9",
                                dport=str(50000 + i), key=k2))
                keys.append(k2)
            ch.stop_flush()
            beacons = _beacons(p)
        # Neither direction alone (11 < 20) can fire; merged they do.
        self.assertEqual(len(beacons), 1)
        b = beacons[0]
        self.assertEqual((b["client_ip"], b["server_ip"],
                          b["service_port"], b["protocol"]),
                         ("10.0.0.9", "10.0.0.2", "53", "17"))
        self.assertEqual(b["n"], MIN_FLOWS_BEACON)
        self.assertEqual(b["decision_keys"],
                         keys[:MIN_FLOWS_BEACON])   # arrival order

    def test_equal_ports_treat_dst_as_service_side(self):
        """Port tie -> dst is the service side (identity law)."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(20):
                ch.submit(_flow(1000.0 + i, 0.985, src="10.0.0.9",
                                sport="53", dst="10.0.0.2", dport="53"))
            self.assertEqual(ch.stop_flush()["beacon_events"], 1)
            b = _beacons(p)[0]
        self.assertEqual((b["client_ip"], b["server_ip"],
                          b["service_port"]),
                         ("10.0.0.9", "10.0.0.2", "53"))


class Boundedness(unittest.TestCase):
    def test_72h_feed_50k_pairs_stays_bounded_and_gc_collects(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            span = 72 * 3600.0
            n = 50000
            for i in range(n):        # ONE flow per pair: never fires
                ts = span * i / (n - 1)
                ch.submit(_flow(ts, 0.985,
                                src="10.0.%d.%d" % (i // 256, i % 256),
                                key="p%d" % i))
            # cap holds...
            self.assertLessEqual(len(ch._beacon._pairs),
                                 MAX_BEACON_PAIRS)
            # ...and the horizon GC actually collects: pair 0 has been
            # idle for ~72 h against a 1 h horizon. Survivors are the
            # pairs inside the horizon at the last GC beat plus the
            # submits after it — an order of magnitude below the cap.
            self.assertNotIn(("10.0.0.0", "10.0.0.2", "53", "17"),
                             ch._beacon._pairs)
            self.assertLess(len(ch._beacon._pairs), 2 * GC_EVERY)
            ch.stop_flush()
            self.assertEqual(_beacons(p), [])   # 1 flow/pair: no fires

    def test_idle_pair_collected_and_join_list_pruned_on_gc_beat(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(25):        # fires once at t = 1000.019
                ch.submit(_flow(1000.0 + i * 0.001, 0.985,
                                key="b%d" % i))
            self.assertEqual(len(_beacons(p)), 1)
            pid = next(iter(ch._beacon._pairs))
            for k in range(GC_EVERY):  # the 1024-cadence GC beat at
                ch.submit(_flow(5000.0 + k * 0.001, 0.10,   # t ~ 5000
                                src="10.9.%d.%d" % (k // 256, k % 256),
                                dst="10.200.9.9", key="f%d" % k))
            self.assertNotIn(pid, ch._beacon._pairs)    # pair dropped
            self.assertEqual(ch._beacon_events, [])     # join list cut
            self.assertEqual(ch._n_beacons, 1)          # counter kept
            self.assertEqual(len(_beacons(p)), 1)       # file kept


class BeaconJoin(unittest.TestCase):
    # Frozen fixture beacon spans (deterministic replay): the five
    # fires carry [first_ts, last_ts] windows
    # BCN-1 [5633, 6256]  BCN-2 [5633, 7422]  BCN-3 [5633, 8324]
    # BCN-4 [6478, 9250]  BCN-5 [8232, 0181+..] (leading 179054x).
    def _incident(self, iid, first, last, src="192.168.118.111",
                  dst="192.168.118.116", proto="17"):
        return {"incident_id": iid, "group_key": "g", "src_ip": src,
                "dst_ip": dst, "protocol": proto, "first_seen": first,
                "last_seen": last}

    def test_overlapping_incidents_join_beacon_ids(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = _replay_fixture(p)
            beacons = _beacons(p)
            e1, eN = beacons[0], beacons[-1]
            # spanning everything (either endpoint direction) joins ALL
            hit = ch.enrich_incident(self._incident(
                "INC-000001", e1["first_ts"], eN["last_ts"]))
            self.assertEqual(hit["correlation"]["beacon_event_ids"],
                             ["BCN-%06d" % i for i in range(1, 6)])
            rev = ch.enrich_incident(self._incident(
                "INC-000002", e1["first_ts"], eN["last_ts"],
                src="192.168.118.116", dst="192.168.118.111"))
            self.assertEqual(rev["correlation"]["beacon_event_ids"],
                             ["BCN-%06d" % i for i in range(1, 6)])
            # a span between fire 1 and fire 4 joins exactly 2 and 3
            mid = ch.enrich_incident(self._incident(
                "INC-000003", 1790546260.0, 1790546470.0))
            self.assertEqual(mid["correlation"]["beacon_event_ids"],
                             ["BCN-000002", "BCN-000003"])
            # a non-overlapping incident (before the first beacon)
            # joins nothing: the key is ABSENT and the dict is the
            # exact pre-V1.10 3-key shape — even though THIS channel
            # has beacons (presence is per-incident, never empty)
            miss = ch.enrich_incident(self._incident(
                "INC-000004", 1790545500.0, 1790545550.0))
            self.assertNotIn("beacon_event_ids", miss["correlation"])
            self.assertEqual(miss["correlation"],
                             {"background_suspect": False,
                              "rule": None, "sweep_event_ids": []})
            after = ch.enrich_incident(self._incident(
                "INC-000006", eN["last_ts"] + 50.0,
                eN["last_ts"] + 100.0))
            self.assertNotIn("beacon_event_ids", after["correlation"])
            # protocol must match exactly — mismatch behaves as no
            # match: key absent, pre-change 3-key dict (the run-length
            # span long_persistents, deterministic tagger outcome)
            wrong = ch.enrich_incident(self._incident(
                "INC-000005", e1["first_ts"], eN["last_ts"], proto="6"))
            self.assertNotIn("beacon_event_ids", wrong["correlation"])
            self.assertEqual(wrong["correlation"],
                             {"background_suspect": True,
                              "rule": "long_persistent",
                              "sweep_event_ids": []})

    def test_no_beacons_correlation_shape_is_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            out = ch.enrich_incident(self._incident(
                "INC-000001", 100.0, 110.0, src="10.0.0.1",
                dst="10.0.0.2", proto="tcp"))
            # no beacons exist: the correlation object (and hence the
            # incident line) is EXACTLY the pre-V1.10 output
            self.assertEqual(out, {"correlation": {
                "background_suspect": False, "rule": None,
                "sweep_event_ids": []}})
            self.assertEqual(p.read_text(), "")   # no records written


class Isolation(unittest.TestCase):
    @staticmethod
    def _run_fixture(beacon_disabled):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            patched = mock.patch.object(
                corr_mod.BeaconCorrelator, "submit",
                lambda self, rec, emit: None)
            with contextlib.nullcontext() if not beacon_disabled \
                    else patched:
                with FIXTURE.open() as f:
                    for line in f:
                        ch.submit(json.loads(line))
            summary = ch.stop_flush()
            records = _records(p)
            enrich = ch.enrich_incident(
                {"incident_id": "INC-000001", "group_key": "g",
                 "src_ip": "192.168.118.116",
                 "dst_ip": "192.168.118.111", "protocol": "17",
                 "first_seen": 0.0, "last_seen": 1790560000.0})
        return records, summary, enrich

    def test_beacons_are_purely_additive(self):
        on = self._run_fixture(False)
        off = self._run_fixture(True)
        # sweep events / background tags identical with and without
        keep = ("sweep_event", "background_tag")
        self.assertEqual([r for r in on[0] if r["type"] in keep],
                         [r for r in off[0] if r["type"] in keep])
        self.assertEqual(on[1]["sweep_events"], off[1]["sweep_events"])
        self.assertEqual(on[1]["background_tags"],
                         off[1]["background_tags"])
        # incident enrich: pre-amendment both runs tagged the giant
        # span long_persistent; the 2026-10-06 corroboration amendment
        # shields the incident when the channel's OWN beacon evidence
        # exists — so the two runs now differ EXACTLY by the
        # exemption, while the beacon-less run keeps the old law.
        self.assertEqual(off[2]["correlation"]["background_suspect"],
                         True)
        self.assertEqual(off[2]["correlation"]["rule"],
                         "long_persistent")
        self.assertEqual(on[2]["correlation"]["sweep_event_ids"],
                         off[2]["correlation"]["sweep_event_ids"])
        # beacon-less run: key ABSENT; the correlation object is the
        # exact pre-V1.10 3-key shape (this incident's giant span
        # legitimately long_persistents — also asserted verbatim)
        self.assertNotIn("beacon_event_ids", off[2]["correlation"])
        self.assertEqual(off[2]["correlation"],
                         {"background_suspect": True,
                          "rule": "long_persistent",
                          "sweep_event_ids": []})
        # amended run: exempt — no demotion, additive corroboration
        # only (every beacon event of the pair is inside the horizon)
        self.assertEqual(on[2]["correlation"],
                         {"background_suspect": False, "rule": None,
                          "sweep_event_ids": [],
                          "beacon_event_ids":
                              ["BCN-%06d" % i for i in range(1, 6)],
                          "corroborated_by":
                              ["BCN-%06d" % i for i in range(1, 6)]})
        # disabled run: no beacon records at all
        self.assertEqual([r for r in off[0]
                          if r["type"] == "beacon_pair"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
