#!/usr/bin/env python3
"""V1.9 correlation tests — D29 SweepCorrelator, D30 BackgroundTagger,
CorrelationChannel, Pipeline integration, evaluation join law.

Run:  python3 tests/test_correlation.py -v   (stdlib unittest; no new deps)
The channel is EVENT-TIME: no test sleeps for window logic. Wall-clock
is never a source of truth (spec 2026-09-19-temporal-correlation-design
sections 3 and 11).
"""
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.correlation import (  # noqa: E402
    MAX_KEYS_EVIDENCE, MAX_PORTS_SAMPLE, CorrelationChannel,
    SweepCorrelator)
from nids.aggregation import AlertAggregator  # noqa: E402
from nids.evaluation import (  # noqa: E402
    STEP2_SCALARS, calculate_correlation_metrics, check_regression,
    event_matches_window, evaluate_run)


def _sweep_rec(ts, dport, src="10.0.0.9", dst="10.0.0.2", proto="tcp",
               verdict="normal", route=None, key=None):
    """Minimal decision record. Default verdict normal => the FN-side
    sweep the detector called normal (spec section 4 input scope)."""
    return {
        "type": "decision", "verdict": verdict,
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": route if route is not None else
                 ("confident_attack" if verdict == "attack"
                  else "confident_normal"),
        "fused": 0.97 if verdict == "attack" else 0.10,
        "reason": "core_threshold" if verdict == "attack"
                  else "confident_normal",
        "key": key if key is not None else "k%s-%s" % (ts, dport),
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                  "dst_port": str(dport), "protocol": proto},
    }


class SweepVertical(unittest.TestCase):
    def test_burst_202_decisions_200_ports_fires_once(self):
        c = SweepCorrelator()
        events = []
        for i in range(202):          # W0 shape: 0.06 s, 200 distinct
            c.submit(_sweep_rec(1000.0 + i * 0.0003, (i % 200) + 1),
                     events.append)
        self.assertEqual(events, [])  # armed, NOT yet emitted:
                                      # deferred-quiet emission (spec 4)
        # same-key decision 10 s later: quiet trigger (per-key event
        # time) emits the completed episode BEFORE it joins
        c.submit(_sweep_rec(1010.0, 1), events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["type"], "sweep_event")
        self.assertEqual(e["event_id"], "COR-000001")
        self.assertEqual(e["kind"], "sweep_vertical")
        self.assertEqual(e["src_ip"], "10.0.0.9")
        self.assertEqual(e["dst_ip"], "10.0.0.2")
        self.assertEqual(e["n_distinct_ports"], 200)
        self.assertIsNone(e["n_distinct_ips"])
        self.assertEqual(e["n_decisions"], 202)
        self.assertEqual(e["verdict_mix"],
                         {"attack": 0, "normal": 202, "uncertain": 0})
        self.assertFalse(e["keys_truncated"])
        self.assertEqual(e["first_ts"], 1000.0)
        self.assertEqual(e["last_ts"], 1000.0 + 201 * 0.0003)

    def test_period_expiry_emits_while_still_armed(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):           # armed at ~2000.049
            c.submit(_sweep_rec(2000.0 + i * 0.001, i + 1), events.append)
        self.assertEqual(events, [])
        # ONE decision 61 s later on the same key: quiet is false, but
        # the emission period (T_V = 60 s from arming) has expired.
        # The trigger runs BEFORE the decision joins/prunes, so the
        # emitted episode carries its COMPLETE burst evidence.
        c.submit(_sweep_rec(2061.0, 1), events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["n_decisions"], 60)
        self.assertEqual(e["first_ts"], 2000.0)
        self.assertEqual(e["last_ts"], 2000.0 + 59 * 0.001)
        self.assertEqual(e["n_distinct_ports"], 60)

    def test_cooldown_episode_new_event_after_window(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):           # episode 1
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        c.submit(_sweep_rec(1006.0, 1), events.append)
        self.assertEqual([e["event_id"] for e in events], ["COR-000001"])
        # Second burst INSIDE the cooldown window (emit watermark 1006.0
        # + T_V 60 => silent until ts >= 1066): arms nothing.
        for i in range(60):
            c.submit(_sweep_rec(1010.0 + i * 0.001, 101 + i), events.append)
        c.submit(_sweep_rec(1066.0, 101), events.append)  # re-arms
        self.assertEqual(len(events), 1)
        c.submit(_sweep_rec(1073.0, 102), events.append)  # quiet
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]["event_id"], "COR-000002")
        # episode 2 = the 1006 driver + burst2 + the 1066 re-arm
        self.assertEqual(events[1]["first_ts"], 1006.0)
        self.assertEqual(events[1]["last_ts"], 1066.0)
        self.assertEqual(events[1]["n_decisions"], 62)
        self.assertEqual(events[1]["n_distinct_ports"], 61)

    def test_evidence_caps_samples_and_keys(self):
        c = SweepCorrelator()
        events = []
        for i in range(300):          # 300 distinct ports and keys
            c.submit(_sweep_rec(3000.0 + i * 0.0001, i + 1), events.append)
        c.submit(_sweep_rec(3010.0, 1), events.append)
        e = events[0]
        self.assertEqual(MAX_PORTS_SAMPLE, 64)
        self.assertEqual(len(e["sample_ports"]), 64)
        self.assertEqual(e["sample_ports"], [str(p) for p in range(1, 65)])
        self.assertEqual(MAX_KEYS_EVIDENCE, 256)
        self.assertEqual(len(e["decision_keys"]), 256)
        self.assertTrue(e["keys_truncated"])

    def test_webscan_and_slowloris_shapes_stay_silent(self):
        c = SweepCorrelator()
        events = []
        for i in range(660):          # WebScan shape: many flows, 3 ports
            c.submit(_sweep_rec(4000.0 + i * 0.09, (i % 3) + 1),
                     events.append)
        for i in range(200):          # Slowloris shape: 3 ports, slow
            c.submit(_sweep_rec(5000.0 + i * 4.5, (i % 3) + 1),
                     events.append)
        c.drain(events.append)
        self.assertEqual(events, [])

    def test_bad_ts_and_placeholder_ports_ignored(self):
        c = SweepCorrelator()
        events = []
        bad = _sweep_rec(9999.0, 80)
        bad["ts"] = "not-a-time"
        bad.pop("decision_wall_ts")
        c.submit(bad, events.append)          # skipped, no crash
        for i in range(49):                   # 49 valid distinct ports
            c.submit(_sweep_rec(6000.0 + i * 0.001, i + 1), events.append)
        for i in range(10):                   # placeholders never count
            rec = _sweep_rec(6000.1 + i * 0.001, 1)
            rec["attrs"]["dst_port"] = None
            c.submit(rec, events.append)
        c.submit(_sweep_rec(6010.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(events, [])          # 49 distinct < K_V: silent
        c.submit(_sweep_rec(6011.0, 50), events.append)   # 50th distinct
        c.submit(_sweep_rec(6020.0, 1), events.append)    # quiet
        self.assertEqual(len(events), 1)
        self.assertNotIn("None", events[0]["sample_ports"])
        self.assertEqual(events[0]["n_distinct_ports"], 50)

    def test_late_burst_after_watermark_jump_still_fires(self):
        # Measured S1 disorder (910 backward ts steps, median 147 s): a
        # burst arriving LATE in file order, older than any global
        # watermark, must still arm and emit its FULL evidence — the
        # window and triggers live in the KEY's own event time, never
        # in a global arrival-order watermark.
        c = SweepCorrelator()
        events = []
        c.submit(_sweep_rec(1200.0, 443, src="8.8.8.8"), events.append)
        for i in range(60):           # the burst, ts 1000, arrives late
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        self.assertEqual(events, [])  # armed, not yet emitted
        c.submit(_sweep_rec(1010.0, 1), events.append)   # quiet trigger
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["n_distinct_ports"], 60)
        self.assertEqual(e["n_decisions"], 60)
        self.assertEqual(e["first_ts"], 1000.0)
        self.assertEqual(e["last_ts"], 1000.0 + 59 * 0.001)

    def test_armed_key_emits_on_foreign_key_decision_midrun(self):
        # Live-mode liveness: an armed key must emit as soon as ANY
        # decision proves its quiet (or its period) in event time —
        # not only when its own key speaks again or at shutdown.
        c = SweepCorrelator()
        events = []
        for i in range(60):
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        self.assertEqual(events, [])
        c.submit(_sweep_rec(1010.0, 443, src="8.8.8.8"), events.append)
        self.assertEqual(len(events), 1)      # mid-run, no drain
        e = events[0]
        self.assertEqual(e["n_distinct_ports"], 60)
        self.assertEqual(e["n_decisions"], 60)

    def test_continuing_scan_is_not_emitted_before_its_quiet(self):
        # 2026-10-10 fix: the due-heap entry is computed at ARMING
        # (last_ts + QUIET_S); a scan that keeps going must NOT be
        # emitted when that stale due passes — quiet is proven only by
        # QUIET_S of event time after the key's CURRENT last_ts. Pre-fix
        # this emitted at 1014.8 with 75/200 ports and lost the rest.
        c = SweepCorrelator()
        events = []
        for i in range(200):          # 1 new port / 0.2 s, never quiet
            ts = 1000.0 + i * 0.2
            c.submit(_sweep_rec(ts, i + 1), events.append)
            c.submit(_sweep_rec(ts + 0.01, 443, src="8.8.8.8",
                                dst="10.0.0.7"), events.append)
        self.assertEqual(events, [])  # still scanning at 1039.8
        # foreign decision proving QUIET_S after the scan's last decision
        c.submit(_sweep_rec(1045.0, 443, src="8.8.8.8", dst="10.0.0.7"),
                 events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["n_distinct_ports"], 200)
        self.assertEqual(e["n_decisions"], 200)
        self.assertEqual(e["first_ts"], 1000.0)
        self.assertEqual(e["last_ts"], 1000.0 + 199 * 0.2)

    def test_continuing_scan_alone_drains_complete(self):
        # same shape with no foreign traffic: the scan's OWN decisions
        # must not pop its stale due entry either; drain emits it whole
        c = SweepCorrelator()
        events = []
        for i in range(200):
            c.submit(_sweep_rec(1000.0 + i * 0.2, i + 1), events.append)
        self.assertEqual(events, [])
        c.drain(events.append)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["n_distinct_ports"], 200)
        self.assertEqual(events[0]["n_decisions"], 200)

    def test_scan_longer_than_period_still_emits_at_period(self):
        # the period law is unchanged: a never-quiet scan emits once its
        # emission period (T_V from arming) expires, via the heap
        c = SweepCorrelator()
        events = []
        i = 0
        while not events and i < 2000:   # 1 port / 0.5 s; arms at 1024.5
            c.submit(_sweep_rec(1000.0 + i * 0.5, i + 1), events.append)
            i += 1
        self.assertEqual(len(events), 1)
        e = events[0]
        # emitted by the first decision at ts >= armed (1024.5) + 60
        self.assertEqual(1000.0 + (i - 1) * 0.5, 1084.5)
        self.assertEqual(e["first_ts"], 1000.0)
        self.assertGreaterEqual(e["n_distinct_ports"], 50)

    def test_future_stamped_stray_cannot_distort_episode_truth(self):
        # A same-key decision stamped in the future of the burst must
        # not erase the burst's span: first_ts/last_ts are the EPISODE
        # truth (min/max over its decisions), never arrival order, so
        # the join law always sees the real burst span. (The future
        # stray also blocks a quiet claim — known activity at 1200 —
        # so the episode emits at period/drain, not mid-run.)
        c = SweepCorrelator()
        events = []
        c.submit(_sweep_rec(1200.0, 443), events.append)   # future stray
        for i in range(60):
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        self.assertEqual(events, [])   # quiet not claimable: future activity
        c.drain(events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["first_ts"], 1000.0)
        self.assertEqual(e["last_ts"], 1200.0)
        self.assertEqual(e["n_distinct_ports"], 61)
        self.assertEqual(e["n_decisions"], 61)

    def test_unarmed_stale_accumulator_never_pollutes_a_burst(self):
        # An unarmed key's evidence pool must not grow forever: if its
        # span exceeds the window without ever crossing the threshold,
        # it resets, so a later burst arms into a FRESH episode
        # (measured S1 case: a 24-min-old pool swallowed the W7 burst
        # and pushed its keys past the 256-key evidence cap).
        c = SweepCorrelator()
        events = []
        c.submit(_sweep_rec(100.0, 443), events.append)   # lone early
        for i in range(60):           # burst 15 min later
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        c.submit(_sweep_rec(1010.0, 1), events.append)    # quiet trigger
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["first_ts"], 1000.0)   # burst only, no relic
        self.assertEqual(e["n_decisions"], 60)
        self.assertEqual(e["n_distinct_ports"], 60)

    def test_out_of_order_ts_is_deterministic(self):
        recs = [_sweep_rec(7000.0 + i * 0.001, i + 1) for i in range(60)]
        recs.append(_sweep_rec(7006.0, 1))
        shuffled = list(recs)
        random.Random(7).shuffle(shuffled)
        a, b = [], []
        c1, c2 = SweepCorrelator(), SweepCorrelator()
        for r in shuffled:
            c1.submit(r, a.append)
        for r in shuffled:
            c2.submit(r, b.append)
        c1.drain(a.append)
        c2.drain(b.append)
        self.assertEqual(a, b)        # same input order => byte-identical
        self.assertEqual(len(a), 1)


class SweepHorizontal(unittest.TestCase):
    def test_horizontal_fires_on_many_dst_ips_only(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):       # one src -> 60 distinct dst_ips, 1 port
            c.submit(_sweep_rec(100.0 + i * 0.001, 443,
                                dst="10.1.0.%d" % (i + 1)), events.append)
        self.assertEqual(events, [])
        c.submit(_sweep_rec(110.0, 443, src="10.0.0.9", dst="10.9.9.9"),
                 events.append)
        self.assertEqual([e["kind"] for e in events], ["sweep_horizontal"])
        e = events[0]
        self.assertIsNone(e["dst_ip"])
        self.assertIsNone(e["protocol"])
        self.assertEqual(e["n_distinct_ips"], 60)
        self.assertIsNone(e["n_distinct_ports"])
        self.assertEqual(e["sample_ports"],
                         ["10.1.0.%d" % (i + 1) for i in range(60)])
        self.assertEqual(e["verdict_mix"],
                         {"attack": 0, "normal": 60, "uncertain": 0})

    def test_vertical_and_horizontal_independent(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):       # 60 ports, ONE dst: vertical only
            c.submit(_sweep_rec(200.0 + i * 0.001, 100 + i), events.append)
        c.submit(_sweep_rec(210.0, 100), events.append)
        self.assertEqual([e["kind"] for e in events], ["sweep_vertical"])

    def test_horizontal_cooldown_episode(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):
            c.submit(_sweep_rec(300.0 + i * 0.001, 443,
                                dst="10.2.0.%d" % (i + 1)), events.append)
        c.submit(_sweep_rec(306.0, 443, src="10.0.0.9", dst="10.9.9.9"),
                 events.append)
        self.assertEqual(len(events), 1)
        for i in range(60):       # inside T_H cooldown: silent
            c.submit(_sweep_rec(310.0 + i * 0.001, 443,
                                dst="10.3.0.%d" % (i + 1)), events.append)
        c.submit(_sweep_rec(366.0, 443, src="10.0.0.9", dst="10.3.0.1"),
                 events.append)   # after cooldown: re-arms
        self.assertEqual(len(events), 1)
        c.submit(_sweep_rec(373.0, 443, src="10.0.0.9", dst="10.9.9.9"),
                 events.append)   # quiet
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]["kind"], "sweep_horizontal")


class AggregatorEnrich(unittest.TestCase):
    SCHEMA_KEYS = ["type", "incident_id", "group_key", "src_ip", "dst_ip",
                   "protocol", "signature", "first_seen", "last_seen",
                   "duration_s", "n_decisions", "n_flows_unique", "score",
                   "routes", "specialist_alarms", "dst_ports_seen",
                   "ports_truncated", "decision_keys", "keys_truncated",
                   "degraded", "close_reason", "runtime_version"]

    def _attack(self, ts, key):
        return {"type": "decision", "verdict": "attack", "ts": str(ts),
                "decision_wall_ts": 9000.0, "route": "confident_attack",
                "fused": 0.97, "degraded": False,
                "reason": "core_threshold", "key": key,
                "specialist_alarms": {},
                "attrs": {"src_ip": "10.0.0.1", "src_port": "40000",
                          "dst_ip": "10.0.0.2", "dst_port": "443",
                          "protocol": "tcp"}}

    def test_enrich_none_record_schema_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl")
            a.submit(self._attack(100.0, "A"))
            a.stop_flush()
            rec = json.loads(
                (Path(td) / "incidents.jsonl").read_text().splitlines()[0])
            self.assertEqual(sorted(rec.keys()), sorted(self.SCHEMA_KEYS))

    def test_enrich_dict_merged_additively(self):
        seen = []

        def enrich(inc):
            seen.append(inc)
            return {"correlation": {"background_suspect": False,
                                    "rule": None, "sweep_event_ids": []}}

        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl", enrich=enrich)
            a.submit(self._attack(100.0, "A"))
            a.stop_flush()
            rec = json.loads(
                (Path(td) / "incidents.jsonl").read_text().splitlines()[0])
            self.assertEqual(sorted(rec.keys()),
                             sorted(self.SCHEMA_KEYS + ["correlation"]))
            self.assertEqual(rec["correlation"],
                             {"background_suspect": False, "rule": None,
                              "sweep_event_ids": []})
            # enrich sees the FINAL record, before the line is written
            self.assertEqual(seen[0]["close_reason"], "end_of_run")
            self.assertIn("first_seen", seen[0])


def _incident(inc_id, gk, src="10.0.0.1", first=100.0, last=110.0):
    return {"incident_id": inc_id, "group_key": gk, "src_ip": src,
            "first_seen": first, "last_seen": last}


class BackgroundTagger(unittest.TestCase):
    GK = "10.0.0.1|10.0.0.2|core_threshold|tcp"

    def test_burst_repeat_fifth_incident_tags(self):
        with tempfile.TemporaryDirectory() as td:
            ch = CorrelationChannel(Path(td) / "correlation.jsonl")
            outs = [ch.enrich_incident(
                _incident("INC-%06d" % i, self.GK,
                          first=100.0 * i, last=100.0 * i))
                for i in range(1, 6)]
            self.assertFalse(outs[0]["correlation"]["background_suspect"])
            self.assertFalse(outs[3]["correlation"]["background_suspect"])
            self.assertTrue(outs[4]["correlation"]["background_suspect"])
            self.assertEqual(outs[4]["correlation"]["rule"],
                             "burst_repeat")
            tags = [json.loads(l) for l in
                    (Path(td) / "correlation.jsonl").read_text()
                    .splitlines()]
            self.assertEqual(len(tags), 1)
            self.assertEqual(tags[0]["type"], "background_tag")
            self.assertEqual(tags[0]["tag_id"], "TAG-000001")
            self.assertEqual(tags[0]["incident_id"], "INC-000005")
            self.assertEqual(tags[0]["group_key"], self.GK)
            self.assertEqual(tags[0]["rule"], "burst_repeat")
            self.assertEqual(tags[0]["ts"], 500.0)

    def test_four_incidents_in_window_no_tag(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(1, 5):
                out = ch.enrich_incident(
                    _incident("INC-%06d" % i, self.GK,
                              first=100.0 * i, last=100.0 * i))
                self.assertFalse(out["correlation"]["background_suspect"])
                self.assertIsNone(out["correlation"]["rule"])
            self.assertEqual(p.read_text(), "")

    def test_long_persistent_at_L_BG(self):
        with tempfile.TemporaryDirectory() as td:
            ch = CorrelationChannel(Path(td) / "correlation.jsonl")
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         first=0.0, last=0.0))
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               first=1800.0, last=1800.0))
            self.assertEqual(out["correlation"]["rule"],
                             "long_persistent")
            self.assertTrue(out["correlation"]["background_suspect"])

    def test_w4_w11_shape_never_tagged(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            o1 = ch.enrich_incident(_incident("INC-000001", self.GK,
                                              first=100.0, last=100.0))
            o2 = ch.enrich_incident(_incident("INC-000002", self.GK,
                                              first=300.0, last=300.0))
            self.assertFalse(o1["correlation"]["background_suspect"])
            self.assertFalse(o2["correlation"]["background_suspect"])
            self.assertEqual(o2["correlation"],
                             {"background_suspect": False, "rule": None,
                              "sweep_event_ids": []})
            self.assertEqual(p.read_text(), "")

    def test_sweep_event_ids_overlap_join(self):
        with tempfile.TemporaryDirectory() as td:
            ch = CorrelationChannel(Path(td) / "correlation.jsonl")
            for i in range(60):
                ch.submit(_sweep_rec(1000.0 + i * 0.001, i + 1,
                                     src="10.0.0.9"))
            ch.submit(_sweep_rec(1006.0, 80, src="10.0.0.9"))
            hit = ch.enrich_incident(_incident("INC-000001", "g",
                                               src="10.0.0.9",
                                               first=999.5, last=1001.0))
            self.assertEqual(hit["correlation"]["sweep_event_ids"],
                             ["COR-000001"])
            miss = ch.enrich_incident(_incident("INC-000002", "g",
                                                src="8.8.8.8",
                                                first=999.5, last=1001.0))
            self.assertEqual(miss["correlation"]["sweep_event_ids"], [])


class ChannelStopFlush(unittest.TestCase):
    def test_stop_flush_drains_idempotent_and_freezes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(60):       # armed, never quiet before stop
                ch.submit(_sweep_rec(1000.0 + i * 0.001, i + 1))
            s1 = ch.stop_flush()
            self.assertEqual(s1["sweep_events"], 1)
            self.assertEqual(s1["background_tags"], 0)
            self.assertEqual(s1["params"]["K_V"], 50)
            self.assertEqual(s1["params"]["QUIET_s"], 5.0)
            lines = [json.loads(l) for l in p.read_text().splitlines()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["type"], "sweep_event")
            s2 = ch.stop_flush()
            self.assertEqual(s1, s2)  # idempotent
            self.assertEqual(len(p.read_text().splitlines()), 1)
            ch.submit(_sweep_rec(1100.0, 81))    # after stop: ignored
            self.assertEqual(len(p.read_text().splitlines()), 1)

    def test_record_schemas_exact(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(60):
                ch.submit(_sweep_rec(1000.0 + i * 0.001, i + 1))
            ch.submit(_sweep_rec(1006.0, 1))
            lines = [json.loads(l) for l in p.read_text().splitlines()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(sorted(lines[0].keys()),
                             sorted(["type", "event_id", "kind", "src_ip",
                                     "dst_ip", "protocol", "first_ts",
                                     "last_ts", "n_distinct_ports",
                                     "n_distinct_ips", "sample_ports",
                                     "n_decisions", "verdict_mix",
                                     "decision_keys", "keys_truncated",
                                     "runtime_version"]))


class _StubScorer:
    """Duck-typed scorer for Pipeline integration (no frozen artifacts)."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}

    def score_row(self, x):
        fused = 0.0 if x[0] != x[0] else float(x[0])   # NaN-safe
        pred = fused >= 0.9
        return {"pcts": {}, "fused": fused, "fusion_pred": pred,
                "core_alert": pred,
                "spec_alarms": {"multimodz": fused >= 0.95},
                "route": "confident_attack" if pred else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


def _flow(ts, f1, src="10.0.0.1", dst="10.0.0.2", dport=443):
    return {"timestamp": ts, "src_ip": src, "src_port": 40000,
            "dst_ip": dst, "dst_port": dport, "protocol": "tcp", "f1": f1}


class PipelineCorrelation(unittest.TestCase):
    def test_every_decision_submitted_and_report_block(self):
        with tempfile.TemporaryDirectory() as td:
            from nids.runtime import AuditWorker, Pipeline
            p = Pipeline("replay", _StubScorer(), td)
            p.worker = AuditWorker(p.sink, td)
            p.worker.start()
            for i in range(60):     # normal sweep: verdict normal
                p.handle_flow(_flow(1000.0 + i * 0.001, 0.10,
                                    dport=10000 + i), "gc")
            p.handle_flow(_flow(1005.0, 0.95), "gc")    # attack
            p.handle_flow(_flow(1005.5, 0.95), "gc")    # attack
            # quiet driver: >= QUIET_S after the last sweep decision
            # (1005.5). Was 1008.0 (only 2.5 s) — it "passed" only via
            # the stale arming-time due, the 2026-10-10 bug.
            p.handle_flow(_flow(1011.0, 0.10), "gc")
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["correlation"]["sweep_events"], 1)
            self.assertEqual(rep["correlation"]["background_tags"], 0)
            self.assertEqual(rep["correlation"]["params"]["K_V"], 50)
            lines = [json.loads(l) for l in
                     (Path(td) / "correlation.jsonl").read_text()
                     .splitlines()]
            self.assertEqual(lines[0]["type"], "sweep_event")
            # the 1011 driver PROVES quiet and emits the episode BEFORE
            # joining it: evidence = 60 sweep + 2 attack decisions
            self.assertEqual(lines[0]["n_distinct_ports"], 61)
            self.assertEqual(lines[0]["n_decisions"], 62)
            self.assertEqual(lines[0]["first_ts"], 1000.0)
            self.assertEqual(lines[0]["last_ts"], 1005.5)
            incs = [json.loads(l) for l in
                    (Path(td) / "incidents.jsonl").read_text()
                    .splitlines()]
            self.assertEqual(len(incs), 1)   # closed end_of_run
            # the sweep event emitted MID-RUN (quiet proven at 1011), so
            # the incident — closed later — back-joins its id
            self.assertEqual(incs[0]["correlation"]["sweep_event_ids"],
                             ["COR-000001"])
            self.assertFalse(incs[0]["correlation"]["background_suspect"])
            dec = [json.loads(l) for l in
                   (Path(td) / "decisions.jsonl").read_text()
                   .splitlines()]
            self.assertEqual(len(dec), 63)   # raw log untouched
            self.assertEqual(rep["aggregation"]["incidents"], 1)

    def test_drain_emitted_sweep_event_joins_end_of_run_incident(self):
        """F2 (live validation 2026-09-20): a sweep key that emits only at
        drain (no post-burst decision ever proves quiet) must still join
        the incidents closed at end_of_run. The correlation channel must
        drain BEFORE the aggregator closes/enriches its incidents."""
        with tempfile.TemporaryDirectory() as td:
            from nids.runtime import AuditWorker, Pipeline
            p = Pipeline("replay", _StubScorer(), td)
            p.worker = AuditWorker(p.sink, td)
            p.worker.start()
            for i in range(60):     # sweep: verdict normal, no quiet driver
                p.handle_flow(_flow(1000.0 + i * 0.001, 0.10,
                                    dport=10000 + i), "gc")
            # attacks inside the quiet window: arming happens at 1000.049,
            # so the due deadline is 1005.049 — both attacks precede it and
            # NO decision ever proves quiescence -> drain-only emission
            p.handle_flow(_flow(1003.0, 0.95), "gc")    # attack (same key)
            p.handle_flow(_flow(1003.5, 0.95), "gc")    # attack (same key)
            # NOTE: no further decisions — quiescence is never proven and
            # the armed key emits only at drain (end_of_run semantics)
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["correlation"]["sweep_events"], 1)
            lines = [json.loads(l) for l in
                     (Path(td) / "correlation.jsonl").read_text()
                     .splitlines()]
            self.assertEqual(lines[0]["type"], "sweep_event")
            self.assertEqual(lines[0]["n_distinct_ports"], 61)
            self.assertEqual(lines[0]["n_decisions"], 62)
            self.assertEqual(lines[0]["last_ts"], 1003.5)
            incs = [json.loads(l) for l in
                    (Path(td) / "incidents.jsonl").read_text()
                    .splitlines()]
            self.assertEqual(len(incs), 1)   # closed end_of_run
            # F2: the drain-emitted event must be back-joined to the
            # incident (pre-fix this was [] — aggregator enriched first)
            self.assertEqual(incs[0]["correlation"]["sweep_event_ids"],
                             ["COR-000001"])


_WIN_KEYS = {"1.1.1.1:5-2.2.2.2:80-6", "9.9.9.9:7-8.8.8.8:9-17"}


def _win(wid, start, end, keys=None):
    return {"id": wid, "start": start, "end": end,
            "keys": _WIN_KEYS if keys is None else keys}


def _ev(first, last, keys):
    return {"type": "sweep_event", "src_ip": "1.1.1.1",
            "first_ts": first, "last_ts": last, "decision_keys": keys}


class JoinLaw(unittest.TestCase):
    W = _win("W1:PortScan", 100.0, 100.5)

    def test_both_orientations_match(self):
        fwd = _ev(100.0, 100.2, ["1.1.1.1|5|2.2.2.2|80|6|100.1"])
        rev = _ev(100.0, 100.2, ["2.2.2.2|80|1.1.1.1|5|6|100.1"])
        self.assertTrue(event_matches_window(fwd, self.W))
        self.assertTrue(event_matches_window(rev, self.W))

    def test_tol_edges(self):
        k = ["1.1.1.1|5|2.2.2.2|80|6|100.1"]
        self.assertTrue(event_matches_window(
            _ev(99.0, 99.95, k), self.W))       # last == start - tol
        self.assertTrue(event_matches_window(
            _ev(99.0, 99.949, k), self.W))      # within floored second
        self.assertFalse(event_matches_window(
            _ev(98.0, 98.4, k), self.W))        # > 1 s before the window
        self.assertTrue(event_matches_window(
            _ev(100.55, 101.0, k), self.W))     # first == end + tol
        self.assertFalse(event_matches_window(
            _ev(100.551, 101.0, k), self.W))    # just outside

    def test_key_mismatch_and_malformed_keys(self):
        self.assertFalse(event_matches_window(
            _ev(100.0, 100.2, ["1.1.1.1|5|3.3.3.3|80|6|100.1"]), self.W))
        self.assertFalse(event_matches_window(
            _ev(100.0, 100.2, ["garbage", "a|b"]), self.W))


class JoinLawAmendment(unittest.TestCase):
    """Owner-approved amendment 2026-09-24 (spec section 9): the event
    span is floored to whole seconds by the decision-key timestamp, so
    the time prong compares at second resolution; and replayed sweeps
    re-randomize ephemeral source ports, so the key prong falls back to
    the stable (src_ip, dst_ip, proto) triple when exact keys miss.
    Measured failure driving this: evaluation_report.json S1 had 2/2
    sweep events fired with sweep_recall 0.0."""

    # the measured S1 shape: sub-second window, pinned capture keys
    W = _win("W1:PortScan", 100.7211607, 100.786166,
             {"10.0.0.9:1-10.0.0.5:36684-6"})

    def test_floored_event_joins_subsecond_window(self):
        ev = _ev(100.0, 100.0,
                 ["10.0.0.9|80|10.0.0.5|46600|6|2026-09-14 22:10:48"])
        self.assertTrue(event_matches_window(ev, self.W))

    def test_replayed_ephemeral_ports_join_via_triple(self):
        # exact key law cannot match: neither 46600 nor 80-pairing is
        # pinned in the window keys; the stable triple does
        ev = _ev(100.7, 100.8,
                 ["10.0.0.9|80|10.0.0.5|46600|6|2026-09-14 22:10:48"])
        self.assertTrue(event_matches_window(ev, self.W))

    def test_triple_mismatch_still_rejects(self):
        ev = _ev(100.7, 100.8,
                 ["10.0.0.9|80|10.0.0.7|46600|6|2026-09-14 22:10:48"])
        self.assertFalse(event_matches_window(ev, self.W))
        ev6 = _ev(100.7, 100.8,
                  ["10.0.0.9|80|10.0.0.5|46600|17|2026-09-14 22:10:48"])
        self.assertFalse(event_matches_window(ev6, self.W))

    def test_second_before_window_still_rejects(self):
        ev = _ev(98.0, 98.9,
                 ["10.0.0.9|80|10.0.0.5|46600|6|2026-09-14 22:10:48"])
        self.assertFalse(event_matches_window(ev, self.W))

    def test_ipv6_and_malformed_window_keys_skipped_not_crash(self):
        # a window key whose endpoints carry extra colons (IPv6, or a
        # malformed triple) must be skipped, never raise ValueError out
        # of the triple parser and abort the whole evaluation
        ev = _ev(100.7, 100.8,
                 ["10.0.0.9|80|10.0.0.5|46600|6|2026-09-14 22:10:48"])
        w_v6 = _win("W1:PortScan", 100.7211607, 100.786166,
                    {"fe80::9:1-fe80::5:36684-6", "a:b:c-d:e-6"})
        self.assertFalse(event_matches_window(ev, w_v6))  # no crash
        # an IPv6 triple that DOES match still joins (IP kept whole)
        ev6 = _ev(100.7, 100.8,
                  ["fe80::9|80|fe80::5|46600|6|2026-09-14 22:10:48"])
        self.assertTrue(event_matches_window(ev6, w_v6))


class AmendedCorrelationMetrics(unittest.TestCase):
    def test_floored_replayed_sweep_scores_recall_and_precision_1(self):
        windows = [_win("W1:PortScan", 100.7211607, 100.786166,
                        {"10.0.0.9:1-10.0.0.5:36684-6"}),
                   _win("W2:WebScan", 200.0, 200.5,
                        {"3.3.3.3:5-4.4.4.4:80-6"})]
        events = [_ev(100.0, 100.0,
                      ["10.0.0.9|80|10.0.0.5|46600|6|2026-09-14 22:10:48"])]
        m = calculate_correlation_metrics(events, [], windows, [])
        self.assertEqual(m["sweep_class_windows"], 1)
        self.assertEqual(m["sweep_events"], 1)
        self.assertEqual(m["sweep_recall"], 1.0)
        self.assertEqual(m["sweep_event_precision"], 1.0)


class CorrelationMetrics(unittest.TestCase):
    def test_portscan_only_and_tagged_split(self):
        windows = [_win("W1:PortScan", 100.0, 100.5),
                   _win("W2:WebScan", 200.0, 200.5,
                        {"3.3.3.3:5-4.4.4.4:80-6"})]
        events = [_ev(100.0, 100.2, ["1.1.1.1|5|2.2.2.2|80|6|100.1"]),
                  _ev(200.0, 200.2, ["3.3.3.3|5|4.4.4.4|80|6|200.1"]),
                  _ev(300.0, 300.2, ["5.5.5.5|5|6.6.6.6|80|6|300.1"])]
        inc_hit = {"incident_id": "INC-000001", "group_key": "g",
                   "correlation": {"background_suspect": True}}
        inc_miss = {"incident_id": "INC-000002", "group_key": "h",
                    "correlation": {"background_suspect": True}}
        inc_clean = {"incident_id": "INC-000003", "group_key": "i",
                     "correlation": {"background_suspect": False}}
        m = calculate_correlation_metrics(
            events, [inc_hit, inc_miss, inc_clean], windows,
            ["INC-000001"])
        self.assertEqual(m["sweep_class_windows"], 1)   # WebScan excluded
        self.assertEqual(m["sweep_events"], 3)
        self.assertEqual(m["sweep_recall"], 1.0)
        self.assertEqual(m["sweep_event_precision"],
                         round(1 / 3, 6))   # WebScan-only hit not counted
        self.assertEqual(m["tagged_incidents"], 2)
        self.assertEqual(m["tagged_matched"], 1)
        self.assertEqual(m["tagged_unmatched"], 1)
        self.assertEqual(m["tag_precision"], 0.5)

    def test_null_rules(self):
        windows = [_win("W1:PortScan", 100.0, 100.5)]
        m = calculate_correlation_metrics([], [], windows, [])
        self.assertEqual(m["sweep_events"], 0)
        self.assertEqual(m["sweep_recall"], 0.0)
        self.assertIsNone(m["sweep_event_precision"])   # zero events
        self.assertEqual(m["tagged_incidents"], 0)
        self.assertIsNone(m["tag_precision"])           # zero tagged
        m2 = calculate_correlation_metrics([], [], [], [])
        self.assertEqual(m2["sweep_class_windows"], 0)
        self.assertIsNone(m2["sweep_recall"])           # zero sweep windows


class RegressionLaw(unittest.TestCase):
    def test_clean_when_equal(self):
        m = {k: 1.0 for k in STEP2_SCALARS}
        self.assertEqual(check_regression(m, m), {})

    def test_drift_reports_pinned_and_got(self):
        base = {k: 1.0 for k in STEP2_SCALARS}
        got = dict(base)
        got["recall_decisions"] = 0.9
        self.assertEqual(check_regression(got, base),
                         {"recall_decisions": {"pinned": 1.0,
                                               "got": 0.9}})

    def test_absent_metric_fails_loudly(self):
        base = {k: 1.0 for k in STEP2_SCALARS}
        self.assertEqual(check_regression({}, base),
                         {k: {"pinned": 1.0, "got": "<absent>"}
                          for k in STEP2_SCALARS})


class EvaluateRunSections(unittest.TestCase):
    SC = {"scenario": "T",
          "shifted_windows": [{"class": "PortScan",
                               "start": 100.0, "end": 100.5,
                               "keys": ["1.1.1.1:5-2.2.2.2:80-6"]}]}

    def _run_dir(self, td, correlation_line=None):
        rd = Path(td)
        (rd / "decisions.jsonl").write_text("")
        (rd / "incidents.jsonl").write_text("")
        (rd / "live_report.json").write_text("{}")
        if correlation_line is not None:
            (rd / "correlation.jsonl").write_text(
                json.dumps(correlation_line) + "\n")
        return rd

    def test_missing_correlation_jsonl_null_section(self):
        with tempfile.TemporaryDirectory() as td:
            rep = evaluate_run(self._run_dir(td), self.SC)
            self.assertIsNone(rep["correlation"])
            self.assertTrue(any("correlation.jsonl absent" in n
                                for n in rep["notes"]))
            self.assertNotIn("regression_drift", rep)

    def test_correlation_section_present(self):
        event = {"type": "sweep_event", "event_id": "COR-000001",
                 "kind": "sweep_vertical", "src_ip": "1.1.1.1",
                 "dst_ip": "2.2.2.2", "protocol": "6",
                 "first_ts": 100.0, "last_ts": 100.2,
                 "n_distinct_ports": 50, "n_distinct_ips": None,
                 "sample_ports": [], "n_decisions": 50,
                 "verdict_mix": {"attack": 0, "normal": 50,
                                 "uncertain": 0},
                 "decision_keys": ["1.1.1.1|5|2.2.2.2|80|6|100.1"],
                 "keys_truncated": False, "runtime_version": "V1.9"}
        with tempfile.TemporaryDirectory() as td:
            rep = evaluate_run(self._run_dir(td, event), self.SC)
            c = rep["correlation"]
            self.assertEqual(c["sweep_events"], 1)
            self.assertEqual(c["sweep_class_windows"], 1)
            self.assertEqual(c["sweep_recall"], 1.0)
            self.assertEqual(c["sweep_event_precision"], 1.0)
            self.assertEqual(c["tagged_incidents"], 0)
            self.assertIsNone(c["tag_precision"])

    def test_regression_fails_the_scenario_and_the_cli(self):
        # spec section 9: drift "fails the run loudly" — the scenario
        # report carries regression_failed and the evaluation command's
        # exit path must see it (a regressed detector cannot exit 0).
        full = {"windows_total": 1, "incidents_total": 0,
                "attack_verdict_decisions_total": 0,
                "recall_decisions": 0.0, "recall_incidents": 0.0,
                "recall_preservation": None, "incident_precision": None,
                "incident_f1": None, "reduction_ratio": None,
                "false_aggregation_count": 0,
                "false_aggregation_rate": None,
                "unmatched_incidents_count": 0, "matched_incidents": 0,
                "avg_time_to_first_alert_s": None}
        with tempfile.TemporaryDirectory() as td:
            rd = self._run_dir(td)
            clean = evaluate_run(rd, self.SC, baseline=dict(full))
            self.assertNotIn("regression_failed", clean)
            drifted = evaluate_run(rd, self.SC,
                                   baseline=dict(full, windows_total=999))
            self.assertTrue(drifted["regression_failed"])

            import nids.evaluation as ev_mod
            from nids.runtime import run_replay as _unused  # noqa: F401
            orig_verify = ev_mod.verify_scenario_fixtures

            def fake_replay(pcaps, run_dir, scorer, teacher=None):
                run_dir = Path(run_dir)
                run_dir.mkdir(parents=True, exist_ok=True)
                (run_dir / "decisions.jsonl").write_text("")
                (run_dir / "incidents.jsonl").write_text("")
                (run_dir / "live_report.json").write_text("{}")

            ev_mod.verify_scenario_fixtures = lambda *a, **k: (True, "")
            sdir = Path(td) / "fx" / "scenarios" / "SX"
            sdir.mkdir(parents=True)
            (sdir / "scenario.json").write_text(json.dumps(self.SC))
            (sdir / "mixed.pcap").write_bytes(b"")
            import nids.runtime as rt_mod
            orig_replay = rt_mod.run_replay
            orig_base = ev_mod.PINNED_STEP2_BASELINES
            rt_mod.run_replay = fake_replay
            ev_mod.PINNED_STEP2_BASELINES = {
                "SX": dict(full, windows_total=999)}
            try:
                merged = ev_mod.run_evaluation(
                    Path(td) / "fx", ["SX"], Path(td) / "out",
                    scorer=_StubScorer())
            finally:
                ev_mod.verify_scenario_fixtures = orig_verify
                rt_mod.run_replay = orig_replay
                ev_mod.PINNED_STEP2_BASELINES = orig_base
            self.assertTrue(merged["regression_failed"])
            self.assertTrue(
                merged["scenarios"]["SX"]["regression_failed"])
            # the CLI's exit law reads exactly these flags
            self.assertFalse(merged["all_fixtures_verified"] is False)

    def test_regression_block_via_baseline(self):
        # Step 2 null rules for this synthetic run: 1 window, 0 attacks
        # => recall 0.0 (0 hits / 1 window), preservation None (no
        # recall_decisions), rate None (0 matched incidents -> 0/0).
        full = {"windows_total": 1, "incidents_total": 0,
                "attack_verdict_decisions_total": 0,
                "recall_decisions": 0.0, "recall_incidents": 0.0,
                "recall_preservation": None, "incident_precision": None,
                "incident_f1": None, "reduction_ratio": None,
                "false_aggregation_count": 0,
                "false_aggregation_rate": None,
                "unmatched_incidents_count": 0, "matched_incidents": 0,
                "avg_time_to_first_alert_s": None}
        with tempfile.TemporaryDirectory() as td:
            rd = self._run_dir(td)
            rep = evaluate_run(rd, self.SC, baseline=full)
            self.assertEqual(rep["regression_drift"], {})
            rep2 = evaluate_run(rd, self.SC,
                                baseline=dict(full, windows_total=999))
            self.assertEqual(rep2["regression_drift"],
                             {"windows_total": {"pinned": 999, "got": 1}})


if __name__ == "__main__":
    unittest.main(verbosity=2)
