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
        c.submit(_sweep_rec(1010.0, 80, src="9.9.9.9"), events.append)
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
        c.submit(_sweep_rec(2061.0, 1), events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["n_decisions"], 61)
        self.assertEqual(e["first_ts"], 2000.0)
        self.assertEqual(e["last_ts"], 2061.0)
        # Window truth at emission: the original burst was pruned
        # (2061 - 60 < 2000.059); only the repeated port remains.
        self.assertEqual(e["n_distinct_ports"], 1)

    def test_cooldown_episode_new_event_after_window(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):           # episode 1
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        c.submit(_sweep_rec(1006.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual([e["event_id"] for e in events], ["COR-000001"])
        # Second burst INSIDE the cooldown window (emit watermark 1006.0
        # + T_V 60 => silent until ts >= 1066): arms nothing.
        for i in range(60):
            c.submit(_sweep_rec(1010.0 + i * 0.001, 101 + i), events.append)
        c.submit(_sweep_rec(1066.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        # A decision on the key after cooldown re-arms the accumulator
        # (burst-2 ports are still inside the 60 s window at 1067).
        c.submit(_sweep_rec(1067.0, 101), events.append)
        c.submit(_sweep_rec(1073.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]["event_id"], "COR-000002")
        self.assertEqual(events[1]["first_ts"], 1010.0)
        self.assertEqual(events[1]["last_ts"], 1067.0)
        self.assertEqual(events[1]["n_distinct_ports"], 60)

    def test_evidence_caps_samples_and_keys(self):
        c = SweepCorrelator()
        events = []
        for i in range(300):          # 300 distinct ports and keys
            c.submit(_sweep_rec(3000.0 + i * 0.0001, i + 1), events.append)
        c.submit(_sweep_rec(3010.0, 80, src="9.9.9.9"), events.append)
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
        c.submit(_sweep_rec(6020.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        self.assertNotIn("None", events[0]["sample_ports"])
        self.assertEqual(events[0]["n_distinct_ports"], 50)

    def test_out_of_order_ts_is_deterministic(self):
        recs = [_sweep_rec(7000.0 + i * 0.001, i + 1) for i in range(60)]
        recs.append(_sweep_rec(7006.0, 80, src="9.9.9.9"))
        shuffled = list(recs)
        random.Random(7).shuffle(shuffled)
        a, b = [], []
        c1, c2 = SweepCorrelator(), SweepCorrelator()
        for r in shuffled:
            c1.submit(r, a.append)
        for r in shuffled:
            c2.submit(r, b.append)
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
        c.submit(_sweep_rec(110.0, 443, src="9.9.9.9"), events.append)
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
        c.submit(_sweep_rec(210.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual([e["kind"] for e in events], ["sweep_vertical"])

    def test_horizontal_cooldown_episode(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):
            c.submit(_sweep_rec(300.0 + i * 0.001, 443,
                                dst="10.2.0.%d" % (i + 1)), events.append)
        c.submit(_sweep_rec(306.0, 443, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        for i in range(60):       # inside T_H cooldown: silent
            c.submit(_sweep_rec(310.0 + i * 0.001, 443,
                                dst="10.3.0.%d" % (i + 1)), events.append)
        c.submit(_sweep_rec(366.0, 443, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        c.submit(_sweep_rec(367.0, 443, dst="10.3.0.1"),
                 events.append)   # after cooldown: re-arms
        c.submit(_sweep_rec(373.0, 443, src="9.9.9.9"), events.append)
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
            ch.submit(_sweep_rec(1006.0, 80, src="9.9.9.9"))  # quiet emit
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
            ch.submit(_sweep_rec(1006.0, 80, src="9.9.9.9"))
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
            p.handle_flow(_flow(1008.0, 0.10), "gc")    # quiet driver
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["correlation"]["sweep_events"], 1)
            self.assertEqual(rep["correlation"]["background_tags"], 0)
            self.assertEqual(rep["correlation"]["params"]["K_V"], 50)
            lines = [json.loads(l) for l in
                     (Path(td) / "correlation.jsonl").read_text()
                     .splitlines()]
            self.assertEqual(lines[0]["type"], "sweep_event")
            # end-of-run drain: evidence spans every decision on the key
            # (60 sweep + 2 attacks + the same-key quiet driver)
            self.assertEqual(lines[0]["n_distinct_ports"], 61)
            self.assertEqual(lines[0]["n_decisions"], 63)
            self.assertEqual(lines[0]["first_ts"], 1000.0)
            self.assertEqual(lines[0]["last_ts"], 1008.0)
            incs = [json.loads(l) for l in
                    (Path(td) / "incidents.jsonl").read_text()
                    .splitlines()]
            self.assertEqual(len(incs), 1)   # closed end_of_run
            # end_of_run incident closes happen BEFORE the channel drain
            # (run_common_tail order is pinned): no event ids yet.
            self.assertEqual(incs[0]["correlation"]["sweep_event_ids"], [])
            self.assertFalse(incs[0]["correlation"]["background_suspect"])
            dec = [json.loads(l) for l in
                   (Path(td) / "decisions.jsonl").read_text()
                   .splitlines()]
            self.assertEqual(len(dec), 63)   # raw log untouched
            self.assertEqual(rep["aggregation"]["incidents"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
