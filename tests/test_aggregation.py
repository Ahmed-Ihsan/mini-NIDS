#!/usr/bin/env python3
"""V1.9 aggregation tests — AlertAggregator unit + Pipeline integration.

Run:  python3 tests/test_aggregation.py -v   (stdlib unittest; no new deps)
The aggregator is EVENT-TIME: no test sleeps for window logic. Wall-clock
is never a source of truth (spec 2026-09-19 §6–§7).
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.aggregation import (AlertAggregator,  # noqa: E402
                              canonical_token, group_key_for, parse_ts,
                              _p95)


def _rec(ts, src="10.0.0.1", dst="10.0.0.2", dport="443", proto="tcp",
         reason="core_threshold", fused=0.97, key=None,
         route="confident_attack", specs=None, degraded=False,
         verdict="attack"):
    return {
        "type": "decision", "verdict": verdict,
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": route, "fused": fused, "degraded": degraded,
        "reason": reason, "key": key if key is not None else f"k{ts}",
        "specialist_alarms": specs or {},
        "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
    }


def _agg(td, **kw):
    kw.setdefault("gap_s", 60.0)
    kw.setdefault("max_lifetime_s", 900.0)
    a = AlertAggregator(Path(td) / "incidents.jsonl", **kw)
    return a


def _incidents(td):
    p = Path(td) / "incidents.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


class GroupKey(unittest.TestCase):
    def test_canonicalization_merges_case_and_space_variants(self):
        a = {"attrs": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
             "reason": "Core_Threshold ", "protocol": "TCP"}
        b = {"attrs": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
             "reason": "core_threshold", "protocol": "tcp"}
        self.assertEqual(group_key_for(a), group_key_for(b))

    def test_reason_change_splits_identity(self):
        a = {"attrs": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
             "reason": "core_threshold", "protocol": "tcp"}
        b = dict(a, reason="specialist_multimodz")
        self.assertNotEqual(group_key_for(a), group_key_for(b))

    def test_score_and_route_never_in_identity(self):
        self.assertEqual(canonical_token("  TCP "), "tcp")
        r = _rec(1.0, fused=0.55, route="confident_normal")
        self.assertNotIn(str(r["fused"]), group_key_for(r))
        self.assertNotIn(r["route"], group_key_for(r))


class ParseTs(unittest.TestCase):
    def test_float_string(self):
        self.assertEqual(parse_ts("1700000000.5"), 1700000000.5)

    def test_iso_fallback(self):
        self.assertIsInstance(parse_ts("2026-09-19T00:00:00+00:00"), float)

    def test_garbage_returns_fallback(self):
        self.assertIsNone(parse_ts("not-a-ts"))
        self.assertEqual(parse_ts("not-a-ts", 7.0), 7.0)
        self.assertIsNone(parse_ts(None))


class Lifecycle(unittest.TestCase):
    def test_attack_only(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, verdict="normal"))
            a.submit(_rec(101.0, verdict="normal"))
            s = a.stop_flush()
            self.assertEqual(s["raw_attack_decisions"], 0)
            self.assertEqual(s["incidents"], 0)
            self.assertEqual(_incidents(td), [])

    def test_gap_close_then_reopen_new_episode(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0)
            a.submit(_rec(100.0, key="A"))
            a.submit(_rec(130.0, key="B"))
            s = a.summary()
            self.assertEqual(s["incidents"], 0)          # still open
            a.submit(_rec(191.0, key="C"))               # 191-130 >= 60
            incs = _incidents(td)
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["close_reason"], "inactivity")
            self.assertEqual(incs[0]["n_decisions"], 2)
            self.assertEqual(incs[0]["incident_id"], "INC-000001")
            a.submit(_rec(200.0, key="C"))               # same episode
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 2)
            incs = _incidents(td)
            self.assertEqual([i["close_reason"] for i in incs],
                             ["inactivity", "end_of_run"])
            self.assertEqual(incs[1]["incident_id"], "INC-000002")
            self.assertEqual(incs[1]["n_decisions"], 2)

    def test_max_lifetime_cap_closes_and_reopens(self):
        # The cap applies to CONTINUOUS traffic: events must chain with
        # steps < gap (59s) so no inactivity close can fire first. At
        # i=16 (ts=1944): ts-first_seen=944 >= 900 -> max_lifetime close;
        # the arriving event opens the new episode.
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0, max_lifetime_s=900.0)
            for i in range(17):
                a.submit(_rec(1000.0 + 59.0 * i, key=f"k{i}"))
            a.submit(_rec(1994.0, key="late"))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 2)
            incs = _incidents(td)
            self.assertEqual(incs[0]["close_reason"], "max_lifetime")
            self.assertEqual(incs[0]["n_decisions"], 16)
            self.assertEqual(incs[1]["close_reason"], "end_of_run")
            self.assertEqual(incs[1]["n_decisions"], 2)

    def test_sweep_closes_quiet_group_via_watermark(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0)
            a.submit(_rec(100.0, src="9.9.9.9", key="quiet-1"))
            a.submit(_rec(150.0, src="9.9.9.9", key="quiet-2"))
            # busy group keeps watermark advancing; at 220 the quiet
            # group's silence is 220-150=70 >= gap -> closed inactivity
            for t in (170.0, 220.0):
                a.submit(_rec(t, src="8.8.8.8", key=f"busy{t}"))
            s = a.summary()
            self.assertEqual(s["incidents"], 1)      # quiet group closed
            self.assertEqual(s["open_at_end"], 1)    # busy still open
            a.stop_flush()

    def test_replay_event_time_determinism(self):
        # Two clusters hours apart MUST be two incidents even though a
        # replay compresses wall-clock to seconds (spec §6).
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0)
            for t in (1000.0, 1010.0):
                a.submit(_rec(t, key=f"x{t}"))
            for t in (50000.0, 50010.0):
                a.submit(_rec(t, key=f"y{t}"))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 2)
            incs = _incidents(td)
            self.assertEqual(incs[0]["close_reason"], "inactivity")
            self.assertEqual(incs[1]["close_reason"], "end_of_run")


class Evidence(unittest.TestCase):
    def test_p95_nearest_rank(self):
        self.assertIsNone(_p95([]))
        self.assertEqual(_p95([0.5]), 0.5)
        vals = sorted([0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.16,
                       0.17, 0.18, 0.19])
        self.assertEqual(_p95(vals), 0.19)   # ceil(0.95*10)-1 = idx 9

    def test_score_stats_in_record(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            for i, v in enumerate([0.90, 0.92, 0.94, 0.96, 0.98]):
                a.submit(_rec(100.0 + i, key=f"k{i}", fused=v))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 1)
            sc = _incidents(td)[0]["score"]
            self.assertEqual(sc["max"], 0.98)
            self.assertAlmostEqual(sc["mean"], 0.94, places=6)
            self.assertEqual(sc["p95"], 0.98)

    def test_key_cap_and_unique_flows(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            n = 257
            for i in range(n):
                # same 0.01-step ts keeps all events in ONE episode
                a.submit(_rec(100.0 + i * 0.01, key=f"flow-{i}"))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 1)
            inc = _incidents(td)[0]
            self.assertEqual(inc["n_decisions"], n)        # full stream
            self.assertEqual(inc["n_flows_unique"], n)     # full stream
            self.assertEqual(len(inc["decision_keys"]), 256)
            self.assertTrue(inc["keys_truncated"])

    def test_port_cap_and_sorting(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            for i in range(65):
                a.submit(_rec(100.0 + i * 0.01, dport=str(1000 + i),
                              key=f"k{i}"))
            a.stop_flush()
            inc = _incidents(td)[0]
            ports = inc["dst_ports_seen"]
            self.assertEqual(len(ports), 64)
            self.assertTrue(inc["ports_truncated"])
            self.assertEqual(ports[0], "1000")

    def test_routes_specialists_degraded_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, key="a", specs={"multimodz": True}))
            a.submit(_rec(105.0, key="b", route="confident_attack",
                          specs={"multimodz": True}, degraded=True))
            a.stop_flush()
            inc = _incidents(td)[0]
            self.assertEqual(inc["routes"],
                             {"confident_attack": 2})
            self.assertEqual(inc["specialist_alarms"], {"multimodz": 2})
            self.assertTrue(inc["degraded"])


class Shutdown(unittest.TestCase):
    def test_stop_flush_idempotent_and_blocks_late_submits(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, key="A"))
            s1 = a.stop_flush()
            self.assertEqual(s1["incidents"], 1)
            self.assertEqual(s1["open_at_end"], 0)
            s2 = a.stop_flush()
            self.assertEqual(s2["incidents"], 1)
            self.assertEqual(_incidents(td)[-1]["close_reason"],
                             "end_of_run")
            a.submit(_rec(200.0, key="B"))          # ignored after stop
            self.assertEqual(a.summary()["incidents"], 1)

    def test_summary_block_shape(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, key="A"))
            a.submit(_rec(130.0, key="B"))
            a.submit(_rec(191.0, key="C"))          # new episode
            s = a.stop_flush()
            self.assertEqual(s["raw_attack_decisions"], 3)
            self.assertEqual(s["incidents"], 2)
            self.assertEqual(s["open_at_end"], 0)
            self.assertEqual(s["gap_s"], 60.0)
            self.assertEqual(s["max_lifetime_s"], 900.0)
            self.assertEqual(s["by_signature"], {"core_threshold": 2})
            self.assertAlmostEqual(s["reduction_ratio"],
                                   round(1 - 2 / 3, 6), places=6)
            self.assertEqual(sorted(_incidents(td)[0].keys()),
                             sorted(["type", "incident_id", "group_key",
                                     "src_ip", "dst_ip", "protocol",
                                     "signature", "first_seen", "last_seen",
                                     "duration_s", "n_decisions",
                                     "n_flows_unique", "score", "routes",
                                     "specialist_alarms", "dst_ports_seen",
                                     "ports_truncated", "decision_keys",
                                     "keys_truncated", "degraded",
                                     "close_reason", "runtime_version"]))

    def test_runtime_version_injected(self):
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl",
                                runtime_version="V1.9-test")
            a.submit(_rec(100.0, key="A"))
            a.stop_flush()
            self.assertEqual(_incidents(td)[0]["runtime_version"],
                             "V1.9-test")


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


class PipelineIntegration(unittest.TestCase):
    def test_attacks_aggregated_normals_not_raw_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            from nids.runtime import AuditWorker, Pipeline
            p = Pipeline("replay", _StubScorer(), td)
            p.worker = AuditWorker(p.sink, td)
            p.worker.start()
            for ts, f1 in [(1000.0, 0.95), (1005.0, 0.97),
                           (2000.0, 0.10), (2010.0, 0.96)]:
                p.handle_flow(_flow(ts, f1), "gc")
            rep = p.run_common_tail({"packets": 0})
            agg = rep["aggregation"]
            self.assertEqual(agg["raw_attack_decisions"], 3)
            self.assertEqual(agg["incidents"], 2)      # gap 1005 -> 2010
            self.assertAlmostEqual(agg["reduction_ratio"],
                                   round(1 - 2 / 3, 6), places=6)
            self.assertEqual(agg["gap_s"], 60.0)
            incs = _incidents(td)
            self.assertEqual(len(incs), 2)
            self.assertEqual(incs[0]["dst_ports_seen"], ["443"])
            # raw decision log untouched: 4 decisions incl. the normal one
            dec = [json.loads(l) for l in
                   (Path(td) / "decisions.jsonl").read_text().splitlines()]
            self.assertEqual(len(dec), 4)
            self.assertTrue(all(d["type"] == "decision" for d in dec))


if __name__ == "__main__":
    unittest.main(verbosity=2)
