#!/usr/bin/env python3
"""V1.9 evaluation tests — pure metric functions + orchestration.

Run:  python3 tests/test_evaluation.py -v   (stdlib unittest; no new deps)
Spec: docs/superpowers/specs/2026-09-19-aggregation-evaluation-design.md
Spec example values are illustrative ONLY; assertions below are computed
from the pinned definitions (spec §7).
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.evaluation import (calculate_metrics, get_bidirectional_key,  # noqa: E402
                             is_decision_in_incident, is_decision_in_window,
                             load_windows, sha256_of, verify_sha)


def _dec(ts, src="10.0.0.1", sport="40000", dst="10.0.0.2", dport="80",
         proto="6", verdict="attack", reason="core_threshold", key="k"):
    return {"verdict": verdict, "ts": str(ts), "reason": reason, "key": key,
            "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                      "dst_port": dport, "protocol": proto}}


def _win(i, start, end, keys, cls="TestAttack"):
    return {"id": f"W{i}:{cls}", "start": float(start), "end": float(end),
            "keys": set(keys)}


def _inc(inc_id="INC-000001", gk="10.0.0.1|10.0.0.2|core_threshold|6",
         first=100.0, last=110.0):
    return {"incident_id": inc_id, "group_key": gk,
            "first_seen": first, "last_seen": last}


class VerifySha(unittest.TestCase):
    def test_match_and_drift_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f.bin"
            p.write_bytes(b"attack-window-packets")
            good = sha256_of(p)
            self.assertTrue(verify_sha(p, good))
            self.assertFalse(verify_sha(p, "0" * 64))          # drift
            self.assertFalse(verify_sha(Path(td) / "nope", good))  # missing


class BidirectionalKey(unittest.TestCase):
    def test_both_orientations_in_window_format(self):
        k1, k2 = get_bidirectional_key(_dec(100.0))
        self.assertEqual(k1, "10.0.0.1:40000-10.0.0.2:80-6")
        self.assertEqual(k2, "10.0.0.2:80-10.0.0.1:40000-6")


class InWindow(unittest.TestCase):
    def test_time_and_key_both_required(self):
        w = _win(1, 90.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        self.assertTrue(is_decision_in_window(_dec(100.0), w))
        self.assertFalse(is_decision_in_window(_dec(111.0), w))    # time out
        self.assertFalse(is_decision_in_window(
            _dec(100.0, dport="443"), w))                          # key out

    def test_reverse_orientation_matches(self):
        w = _win(1, 90.0, 110.0, ["10.0.0.2:80-10.0.0.1:40000-6"])
        self.assertTrue(is_decision_in_window(_dec(100.0), w))

    def test_tol_boundaries_inclusive(self):
        w = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        self.assertTrue(is_decision_in_window(_dec(99.95), w))     # start-tol
        self.assertTrue(is_decision_in_window(_dec(110.05), w))    # end+tol
        self.assertFalse(is_decision_in_window(_dec(110.06), w))
        self.assertFalse(is_decision_in_window(_dec(99.94), w))


class InIncident(unittest.TestCase):
    def test_group_key_and_inclusive_time(self):
        inc = _inc(first=100.0, last=110.0)
        self.assertTrue(is_decision_in_incident(_dec(100.0), inc))
        self.assertTrue(is_decision_in_incident(_dec(110.0), inc))   # boundary
        self.assertFalse(is_decision_in_incident(_dec(110.001), inc))

    def test_same_ts_different_group_key_rejected(self):
        inc = _inc(gk="10.0.0.1|10.0.0.2|core_threshold|6")
        other = _dec(105.0, reason="specialist_multimodz")
        self.assertFalse(is_decision_in_incident(other, inc))


class LoadWindows(unittest.TestCase):
    def test_ids_by_index_and_class_and_key_sets(self):
        sc = {"shifted_windows": [
            {"class": "SqlInjection", "start": 1.0, "end": 2.0,
             "keys": ["a:1-b:2-6"]},
            {"class": "PortScan", "start": 3.0, "end": 4.0,
             "keys": ["a:1-b:3-6", "a:1-b:4-6"]},
        ]}
        ws = load_windows(sc)
        self.assertEqual([w["id"] for w in ws],
                         ["W1:SqlInjection", "W2:PortScan"])
        self.assertEqual(ws[1]["keys"], {"a:1-b:3-6", "a:1-b:4-6"})
        self.assertIsInstance(ws[0]["keys"], set)


class CalculateMetrics(unittest.TestCase):
    def test_basic_split_detected_missed_unmatched(self):
        w1 = _win(1, 100.0, 110.0,
                  ["10.0.0.1:40000-10.0.0.2:80-6",
                   "10.0.0.1:40001-10.0.0.2:80-6"],   # d1 and d2 keys
                  cls="SqlInjection")
        w2 = _win(2, 200.0, 210.0, ["10.0.0.7:1-10.0.0.9:2-6"],
                  cls="PortScan")
        d1 = _dec(100.0, key="f1")
        d2 = _dec(105.0, sport="40001", key="f2")   # same gk, inside W1
        d3 = _dec(150.0, src="10.0.0.5", dst="10.0.0.6",
                  key="f3")                          # outside all windows
        d4 = _dec(101.0, verdict="normal", key="f4")  # never counted
        incs = [_inc("INC-000001", "10.0.0.1|10.0.0.2|core_threshold|6",
                     100.0, 105.0),
                _inc("INC-000002", "10.0.0.5|10.0.0.6|core_threshold|6",
                     150.0, 150.0)]
        m = calculate_metrics([d1, d2, d3, d4], incs, [w1, w2])
        self.assertEqual(m["windows_total"], 2)
        self.assertEqual(m["incidents_total"], 2)            # incl. unmatched
        self.assertEqual(m["attack_verdict_decisions_total"], 3)
        self.assertEqual(m["recall_decisions"], 0.5)         # W1 only
        self.assertEqual(m["recall_incidents"], 0.5)
        self.assertEqual(m["recall_preservation"], 1.0)
        self.assertEqual(m["incident_precision"], 0.5)       # 1 matched / 2
        self.assertEqual(m["incident_f1"], 0.5)
        self.assertEqual(m["false_aggregation_count"], 0)
        self.assertEqual(m["false_aggregation_rate"], 0.0)   # 0 / matched=1
        self.assertEqual(m["unmatched_incidents_count"], 1)  # INC-000002
        self.assertEqual(m["missed_windows"], ["W2:PortScan"])
        self.assertEqual(m["reduction_ratio"], round(1 - 2 / 3, 6))
        pw1 = m["per_window"][0]
        self.assertEqual(pw1["n_decisions"], 2)
        self.assertTrue(pw1["detected"])
        self.assertEqual(pw1["time_to_first_alert_s"], 0.0)
        self.assertEqual(pw1["incident_ids"], ["INC-000001"])
        self.assertEqual(m["avg_time_to_first_alert_s"], 0.0)
        self.assertEqual(m["false_aggregation_detail"], [])

    def test_false_aggregation_needs_two_distinct_windows(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"], cls="A")
        w2 = _win(2, 200.0, 210.0, ["10.0.0.1:40001-10.0.0.2:80-6"], cls="B")
        d1 = _dec(100.0, key="f1")
        d2 = _dec(205.0, sport="40001", key="f2")
        incs = [_inc("INC-000001",
                     "10.0.0.1|10.0.0.2|core_threshold|6", 100.0, 205.0)]
        m = calculate_metrics([d1, d2], incs, [w1, w2])
        self.assertEqual(m["false_aggregation_count"], 1)
        self.assertEqual(m["false_aggregation_rate"], 1.0)   # 1 / matched=1
        self.assertEqual(m["false_aggregation_detail"],
                         [{"incident_id": "INC-000001",
                           "window_ids": ["W1:A", "W2:B"],
                           "decision_count": 2}])
        self.assertEqual(m["unmatched_incidents_count"], 0)
        self.assertEqual(m["incident_precision"], 1.0)
        self.assertEqual(m["incident_f1"], 1.0)
        self.assertEqual(m["recall_preservation"], 1.0)

    def test_many_decisions_same_window_never_false_aggregate(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        decs = [_dec(100.0 + i, key=f"f{i}") for i in range(10)]
        incs = [_inc("INC-000001",
                     "10.0.0.1|10.0.0.2|core_threshold|6", 100.0, 109.0)]
        m = calculate_metrics(decs, incs, [w1])
        self.assertEqual(m["false_aggregation_count"], 0)
        self.assertEqual(m["false_aggregation_rate"], 0.0)
        self.assertEqual(m["incident_precision"], 1.0)

    def test_null_rules(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        # no windows at all
        m = calculate_metrics([], [], [])
        self.assertIsNone(m["recall_decisions"])
        self.assertIsNone(m["recall_incidents"])
        self.assertIsNone(m["recall_preservation"])
        self.assertIsNone(m["incident_precision"])
        self.assertIsNone(m["incident_f1"])
        self.assertIsNone(m["reduction_ratio"])
        self.assertIsNone(m["avg_time_to_first_alert_s"])
        # windows exist, detector found nothing -> preservation null, not 1.0
        m = calculate_metrics([], [], [w1])
        self.assertEqual(m["recall_decisions"], 0.0)
        self.assertEqual(m["recall_incidents"], 0.0)
        self.assertIsNone(m["recall_preservation"])
        self.assertIsNone(m["reduction_ratio"])              # 0 attack decs
        self.assertEqual(m["missed_windows"], ["W1:TestAttack"])
        # matched == 0 -> false_aggregation_rate null
        d3 = _dec(150.0, src="10.0.0.5", dst="10.0.0.6", key="f3")
        incs = [_inc("INC-000002", "10.0.0.5|10.0.0.6|core_threshold|6",
                     150.0, 150.0)]
        m = calculate_metrics([d3], incs, [w1])
        self.assertIsNone(m["false_aggregation_rate"])
        self.assertEqual(m["incident_precision"], 0.0)       # 0 matched / 1
        self.assertIsNone(m["incident_f1"])                  # P+R == 0


def _flow_pkts(base_t):
    """4 synthetic TCP flows (scapy): f1/f2 attacks inside W1,
    f3 attack far outside every window, f4 normal (single packet)."""
    from scapy.all import Ether, IP, TCP

    def pkt(t, sport):
        p = Ether() / IP(src="10.0.0.9", dst="10.0.0.2") / \
            TCP(sport=sport, dport=80, flags="S")
        p.time = t
        return p

    t0 = base_t
    out = []
    out += [pkt(t0, 44444), pkt(t0 + 1.0, 44444)]            # f1: dur 1.0
    out += [pkt(t0, 44445), pkt(t0 + 1.1, 44445)]            # f2: dur 1.1
    out += [pkt(t0 + 200.0, 44446), pkt(t0 + 201.2, 44446)]  # f3 (unmatched)
    out += [pkt(t0 + 0.5, 44447)]                            # f4: dur 0 normal
    return out


class _FlowDurationScorer:
    """Duck-typed scorer: attack iff flow_duration >= 0.9 (real contract
    feature 'flow_duration' from models/feature_contract.json)."""
    features = ["flow_duration"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}
    ref_fused = [0.0]

    def score_row(self, x):
        fused = 0.0 if x[0] != x[0] else float(x[0])
        pred = fused >= 0.9
        return {"pcts": {}, "fused": fused, "fusion_pred": pred,
                "core_alert": pred,
                "spec_alarms": {"multimodz": False},
                "route": "confident_attack" if pred else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


class Orchestration(unittest.TestCase):
    T0 = 1789413000.0

    def _write_fixture(self, td):
        from scapy.all import wrpcap
        base = Path(td)
        sdir = base / "scenarios" / "S1"
        sdir.mkdir(parents=True)
        wrpcap(str(sdir / "mixed.pcap"), _flow_pkts(self.T0))
        scenario = {"scenario": "S1", "shifted_windows": [
            {"class": "SqlInjection", "start": self.T0 - 0.5,
             "end": self.T0 + 2.5,
             "keys": ["10.0.0.9:44444-10.0.0.2:80-6",
                      "10.0.0.9:44445-10.0.0.2:80-6"]},
            {"class": "PortScan", "start": self.T0 + 1000.0,
             "end": self.T0 + 1002.0,
             "keys": ["10.0.0.9:99999-10.0.0.2:80-6"]},
        ]}
        (sdir / "scenario.json").write_text(json.dumps(scenario))
        return base

    def test_end_to_end_synthetic(self):
        from nids.evaluation import PINNED_FIXTURES, run_evaluation
        with tempfile.TemporaryDirectory() as td:
            fixtures = self._write_fixture(td)
            pin = {"mixed_pcap_sha256": sha256_of(fixtures / "scenarios"
                                                  / "S1" / "mixed.pcap"),
                   "scenario_json_sha256": sha256_of(
                       fixtures / "scenarios" / "S1" / "scenario.json")}
            PINNED_FIXTURES["S1"] = pin
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    rep = run_evaluation(fixtures, ["S1"], Path(td) / "out",
                                         scorer=_FlowDurationScorer())
            finally:
                PINNED_FIXTURES.pop("S1", None)
            self.assertTrue(rep["all_fixtures_verified"])
            m = rep["scenarios"]["S1"]
            self.assertEqual(m["windows_total"], 2)
            self.assertEqual(m["attack_verdict_decisions_total"], 3)
            self.assertEqual(m["incidents_total"], 2)     # INC(f1,f2), INC(f3)
            self.assertEqual(m["recall_decisions"], 0.5)
            self.assertEqual(m["recall_incidents"], 0.5)
            self.assertEqual(m["recall_preservation"], 1.0)
            self.assertEqual(m["incident_precision"], 0.5)
            self.assertEqual(m["unmatched_incidents_count"], 1)
            self.assertEqual(m["missed_windows"], ["W2:PortScan"])
            self.assertEqual(m["false_aggregation_count"], 0)
            self.assertEqual(m["reduction_ratio"], round(1 - 2 / 3, 6))
            self.assertTrue(m["run"]["degraded_teacher"])
            self.assertTrue((Path(td) / "out" / "S1" / "evaluation.json")
                            .is_file())
            self.assertTrue((Path(td) / "out" / "evaluation_report.json")
                            .is_file())

    def test_sha_drift_aborts_before_run_dir(self):
        from nids.evaluation import PINNED_FIXTURES, run_evaluation
        with tempfile.TemporaryDirectory() as td:
            fixtures = self._write_fixture(td)
            PINNED_FIXTURES["S1"] = {
                "mixed_pcap_sha256": "0" * 64,
                "scenario_json_sha256": "0" * 64}
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    rep = run_evaluation(fixtures, ["S1"], Path(td) / "out",
                                         scorer=_FlowDurationScorer())
            finally:
                PINNED_FIXTURES.pop("S1", None)
            self.assertFalse(rep["all_fixtures_verified"])
            self.assertIn("error", rep["scenarios"]["S1"])
            self.assertFalse((Path(td) / "out" / "S1" / "run").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
