#!/usr/bin/env python3
"""V1.9 lab-eval tests — pure scoring functions only (no replay).

Run:  python3 tests/test_labeval.py -v   (stdlib unittest; no new deps)
Also: python3 -m pytest tests/test_labeval.py -q
Spec: docs/superpowers/specs/2026-09-30-lab-attack-evaluation-design.md
Synthetic decisions/incidents ONLY: replay, the scorer and real pcaps
are never invoked (they need the frozen model + capture files); the
labels-validation tests use empty dummy files as stand-in pcaps.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.labeval import (decision_in_window, decision_involves_ip,  # noqa: E402
                          format_report, incident_matches_attack,
                          load_labels, resolve_tol, score_attack,
                          score_baseline)


def _dec(ts, src="192.168.1.50", sport="40000", dst="10.0.0.10",
         dport="80", proto="6", verdict="attack", fused=0.995):
    return {"ts": str(ts), "verdict": verdict,
            "route": "confident_attack", "fused": fused,
            "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                      "dst_port": dport, "protocol": proto}}


def _inc(inc_id="INC-000001", src="192.168.1.50", dst="10.0.0.10",
         first=100.0, last=110.0):
    return {"incident_id": inc_id, "src_ip": src, "dst_ip": dst,
            "protocol": "6", "first_seen": first, "last_seen": last,
            "score": {"max": 0.99, "mean": 0.9, "p95": 0.99},
            "signature": "core_threshold", "n_decisions": 3}


def _entry(name="portscan-nmap", attacker_ip="192.168.1.50",
           start=90.0, end=110.0, attack_type="port_scan",
           mitre="T1046"):
    return {"name": name, "attack_type": attack_type,
            "attacker_ip": attacker_ip, "start": start, "end": end,
            "mitre": mitre}


class DecisionInvolvesIp(unittest.TestCase):
    def test_src_dst_and_non_match(self):
        d = _dec(95.0, src="192.168.1.50", dst="10.0.0.10")
        self.assertTrue(decision_involves_ip(d, "192.168.1.50"))   # src
        self.assertTrue(decision_involves_ip(d, "10.0.0.10"))      # dst
        self.assertFalse(decision_involves_ip(d, "10.9.9.9"))      # neither


class DecisionInWindow(unittest.TestCase):
    W = (90.0, 110.0)
    TOL = 2.0

    def test_inside_and_just_outside(self):
        self.assertTrue(decision_in_window(_dec(95.0), *self.W,
                                           tol=self.TOL))
        self.assertFalse(decision_in_window(_dec(113.0), *self.W,
                                            tol=self.TOL))   # > end+tol
        self.assertFalse(decision_in_window(_dec(87.0), *self.W,
                                            tol=self.TOL))   # < start-tol

    def test_boundary_within_tol_inclusive(self):
        self.assertTrue(decision_in_window(_dec(88.0), *self.W,
                                           tol=self.TOL))    # start-tol
        self.assertTrue(decision_in_window(_dec(112.0), *self.W,
                                           tol=self.TOL))    # end+tol

    def test_unparseable_ts_is_false(self):
        self.assertFalse(decision_in_window(_dec("not-a-time"),
                                            *self.W, tol=self.TOL))
        self.assertFalse(decision_in_window(_dec(None), *self.W,
                                            tol=self.TOL))


class IncidentMatchesAttack(unittest.TestCase):
    def test_overlap_and_both_endpoints(self):
        # window [90,110], tol 2 -> extended [88,112]
        self.assertTrue(incident_matches_attack(
            _inc(src="192.168.1.50", first=100.0, last=105.0),
            "192.168.1.50", 90.0, 110.0, tol=2.0))
        self.assertTrue(incident_matches_attack(
            _inc(dst="192.168.1.50", first=88.0, last=88.5),
            "192.168.1.50", 90.0, 110.0, tol=2.0))

    def test_disjoint_span_false(self):
        self.assertFalse(incident_matches_attack(
            _inc(first=200.0, last=210.0),
            "192.168.1.50", 90.0, 110.0, tol=2.0))

    def test_touching_boundary_counts_gap_does_not(self):
        self.assertTrue(incident_matches_attack(
            _inc(first=112.0, last=120.0),            # touches end+tol
            "192.168.1.50", 90.0, 110.0, tol=2.0))
        self.assertFalse(incident_matches_attack(
            _inc(first=112.01, last=120.0),           # 0.01s past tol
            "192.168.1.50", 90.0, 110.0, tol=2.0))

    def test_ip_mismatch_and_missing_span_false(self):
        self.assertFalse(incident_matches_attack(
            _inc(src="10.9.9.9", first=100.0, last=105.0),
            "192.168.1.50", 90.0, 110.0, tol=2.0))
        self.assertFalse(incident_matches_attack(
            {"incident_id": "INC-000009", "src_ip": "192.168.1.50",
             "dst_ip": "10.0.0.10"},
            "192.168.1.50", 90.0, 110.0, tol=2.0))


class ScoreAttack(unittest.TestCase):
    def test_detected_counts_ttd_maxfused_incidents(self):
        e = _entry()
        d1 = _dec(95.0, verdict="attack", fused=0.97)          # attacker src
        d2 = _dec(100.0, verdict="normal", fused=0.40)         # attacker src
        d3 = _dec(105.0, verdict="error", fused=None)          # surfaced
        d4 = _dec(103.0, src="10.9.9.9", dst="10.0.0.99",
                  verdict="attack", fused=0.999)               # other IPs
        d5 = _dec(120.0, verdict="attack", fused=0.98)         # out of window
        d6 = _dec(98.0, dst="192.168.1.50", verdict="attack",
                  fused=0.95)                                  # attacker dst
        incs = [_inc("INC-000002", src="192.168.1.50",
                     first=100.0, last=105.0),                 # matches
                _inc("INC-000001", src="10.9.9.9",
                     first=95.0, last=96.0),                   # IP mismatch
                _inc("INC-000003", dst="192.168.1.50",
                     first=200.0, last=210.0)]                 # time disjoint
        m = score_attack([d1, d2, d3, d4, d5, d6], incs, e, tol=2.0)
        self.assertEqual(m["name"], "portscan-nmap")
        self.assertEqual(m["attack_type"], "port_scan")
        self.assertEqual(m["attacker_ip"], "192.168.1.50")
        self.assertEqual(m["mitre"], "T1046")
        self.assertEqual(m["window_start"], 90.0)
        self.assertEqual(m["window_end"], 110.0)
        self.assertTrue(m["detected"])
        self.assertEqual(m["n_decisions_in_window"], 4)   # d1,d2,d3,d6
        self.assertEqual(m["n_attack_decisions"], 2)      # d1,d6
        self.assertEqual(m["n_error_decisions"], 1)       # d3, never hidden
        self.assertEqual(m["max_fused"], 0.97)            # d3 fused None out
        self.assertEqual(m["time_to_detect_s"], 5.0)      # 95.0 - 90.0
        self.assertEqual(m["n_incidents_matched"], 1)
        self.assertEqual(m["incident_ids"], ["INC-000002"])

    def test_time_to_detect_clamped_to_zero(self):
        e = _entry(start=90.0, end=110.0)
        m = score_attack([_dec(89.5, verdict="attack")], [], e, tol=2.0)
        self.assertTrue(m["detected"])
        self.assertEqual(m["time_to_detect_s"], 0.0)   # max(0, 89.5-90)

    def test_undetected_null_ttd(self):
        e = _entry()
        m = score_attack([_dec(100.0, verdict="normal", fused=0.40)],
                         [], e, tol=2.0)
        self.assertFalse(m["detected"])
        self.assertIsNone(m["time_to_detect_s"])
        self.assertEqual(m["n_attack_decisions"], 0)
        self.assertEqual(m["n_error_decisions"], 0)
        self.assertEqual(m["n_decisions_in_window"], 1)
        self.assertEqual(m["max_fused"], 0.40)
        self.assertEqual(m["n_incidents_matched"], 0)
        self.assertEqual(m["incident_ids"], [])

    def test_unparseable_window_raises(self):
        e = _entry(start="not-a-time")
        with self.assertRaises(ValueError):
            score_attack([], [], e, tol=2.0)


class ScoreBaseline(unittest.TestCase):
    def test_fp_per_hour_over_known_span(self):
        decs = [_dec(1000.0, verdict="normal", fused=0.1),
                _dec(2800.0, verdict="attack", fused=0.97),
                _dec(4600.0, verdict="normal", fused=0.1)]
        m = score_baseline(decs, {"name": "clean-browsing"})
        self.assertEqual(m["name"], "clean-browsing")
        self.assertEqual(m["n_decisions"], 3)
        self.assertEqual(m["detected_span_s"], 3600.0)   # 4600 - 1000
        self.assertEqual(m["n_false_attack"], 1)
        self.assertEqual(m["fp_per_hour"], 1.0)          # 1 / (3600/3600)

    def test_zero_span_rate_is_none(self):
        m = score_baseline([_dec(1000.0, verdict="attack")],
                           {"name": "b"})
        self.assertEqual(m["detected_span_s"], 0.0)
        self.assertEqual(m["n_false_attack"], 1)
        self.assertIsNone(m["fp_per_hour"])

    def test_no_parseable_ts_span_is_none(self):
        m = score_baseline([_dec("not-a-time")], {"name": "b"})
        self.assertIsNone(m["detected_span_s"])
        self.assertEqual(m["n_decisions"], 1)
        self.assertIsNone(m["fp_per_hour"])


class ResolveTol(unittest.TestCase):
    def test_explicit_arg_wins_then_labels_then_default(self):
        self.assertEqual(resolve_tol({"tol_s": 5.0}, tol=1.0), 1.0)
        self.assertEqual(resolve_tol({"tol_s": 5.0}, tol=None), 5.0)
        self.assertEqual(resolve_tol({}, tol=None), 2.0)
        self.assertEqual(resolve_tol({"tol_s": 0}, tol=None), 0.0)


class LoadLabels(unittest.TestCase):
    def _write(self, td, obj_or_text, pcaps=("a.pcap",)):
        for p in pcaps:
            (Path(td) / p).write_bytes(b"")    # existence-only stand-in
        if isinstance(obj_or_text, dict):
            for lst in ("attacks", "baselines"):
                for e in obj_or_text.get(lst) or []:
                    pcap = e.get("pcap")
                    if pcap and not Path(pcap).is_absolute():
                        e["pcap"] = str(Path(td) / pcap)
        path = Path(td) / "labels.json"
        path.write_text(obj_or_text if isinstance(obj_or_text, str)
                        else json.dumps(obj_or_text))
        return path

    def test_valid_file_and_attack_type_default(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._write(td, {
                "tol_s": 2.0,
                "attacks": [{"name": "ps", "pcap": "a.pcap",
                             "attacker_ip": "192.168.1.50",
                             "start": 90.0, "end": 110.0}],
                "baselines": [{"name": "clean", "pcap": "a.pcap"}]})
            labels = load_labels(p)
            self.assertEqual(labels["attacks"][0]["attack_type"],
                             "unlabeled")
            self.assertEqual(labels["baselines"][0]["name"], "clean")

    def _assert_valueerror(self, td, obj, frag):
        p = self._write(td, obj)
        with self.assertRaises(ValueError) as cm:
            load_labels(p)
        self.assertIn(frag, str(cm.exception))

    def test_invalid_json_names_the_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = self._write(td, "{not json")
            with self.assertRaises(ValueError) as cm:
                load_labels(p)
            self.assertIn("invalid JSON", str(cm.exception))

    def test_missing_required_keys_name_the_row(self):
        good = {"name": "ps", "pcap": "a.pcap", "attack_type": "x",
                "attacker_ip": "192.168.1.50", "start": 90.0,
                "end": 110.0}
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(
                td, {"attacks": [{k: v for k, v in good.items()
                                  if k != "attacker_ip"}]},
                "'attacker_ip'")
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(
                td, {"attacks": [{k: v for k, v in good.items()
                                  if k != "start"}]}, "'start'")
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(
                td, {"attacks": [dict(good, start="not-a-time")]},
                "unparseable")

    def test_missing_pcap_and_duplicate_names_refused(self):
        good = {"name": "ps", "pcap": "a.pcap", "attack_type": "x",
                "attacker_ip": "192.168.1.50", "start": 90.0,
                "end": 110.0}
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(
                td, {"attacks": [dict(good, pcap="nope.pcap")]},
                "pcap not found")
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(
                td, {"attacks": [good, dict(good, start=91.0)],
                     "baselines": []},
                "duplicate or path-unsafe")

    def test_top_level_and_tol_rules(self):
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(td, [], "JSON object")
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(td, {"baselines": []},
                                    "'attacks'")
        with tempfile.TemporaryDirectory() as td:
            self._assert_valueerror(td, {"tol_s": -1.0, "attacks": []},
                                    "'tol_s'")


class FormatReport(unittest.TestCase):
    def test_rows_names_and_summary_line(self):
        e = _entry()
        m = score_attack([_dec(95.0, verdict="attack", fused=0.97)],
                         [], e, tol=2.0)
        b = score_baseline([_dec(1000.0, verdict="normal"),
                            _dec(2800.0, verdict="attack"),
                            _dec(4600.0, verdict="attack")],
                           {"name": "clean-browsing"})
        result = {"tol_s": 2.0, "attacks": [m], "baselines": [b],
                  "summary": {"attacks_total": 1, "attacks_detected": 1,
                              "false_attack_total": 2}}
        out = format_report(result)
        self.assertIsInstance(out, str)
        self.assertIn("portscan-nmap", out)
        self.assertIn("clean-browsing", out)
        self.assertIn("detected 1/1 attacks; total false-positive "
                      "decisions=2", out)

    def test_error_rows_render_not_crash(self):
        result = {"tol_s": 2.0,
                  "attacks": [{"name": "ps", "error": "OSError: boom"}],
                  "baselines": [],
                  "summary": {"attacks_total": 0, "attacks_detected": 0,
                              "false_attack_total": 0}}
        out = format_report(result)
        self.assertIn("ps", out)
        self.assertIn("ERR", out)
        self.assertIn("detected 0/0 attacks; total false-positive "
                      "decisions=0", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
