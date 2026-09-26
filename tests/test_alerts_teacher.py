"""V1.9 alerts teacher tail-hardening suite.

Defect round (Suricata eve.json metadata tail — never a detector input,
PRODUCT_CONTRACTS.md §3):
- stat/read race : `pos` advances only through the last COMPLETE line
                   actually read, never to a pre-read stat() size —
                   bytes appended mid-poll are ingested exactly once;
- partial line   : a partially written record is never parsed early and
                   is ingested exactly once once the writer completes it;
- truncation     : eve.json truncated/rotated (size < pos) restarts
                   ingestion at 0 instead of stopping forever;
- record isolation: one malformed record is skipped; the daemon thread
                   and all later records survive.

Metadata-only: no detection, scoring, fusion, threshold or feature
behavior is touched or proven here.
"""
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

PRODUCT = Path(__file__).resolve().parent.parent


def _alert_line(sid=1, ts="2026-09-22T01:00:00+00:00", dport=443):
    return json.dumps({
        "timestamp": ts, "event_type": "alert",
        "src_ip": "10.0.0.1", "src_port": 40000,
        "dest_ip": "10.0.0.2", "dest_port": dport, "proto": "tcp",
        "alert": {"signature_id": sid, "signature": f"sig {sid}",
                  "category": "attempted-admin", "severity": 1}})


class LiveTeacherTail(unittest.TestCase):
    """Drives LiveTeacher._run's logic deterministically through
    _poll_once (the loop body extracted) — no thread timing."""

    def _teacher(self, eve):
        from nids.alerts import LiveTeacher
        return LiveTeacher(eve)          # thread created, NOT started

    def test_partial_line_ingested_exactly_once_when_completed(self):
        """A record the writer has not finished must not be parsed
        (would fail JSON and be lost forever); once completed it is
        ingested exactly once."""
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            a, b = _alert_line(1), _alert_line(2, dport=80)
            eve.write_text(a + "\n" + b[:20])    # b: partially written
            t = self._teacher(eve)
            pos = t._poll_once(0)
            self.assertEqual([x["sid"] for x in t.alerts], [1])
            self.assertEqual(pos, len(a) + 1)    # b's bytes NOT consumed
            with open(eve, "a") as f:
                f.write(b[20:] + "\n")           # writer completes b
            pos = t._poll_once(pos)
            self.assertEqual([x["sid"] for x in t.alerts], [1, 2])
            self.assertEqual(t._poll_once(pos), pos)

    def test_appended_data_not_duplicated(self):
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            eve.write_text(_alert_line(1) + "\n")
            t = self._teacher(eve)
            pos = t._poll_once(0)
            self.assertEqual(len(t.alerts), 1)
            self.assertEqual(t._poll_once(pos), pos)     # no growth
            self.assertEqual(len(t.alerts), 1)
            with open(eve, "a") as f:                    # appends arrive
                f.write(_alert_line(2, dport=80) + "\n")
            pos = t._poll_once(pos)
            self.assertEqual([x["sid"] for x in t.alerts], [1, 2])
            self.assertEqual(t._poll_once(pos), pos)     # stable again
            self.assertEqual(len(t.alerts), 2)           # no duplicates

    def test_truncation_restarts_ingestion(self):
        """size < pos (rotate/truncate) must reset to 0 — never stall
        ingestion permanently."""
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            a = _alert_line(1) + "\n"
            eve.write_text(a)
            t = self._teacher(eve)
            pos = t._poll_once(0)
            self.assertEqual(len(t.alerts), 1)
            c = _alert_line(9, dport=22) + "\n"   # rotated: fresh log
            eve.write_text(c)
            self.assertLess(eve.stat().st_size, pos)
            pos = t._poll_once(pos)
            self.assertEqual([x["sid"] for x in t.alerts], [1, 9])
            self.assertEqual(pos, len(c))    # c already ends with "\n"

    def test_malformed_record_skipped_later_records_ingest(self):
        """A bad record (missing key / bad timestamp) must not kill the
        thread: it is skipped, later valid records still ingest."""
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            bad_key = json.dumps({                       # no "alert"/ips
                "timestamp": "2026-09-22T01:00:00+00:00",
                "event_type": "alert", "src_ip": "10.0.0.1"})
            bad_ts = _alert_line(2, ts="not-a-timestamp")
            ok1, ok2 = _alert_line(1), _alert_line(3, dport=22)
            eve.write_text("\n".join([bad_key, ok1, bad_ts, ok2]) + "\n")
            t = self._teacher(eve)
            t._poll_once(0)
            self.assertEqual([x["sid"] for x in t.alerts], [1, 3])

    def test_parsed_alert_shape_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            eve.write_text(_alert_line(1) + "\n")
            t = self._teacher(eve)
            t._poll_once(0)
            self.assertEqual(t.alerts, [{
                "engine": "suricata",
                "ts": datetime.fromisoformat(
                    "2026-09-22T01:00:00+00:00").timestamp(),
                "src_ip": "10.0.0.1", "src_port": 40000,
                "dst_ip": "10.0.0.2", "dst_port": 443,
                "proto": "tcp", "sid": 1, "msg": "sig 1",
                "cls": "attempted-admin", "sev": 1}])

    def test_run_loop_drives_poll_once_until_stopped(self):
        """_run feeds the returned position forward and stops cleanly."""
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            eve.write_text("")
            t = self._teacher(eve)
            seen = []

            def fake_poll(pos):
                seen.append(pos)
                return pos + 1

            stops = iter([False, False, False, True])
            with mock.patch.object(t, "_poll_once", side_effect=fake_poll), \
                 mock.patch.object(t._stop, "wait",
                                   side_effect=lambda timeout=None:
                                   next(stops)):
                t._run()
            self.assertEqual(seen, [0, 1, 2])


class LoadSuricataRobustness(unittest.TestCase):
    def test_malformed_records_skipped_valid_ingested(self):
        from nids.alerts import load_suricata
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "eve.json"
            p.write_text("\n".join([
                '{"timestamp": "t", "event_type": "alert", "src_ip": "x"}',
                _alert_line(1),
                _alert_line(2, ts="garbage"),
                '{"event_type": "alert", "alert": BROKEN',
                _alert_line(3, dport=22)]) + "\n")
            alerts = load_suricata(p)
        self.assertEqual([a["sid"] for a in alerts], [1, 3])

    def test_missing_file_returns_empty(self):
        from nids.alerts import load_suricata
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(load_suricata(Path(td) / "nope.json"), [])

    def test_parsed_alert_shape_unchanged(self):
        from nids.alerts import load_suricata
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "eve.json"
            p.write_text(_alert_line(1) + "\n")
            self.assertEqual(load_suricata(p), [{
                "engine": "suricata",
                "ts": datetime.fromisoformat(
                    "2026-09-22T01:00:00+00:00").timestamp(),
                "src_ip": "10.0.0.1", "src_port": 40000,
                "dst_ip": "10.0.0.2", "dst_port": 443,
                "proto": "tcp", "sid": 1, "msg": "sig 1",
                "cls": "attempted-admin", "sev": 1}])


if __name__ == "__main__":
    unittest.main(verbosity=2)
