"""V1.10 B6 incident syslog sink verification suite.

Covers nids/sink.py (IncidentSyslogSink), the aggregator's additive
on_close hook (nids/aggregation.py), the runtime wiring (alert_sink
report block; off-by-default byte-identity) and the CLI --syslog
startup refusal (spec: docs/superpowers/specs/2026-09-28-v110-
hardening-and-triage-design.md section 5 B6).

Safety posture: no network, no /dev/log, no Suricata, no root —
handlers are injected fakes; the real-handler test binds a throwaway
AF_UNIX datagram socket in a temp dir. Synchronization uses Events and
short bounded polls; the only waits over milliseconds are the sink's
own bounded stop timeouts (< 2 s).
"""
import argparse
import contextlib
import io
import json
import logging
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from nids.aggregation import AlertAggregator

PRODUCT = Path(__file__).resolve().parent.parent


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def _wait_until(pred, timeout=2.0, interval=0.005):
    """Bounded poll for an asynchronous condition (thread state)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return pred()


class _FakeHandler(logging.Handler):
    """Injectable handler: records the sent bodies; can block mid-emit
    (block/unblock or hang forever) and can raise, to prove the sink
    never blocks its submit path and never propagates send errors.
    Attribute names deliberately avoid every logging.Handler API
    (lock/acquire/release/close/flush/...) — a shadow would corrupt
    the handler base class."""

    def __init__(self):
        super().__init__()
        self._seen_lock = threading.Lock()
        self.bodies = []
        self.calls = 0
        self.entered = threading.Event()   # set when an emit is entered
        self.block = threading.Event()     # set: emit waits for unblock
        self.unblock = threading.Event()
        self.hang = threading.Event()      # set: emit waits forever
        self.fail = False

    def emit(self, record):
        self.entered.set()
        with self._seen_lock:
            self.calls += 1
        if self.hang.is_set():
            self.hang.wait()               # forever (sender is daemon)
        if self.block.is_set():
            self.unblock.wait(timeout=30)
        if self.fail:
            raise RuntimeError("syslog send failed")
        with self._seen_lock:
            self.bodies.append(record.getMessage())


def _attack(ts, src="10.0.0.1", dst="10.0.0.9", dport="53", proto="udp"):
    """A minimal attack decision record for the aggregator."""
    return {"type": "decision", "key": "k|%s|%s|%s" % (ts, dst, dport),
            "ts": str(ts), "verdict": "attack",
            "route": "confident_attack", "fused": 0.99,
            "reason": "core_threshold", "degraded": False,
            "specialist_alarms": {},
            "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                      "dst_port": str(dport), "protocol": proto}}


def _three_close_reasons_feed():
    """Attack decisions whose incident closes cover all three close
    reasons: an inactivity close, a max_lifetime close and at least one
    end_of_run close (stop_flush). Event times only."""
    feed = []
    # group A (dst .9): closes "inactivity" when ts 1062 arrives
    feed += [_attack(1000.0), _attack(1001.0), _attack(1062.0)]
    # group B (dst .10): 20 flows every 50 s — closes "max_lifetime"
    feed += [_attack(3000.0 + 50.0 * i, dst="10.0.0.10")
             for i in range(20)]
    # group C (dst .11): still open at stop_flush -> "end_of_run"
    feed.append(_attack(5000.0, dst="10.0.0.11"))
    return feed


def _sink_with_fake(target="unused"):
    from nids.sink import IncidentSyslogSink
    fake = _FakeHandler()
    return IncidentSyslogSink(target, handler=fake), fake


# ------------------------------------------------------------ sink unit


class SinkUnit(unittest.TestCase):
    def test_summary_shape_and_counters_start_at_zero(self):
        from nids.sink import QUEUE_CAP, IncidentSyslogSink
        sink, _fake = _sink_with_fake("/dev/log")
        try:
            s = sink.summary()
            self.assertEqual(set(s), {"enabled", "target", "queue_cap",
                                      "sent", "dropped", "send_errors",
                                      "pending_at_stop"})
            self.assertTrue(s["enabled"])
            self.assertEqual(s["target"], "/dev/log")
            self.assertEqual(s["queue_cap"], QUEUE_CAP)
            self.assertEqual(QUEUE_CAP, 1000)
            self.assertEqual(
                (s["sent"], s["dropped"], s["send_errors"],
                 s["pending_at_stop"]), (0, 0, 0, 0))
        finally:
            sink.stop(timeout_s=1.0)

    def test_queue_cap_drops_oldest_and_counts(self):
        from nids.sink import QUEUE_CAP
        sink, fake = _sink_with_fake()
        fake.block.set()                  # sender parks in first emit
        try:
            k = 25
            # 1 in flight + QUEUE_CAP + k submitted: k oldest dropped
            recs = [{"i": i} for i in range(QUEUE_CAP + k + 1)]
            sink.submit(recs[0])          # in flight, blocked mid-emit
            self.assertTrue(_wait_until(fake.entered.is_set))
            for r in recs[1:]:
                sink.submit(r)            # non-blocking while blocked
            self.assertEqual(sink.summary()["dropped"], k)
            sink.stop(timeout_s=0.3)      # sender stuck in emit: bounded
            s = sink.summary()
            self.assertEqual(s["dropped"], k)
            self.assertEqual(s["sent"], 0)
            self.assertEqual(s["pending_at_stop"], QUEUE_CAP)
            # the KEPT records are the newest QUEUE_CAP, in order, and
            # the in-flight first record was sent after unblocking
            fake.unblock.set()
            self.assertTrue(_wait_until(
                lambda: len(fake.bodies) == QUEUE_CAP + 1))
            got = [json.loads(b) for b in fake.bodies]
            self.assertEqual(got, [recs[0]] + recs[k + 1:])
            self.assertEqual(sink.summary()["sent"], QUEUE_CAP + 1)
        finally:
            fake.unblock.set()
            sink.stop(timeout_s=2.0)

    def test_raising_handler_never_propagates_or_blocks(self):
        sink, fake = _sink_with_fake()
        fake.fail = True
        try:
            for i in range(3):
                sink.submit({"i": i})     # must not raise, must not block
            self.assertTrue(_wait_until(lambda: fake.calls == 3))
            s = sink.summary()
            self.assertEqual(s["send_errors"], 3)
            self.assertEqual(s["sent"], 0)
            fake.fail = False             # the thread keeps sending
            sink.submit({"i": 3})
            sink.stop(timeout_s=2.0)
            s = sink.summary()
            self.assertEqual(s["send_errors"], 3)
            self.assertEqual(s["sent"], 1)
            self.assertEqual([json.loads(b) for b in fake.bodies],
                             [{"i": 3}])
        finally:
            sink.stop(timeout_s=1.0)

    def test_stop_bounded_when_handler_hangs_forever(self):
        sink, fake = _sink_with_fake()
        fake.hang.set()
        try:
            sink.submit({"i": 0})
            self.assertTrue(_wait_until(lambda: fake.calls == 1))
            t0 = time.monotonic()
            sink.stop(timeout_s=0.3)      # emit never returns: bounded
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0)
            t0 = time.monotonic()
            sink.stop(timeout_s=0.3)      # idempotent, still fast
            self.assertLess(time.monotonic() - t0, 2.0)
        finally:
            fake.hang.clear()

    def test_stop_idempotent_and_submit_after_stop_is_dropped(self):
        sink, fake = _sink_with_fake()
        sink.submit({"i": 0})
        sink.stop(timeout_s=2.0)
        self.assertFalse(sink._thread.is_alive())
        s1 = sink.summary()
        sink.stop(timeout_s=2.0)          # second stop: no-op
        self.assertEqual(sink.summary(), s1)
        sink.submit({"i": 1})             # after stop: counted, not sent
        s = sink.summary()
        self.assertEqual((s["dropped"], s["sent"]), (1, 1))

    def test_body_is_sorted_keys_json(self):
        sink, fake = _sink_with_fake()
        try:
            sink.submit({"b": 1, "a": 2})
            sink.stop(timeout_s=2.0)
            body = fake.bodies[0]
            self.assertEqual(
                body, json.dumps(json.loads(body), sort_keys=True))
        finally:
            sink.stop(timeout_s=1.0)

    def test_real_factory_sends_to_local_unix_socket(self):
        from nids.sink import IncidentSyslogSink
        with tempfile.TemporaryDirectory() as td:
            sock_path = str(Path(td) / "log.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv.bind(sock_path)
            srv.settimeout(2.0)
            try:
                sink = IncidentSyslogSink(sock_path)   # REAL handler
                sink.submit({"incident_id": "INC-000001", "b": 1, "a": 2})
                sink.stop(timeout_s=2.0)
                payload = srv.recv(65536).decode()
            finally:
                srv.close()
            self.assertTrue(payload.startswith("<12>"))  # LOG_USER|WARNING
            body = payload[len("<12>"):].rstrip("\x00")
            self.assertEqual(json.loads(body),
                             {"incident_id": "INC-000001", "b": 1, "a": 2})
            self.assertEqual(
                body, json.dumps({"incident_id": "INC-000001",
                                  "b": 1, "a": 2}, sort_keys=True))
            s = sink.summary()
            self.assertEqual(s["target"], sock_path)
            self.assertEqual((s["sent"], s["send_errors"]), (1, 0))

    def test_real_factory_missing_socket_raises_oserror(self):
        from nids.sink import make_syslog_handler
        with self.assertRaises(OSError):
            make_syslog_handler(
                "/nonexistent/nids-test-socket-path/definitely-missing")

    def test_real_handler_dead_socket_counts_error_not_sent(self):
        """A REAL SysLogHandler whose socket dies mid-run must be
        VISIBLE to the sink: emit() wraps its send in its own
        try/except that hands the failure to handleError (logging's
        swallow-and-print), so the sink overrides handleError to
        re-raise — send_errors counts, sent does not, and stderr stays
        clean."""
        from nids.sink import IncidentSyslogSink
        with tempfile.TemporaryDirectory() as td:
            sock_path = str(Path(td) / "log.sock")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            srv.bind(sock_path)
            try:
                sink = IncidentSyslogSink(sock_path)   # REAL handler
            finally:
                srv.close()                # the syslog daemon "dies"
                Path(sock_path).unlink()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                sink.submit({"incident_id": "INC-000001"})
                sink.stop(timeout_s=2.0)
            s = sink.summary()
            self.assertEqual(s["send_errors"], 1)
            self.assertEqual(s["sent"], 0)
            self.assertEqual(err.getvalue(), "")       # no logging error


# ------------------------------------------------- aggregator on_close


class AggregatorOnClose(unittest.TestCase):
    def test_one_message_per_closed_incident_all_close_reasons(self):
        from nids.sink import IncidentSyslogSink
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            fake = _FakeHandler()
            sink = IncidentSyslogSink("unused", handler=fake)
            try:
                agg = AlertAggregator(td / "incidents.jsonl",
                                      on_close=sink.submit)
                for rec in _three_close_reasons_feed():
                    agg.submit(rec)
                agg.stop_flush()
                sink.stop(timeout_s=2.0)
            finally:
                sink.stop(timeout_s=1.0)
            disk = _jsonl(td / "incidents.jsonl")
            self.assertGreaterEqual(len(disk), 3)
            self.assertEqual(
                {r["close_reason"] for r in disk},
                {"inactivity", "max_lifetime", "end_of_run"})
            # exactly ONE message per closed incident, same order, and
            # every parsed body equals the incidents.jsonl record
            self.assertEqual(len(fake.bodies), len(disk))
            self.assertEqual([json.loads(b) for b in fake.bodies], disk)
            self.assertEqual(sink.summary()["sent"], len(disk))

    def test_hook_exception_swallowed_and_disk_bytes_identical(self):
        def _boom(_rec):
            raise RuntimeError("sink exploded")

        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            td_a, td_b = Path(td_a), Path(td_b)
            agg = AlertAggregator(td_a / "incidents.jsonl",
                                  on_close=_boom)   # must be swallowed
            for rec in _three_close_reasons_feed():
                agg.submit(rec)                    # must not raise
            agg.stop_flush()
            agg = AlertAggregator(td_b / "incidents.jsonl")   # no hook
            for rec in _three_close_reasons_feed():
                agg.submit(rec)
            agg.stop_flush()
            self.assertTrue((td_a / "incidents.jsonl").read_bytes())
            self.assertEqual((td_a / "incidents.jsonl").read_bytes(),
                             (td_b / "incidents.jsonl").read_bytes())


# ----------------------------------------------------- pipeline wiring


class PipelineSinkWiring(unittest.TestCase):
    def _pipeline(self, td, syslog=None):
        from nids.runtime import AuditWorker, Pipeline
        from tests.test_p0_hardening import _CrashyScorer
        p = Pipeline("replay", _CrashyScorer(), td, syslog=syslog)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def _flow(self, ts, dst, dport=53):
        return {"timestamp": ts, "src_ip": "10.0.0.1", "src_port": 40000,
                "dst_ip": dst, "dst_port": dport, "protocol": "udp",
                "f1": 0.95}

    def _flows(self):
        # same event-time feed as the aggregator test: inactivity,
        # max_lifetime and end_of_run closes (flows -> attack verdicts)
        flows = [self._flow(1000.0, "10.0.0.9"),
                 self._flow(1001.0, "10.0.0.9"),
                 self._flow(1062.0, "10.0.0.9")]
        flows += [self._flow(3000.0 + 50.0 * i, "10.0.0.10")
                  for i in range(20)]
        flows.append(self._flow(5000.0, "10.0.0.11"))
        return flows

    def test_off_by_default_no_alert_sink_and_incidents_identical(self):
        from nids.sink import IncidentSyslogSink
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            td_a, td_b = Path(td_a), Path(td_b)
            p = self._pipeline(td_a)               # syslog=None: OFF
            for f in self._flows():
                p.handle_flow(f, "gc")
            rep_off = p.run_common_tail({"packets": 0})
            fake = _FakeHandler()
            sink = IncidentSyslogSink("unused", handler=fake)
            try:
                p = self._pipeline(td_b, syslog=sink)
                for f in self._flows():
                    p.handle_flow(f, "gc")
                rep_on = p.run_common_tail({"packets": 0})
            finally:
                sink.stop(timeout_s=1.0)
            bytes_a = (td_a / "incidents.jsonl").read_bytes()
            bytes_b = (td_b / "incidents.jsonl").read_bytes()
            self.assertTrue(bytes_a)               # evidence exists
            self.assertEqual(bytes_a, bytes_b)     # sink never changes it
            self.assertNotIn("alert_sink", rep_off)
            self.assertIn("alert_sink", rep_on)
            disk = _jsonl(td_b / "incidents.jsonl")
            self.assertEqual(rep_on["alert_sink"]["sent"], len(disk))
            self.assertTrue(rep_on["alert_sink"]["enabled"])
            self.assertEqual(fake.calls, len(disk))


# ----------------------------------------------------------------- CLI


class SinkCli(unittest.TestCase):
    def _replay_args(self, syslog, out):
        return argparse.Namespace(
            pcaps=["unused.pcap"], eve=None, out=str(out),
            triage=None, known_resolvers=None, syslog=syslog)

    def _live_args(self, syslog, out):
        return argparse.Namespace(
            iface="lo", pcap_stream=None, capture_file=None,
            eve="unused.json", out=str(out), record_features=False,
            checkpoint_s=60, known_resolvers=None, triage=None,
            syslog=syslog)

    def test_replay_invalid_syslog_refuses_before_scorer_load(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_replay(self._replay_args(
                        "/nonexistent/nids-sock/definitely-missing", td))
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --syslog", err.getvalue())

    def test_live_invalid_syslog_refuses_before_scorer_load(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_live(self._live_args(
                        "/nonexistent/nids-sock/definitely-missing", td))
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --syslog", err.getvalue())


if __name__ == "__main__":
    unittest.main()
