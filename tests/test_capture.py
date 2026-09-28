"""F1/F3 capture lifecycle tests (live validation follow-ups 2026-09-20).

F1: SIGTERM on a quiet interface must terminate the run (the watchdog
must unblock the dumpcap-pipe reader even with zero in-flight packets).
F3: the file-tail producer must keep dumpcap unblocked at any consumer
speed (no drop-inducing backpressure) and parse a growing pcap.

Real-capture tests are skipped when dumpcap/docker0 is unavailable.
"""
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from nids.capture import DumpcapTail, run_live

HAVE_DUMPCAP = shutil.which("dumpcap") is not None
HAVE_DOCKER0 = Path("/sys/class/net/docker0").exists()


def _docker_peer_up():
    """docker0 existing is not enough: the test pings 172.17.0.2, which
    only answers when a default-bridge container is actually running."""
    try:
        r = subprocess.run(["ping", "-c", "1", "-W", "1", "172.17.0.2"],
                           capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


HAVE_DOCKER_PEER = HAVE_DOCKER0 and _docker_peer_up()


def _noop_flow(data, emitter):
    pass


class PcapTailFile(unittest.TestCase):
    """F3 core mechanics: a blocking tail reader that parses a growing
    pcap at the consumer's own pace (no writer backpressure possible)."""

    def test_tail_follows_appended_records_then_stops_cleanly(self):
        from scapy.all import IP, TCP, Raw, wrpcap
        from nids.capture import PcapTailFile as Tail

        pkts = [IP(src="10.0.0.%d" % i, dst="10.0.0.99") /
                TCP(sport=1000 + i, dport=80) / Raw(b"x" * 20)
                for i in range(4)]
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "a.pcap"
            f2 = Path(td) / "b.pcap"
            wrpcap(str(f1), pkts[:2])
            wrpcap(str(f2), pkts[2:])
            stop = threading.Event()
            tail = Tail(str(f1), stop)
            seen = []

            def consume():
                from scapy.all import PcapReader
                with PcapReader(tail) as reader:
                    for p in reader:
                        seen.append(p)

            t = threading.Thread(target=consume, daemon=True)
            t.start()
            time.sleep(0.5)                      # consume first 2
            self.assertEqual(len(seen), 2)
            with open(f1, "ab") as f:            # append 2 more records
                f.write(Path(f2).read_bytes()[24:])
            time.sleep(0.5)
            self.assertEqual(len(seen), 4)       # followed the growth
            self.assertEqual([p[IP].src for p in seen],
                             ["10.0.0.0", "10.0.0.1",
                              "10.0.0.2", "10.0.0.3"])
            stop.set()                           # producer ended
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())

    def test_producer_death_drains_then_ends_without_stop(self):
        """F3 robustness: dumpcap dies mid-run (crash/OOM) — with
        producer_alive wired the tail drains the bytes written before
        death and returns short at EOF, ending PcapReader iteration
        WITHOUT stop_event ever being set (pre-fix: polled at EOF
        forever; the live run hung silently, no flush, no report)."""
        from scapy.all import IP, TCP, Raw, wrpcap, PcapReader
        from nids.capture import PcapTailFile as Tail

        pkts = [IP(src="10.0.0.%d" % i, dst="10.0.0.99") /
                TCP(sport=1000 + i, dport=80) / Raw(b"x" * 20)
                for i in range(4)]
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "a.pcap"
            f2 = Path(td) / "b.pcap"
            wrpcap(str(f1), pkts[:2])
            wrpcap(str(f2), pkts[2:])
            stop = threading.Event()
            alive = {"v": True}                  # dumpcap running
            tail = Tail(str(f1), stop,
                        producer_alive=lambda: alive["v"])
            seen = []

            def consume():
                from scapy.all import PcapReader
                with PcapReader(tail) as reader:
                    for p in reader:
                        seen.append(p)

            t = threading.Thread(target=consume, daemon=True)
            t.start()
            time.sleep(0.5)                      # consume first 2
            self.assertEqual(len(seen), 2)       # tail is following
            with open(f1, "ab") as f:            # bytes written before
                f.write(Path(f2).read_bytes()[24:])   # the producer dies
            alive["v"] = False                   # crash/OOM of dumpcap
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive(),
                             "tail polled forever after producer death")
            self.assertEqual(len(seen), 4)       # drained what was written
            self.assertFalse(stop.is_set())      # ended WITHOUT stop_event
            tail.close()

    def test_no_producer_alive_still_blocks_until_stop(self):
        """Default (producer_alive=None) unchanged: at EOF the tail keeps
        polling — only stop_event ends it (legacy stop-path semantics)."""
        from scapy.all import IP, TCP, Raw, wrpcap
        from nids.capture import PcapTailFile as Tail

        pkts = [IP(src="10.0.0.%d" % i, dst="10.0.0.99") /
                TCP(sport=1000 + i, dport=80) / Raw(b"x" * 20)
                for i in range(2)]
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.pcap"
            wrpcap(str(f), pkts)
            stop = threading.Event()
            tail = Tail(str(f), stop)            # no producer_alive
            seen = []

            def consume():
                from scapy.all import PcapReader
                with PcapReader(tail) as reader:
                    for p in reader:
                        seen.append(p)

            t = threading.Thread(target=consume, daemon=True)
            t.start()
            time.sleep(0.5)
            self.assertEqual(len(seen), 2)
            time.sleep(0.5)                      # EOF, no stop: must block
            self.assertTrue(t.is_alive(),
                            "tail ended without stop_event and without "
                            "producer_alive")
            stop.set()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
            tail.close()


class DumpcapFileTailLeaks(unittest.TestCase):
    """Robustness 2026-09-27: no real dumpcap needed — the leak fixes
    are exercised on mock/fake children."""

    def _fake_proc(self, poll=0.0):
        p = mock.Mock()
        p.poll.return_value = poll
        p.returncode = 0 if poll == 0.0 else 1
        return p

    def test_stop_closes_err_log_handle_idempotently(self):
        """stop() must close the err_log handle (leak fix a) and stay
        idempotent across repeated stops; the tail file stays open (the
        consumer may still be draining)."""
        from nids.capture import DumpcapFileTail
        d = DumpcapFileTail.__new__(DumpcapFileTail)   # skip real Popen
        d.tail_stop = threading.Event()
        with tempfile.TemporaryDirectory() as td:
            fh = open(Path(td) / "e.err", "ab")
            d._err_h = fh
            d.proc = self._fake_proc()
            d.stop()
            d.stop()                   # idempotent: second stop is a no-op
        self.assertTrue(fh.closed)
        import subprocess as sp
        self.assertIs(d._err_h, sp.DEVNULL)

    def test_ctor_failure_after_popen_reaps_child(self):
        """dumpcap exits during the header wait -> SystemExit; the child
        must be terminated/reaped before the raise (leak fix b)."""
        import nids.capture as cap
        with tempfile.TemporaryDirectory() as td:
            proc = self._fake_proc(poll=1)          # already dead
            with mock.patch.object(cap.subprocess, "Popen",
                                   return_value=proc):
                with self.assertRaises(SystemExit) as cm:
                    cap.DumpcapFileTail("docker0", str(Path(td) / "c.pcap"))
            self.assertIn("rc=1", str(cm.exception))
            proc.terminate.assert_called_once()

    def test_ctor_header_timeout_failure_reaps_child(self):
        """Header never appears -> PcapTailFile(open) raises
        FileNotFoundError; child must still be reaped, not leaked.
        (The 100x0.1s header wait is squashed to keep the test fast.)"""
        import nids.capture as cap
        with tempfile.TemporaryDirectory() as td:
            proc = self._fake_proc(poll=None)       # alive, never writes
            with mock.patch.object(cap.subprocess, "Popen",
                                   return_value=proc), \
                 mock.patch.object(cap.time, "sleep", lambda _s: None):
                with self.assertRaises(OSError):
                    cap.DumpcapFileTail("docker0",
                                        str(Path(td) / "missing" / "c.pcap"))
            proc.terminate.assert_called_once()


class RunLiveProducerExit(unittest.TestCase):
    def test_run_live_pcap_stream_ends_at_eof_reports_stats(self):
        """run_live over a static pcap-stream source: iteration ends at
        EOF (the no-producer analog of the dead-dumpcap path), falls
        through to flush, and the stats carry the new producer_exited
        key (False here — no dumpcap child involved)."""
        from scapy.all import IP, TCP, Raw, wrpcap
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a.pcap"
            wrpcap(str(f), [IP(src="10.0.0.1", dst="10.0.0.99") /
                            TCP(sport=1000, dport=80) / Raw(b"x" * 20)])
            stop = threading.Event()
            stats = run_live("docker0", str(f), _noop_flow, stop)
        self.assertEqual(stats["packets"], 1)
        self.assertIn("producer_exited", stats)
        self.assertFalse(stats["producer_exited"])
        self.assertFalse(stats["interrupted"])


class SweeperJoinBeforeFlush(unittest.TestCase):
    """Robustness 2026-09-28: run_live must JOIN the sweeper thread
    (bounded) before flush_flows — sweep emits a flow after deleting it
    from the session, so an in-flight pass racing the flush emitted the
    same flow twice (emitters "sweep" + "flush" -> duplicate line)."""

    def test_sweep_pass_finishes_before_flush_no_duplicate(self):
        from cicflowmeter.flow_session import FlowSession
        import nids.flow as flow_mod
        from scapy.all import IP, TCP, Raw, wrpcap

        events = []
        sweep_started = threading.Event()
        release = threading.Event()

        def slow_sweep(session, now, on_flow, active_timeout=30.0):
            events.append("sweep_start")
            sweep_started.set()
            release.wait(5.0)        # hold the pass "in-flight"
            events.append("sweep_end")
            return 0

        real_flush = FlowSession.flush_flows

        def recording_flush(inner_self):
            events.append("flush")
            return real_flush(inner_self)

        with tempfile.TemporaryDirectory() as td:
            pcap = Path(td) / "a.pcap"
            wrpcap(str(pcap), [IP(src="10.0.0.1", dst="10.0.0.99") /
                               TCP(sport=1000, dport=80) / Raw(b"x" * 20)])
            payload = pcap.read_bytes()
            fifo = Path(td) / "stream.pcap"
            os.mkfifo(str(fifo))
            stop = threading.Event()
            seen = []
            stats = {}

            def produce():
                with open(str(fifo), "wb") as w:
                    w.write(payload)
                    w.flush()
                    # hold the FIFO open: the reader parks at EOF, so
                    # the run is alive when the sweeper fires (~1 s)
                    self.assertTrue(sweep_started.wait(5.0),
                                    "sweeper never fired")
                    time.sleep(0.1)

            def runner():
                with mock.patch.object(flow_mod, "sweep", slow_sweep), \
                     mock.patch.object(FlowSession, "flush_flows",
                                       recording_flush):
                    stats["r"] = run_live(
                        "lo", str(fifo),
                        lambda d, e: seen.append(e), stop)

            t = threading.Thread(target=runner, daemon=True)
            tw = threading.Thread(target=produce, daemon=True)
            t.start()
            tw.start()
            tw.join(timeout=10.0)
            self.assertFalse(tw.is_alive(), "producer thread stuck")
            release.set()            # the sweep pass may now finish
            t.join(timeout=15.0)
        self.assertFalse(t.is_alive(), "run_live hung on shutdown")
        self.assertEqual(stats["r"]["packets"], 1)
        # the in-flight pass fully returned BEFORE the flush ran
        self.assertEqual(events, ["sweep_start", "sweep_end", "flush"])
        # exactly one emission for the flow — no sweep+flush duplicate
        self.assertEqual(seen, ["flush"])


@unittest.skipUnless(HAVE_DUMPCAP and HAVE_DOCKER0 and HAVE_DOCKER_PEER,
                     "dumpcap, docker0 or docker peer unavailable")
class FileTailLive(unittest.TestCase):
    def test_dumpcap_file_tail_captures_ping_without_drops(self):
        """F3 end-to-end: dumpcap writes to a file; the tail parses while
        the file grows; stop() terminates cleanly (F1 composes here)."""
        from nids.capture import DumpcapFileTail
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "capture.pcap"
            err = Path(td) / "dumpcap.err"
            producer = DumpcapFileTail("docker0", str(cap), err_log=str(err))
            seen = []

            def consume():
                from scapy.all import PcapReader
                with PcapReader(producer.tail) as reader:
                    for p in reader:
                        seen.append(p)

            t = threading.Thread(target=consume, daemon=True)
            t.start()
            subprocess.run(["ping", "-c", "4", "-i", "0.2", "172.17.0.2"],
                           capture_output=True, timeout=15)
            time.sleep(2.0)
            producer.stop()
            t.join(timeout=10.0)
            self.assertFalse(t.is_alive())
            self.assertGreaterEqual(len(seen), 8)   # >=4 echo req+reply
            self.assertTrue(cap.exists())


@unittest.skipUnless(HAVE_DUMPCAP and HAVE_DOCKER0,
                     "dumpcap or docker0 interface unavailable")
class QuietStop(unittest.TestCase):
    def test_run_live_terminates_on_stop_with_no_traffic(self):
        """F1: stop_event must end run_live within seconds on a (near-)
        quiet interface (pre-fix: blocked read hung forever; measured 5/5
        on docker0 during the live validation)."""
        stop = threading.Event()
        done = {}

        def runner():
            done["stats"] = run_live("docker0", None, _noop_flow, stop)

        t = threading.Thread(target=runner, daemon=True)
        t.start()
        time.sleep(2.0)          # let capture start; send no traffic
        stop.set()               # operator stop (SIGTERM equivalent)
        t.join(timeout=10.0)
        self.assertFalse(t.is_alive(),
                         "run_live hung after stop on quiet interface")
        self.assertIn("packets", done["stats"])

    def test_dumpcap_tail_stop_terminates_child(self):
        """F1 mechanism: stop() terminates the dumpcap child, which is
        what EOFs the blocked pipe reader on a quiet interface."""
        d = DumpcapTail("docker0")
        time.sleep(1.0)
        self.assertIsNone(d.proc.poll())
        d.stop()
        for _ in range(50):
            if d.proc.poll() is not None:
                break
            time.sleep(0.1)
        self.assertIsNotNone(d.proc.poll())


if __name__ == "__main__":
    unittest.main()
