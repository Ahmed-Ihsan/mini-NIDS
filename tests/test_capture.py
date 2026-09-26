"""F1/F3 capture lifecycle tests (live validation follow-ups 2026-09-20).

F1: SIGTERM on a quiet interface must terminate the run (the watchdog
must unblock the dumpcap-pipe reader even with zero in-flight packets).
F3: the file-tail producer must keep dumpcap unblocked at any consumer
speed (no drop-inducing backpressure) and parse a growing pcap.

Real-capture tests are skipped when dumpcap/docker0 is unavailable.
"""
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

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
