"""V1.9 capture — live dumpcap/FIFO producers + deterministic replay.

Provenance
# origin:   v13-live-inline/scripts/ingest.py
# source:   DumpcapTail, run_live, run_replay_pcaps
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    imports from nids.flow (module split only); behavior unchanged.
"""
import os
import struct
import subprocess
import threading
import time

from scapy.all import PcapReader

from .flow import make_session


class DumpcapTail:
    """Production live producer: dumpcap classic-pcap stream on stdout (D21)."""

    ABORT = ("ERROR: live capture unavailable ({err}).\n"
             "  dumpcap must be executable (group 'wireshark') with file caps "
             "cap_net_admin,cap_net_raw=ep.\n"
             "  Unprivileged alternative (spec D21): pace a pcap through a FIFO "
             "and pass --pcap-stream <fifo>.")

    def __init__(self, iface: str):
        try:
            self.proc = subprocess.Popen(
                ["dumpcap", "-i", iface, "-P", "-q", "-w", "-"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError as e:
            raise SystemExit(self.ABORT.format(err=e))

    def stream(self):
        if self.proc.poll() is not None:
            raise SystemExit(self.ABORT.format(
                err=f"dumpcap exited rc={self.proc.returncode}"))
        return self.proc.stdout

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


class PcapTailFile:
    """F3 — blocking tail reader over a pcap FILE that a producer keeps
    appending to. read(n) returns exactly n bytes once they exist: at EOF
    with the producer still running it polls; after stop_event it returns
    short, which ends PcapReader iteration cleanly (len(hdr) < 16). The
    writer is never backpressured — the file IS the buffer (measured:
    pipe consumers drop 20-30% at 60-100k pps bursts; a file consumer
    cannot force drops)."""

    POLL_S = 0.02

    def __init__(self, path, stop_event):
        self._stop = stop_event
        self._f = open(path, "rb", buffering=0)

    def read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self._f.read(n - len(buf))
            if chunk:
                buf += chunk
                continue
            if self._stop.is_set():
                break
            time.sleep(self.POLL_S)
        return buf

    def close(self):
        try:
            self._f.close()
        except Exception:
            pass


class DumpcapFileTail:
    """F3 producer: dumpcap writes a classic pcap FILE while the consumer
    tails it. stderr is captured to err_log (drop counts finally visible
    instead of /devnull). stop() releases the tail first (drain to EOF)
    and then terminates the child (F1 mechanism)."""

    def __init__(self, iface, capture_file, err_log=None):
        self.capture_file = str(capture_file)
        self.tail_stop = threading.Event()
        self._err_h = open(err_log, "ab") if err_log else subprocess.DEVNULL
        self.proc = subprocess.Popen(
            ["dumpcap", "-i", iface, "-P", "-q", "-w", self.capture_file],
            stdout=subprocess.DEVNULL, stderr=self._err_h)
        for _ in range(100):          # wait for the pcap global header
            if self.proc.poll() is not None:
                raise SystemExit(DumpcapTail.ABORT.format(
                    err=f"dumpcap exited rc={self.proc.returncode}"))
            if (os.path.exists(self.capture_file)
                    and os.path.getsize(self.capture_file) >= 24):
                break
            time.sleep(0.1)
        self.tail = PcapTailFile(self.capture_file, self.tail_stop)

    def stop(self):
        self.tail_stop.set()          # drain, then EOF the reader
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def run_replay_pcaps(pcaps, on_flow) -> dict:
    """V0.1 code path exactly: per-pcap session, PcapReader loop, EOF flush."""
    packets = 0
    for pcap in pcaps:
        session = make_session(on_flow)
        with PcapReader(str(pcap)) as reader:
            for pkt in reader:
                session.process(pkt)
                packets += 1
        session.output_writer.emitter = "flush"
        session.flush_flows()
    return {"packets": packets}


def run_live(iface, pcap_stream, on_flow, stop_event,
             capture_file=None, err_log=None) -> dict:
    """Live assembly: pcap-stream tail -> session; D9 sweeper thread; clean stop.
    F3: with capture_file set, dumpcap writes a pcap FILE (no pipe
    backpressure, no burst drops) and the consumer tails it."""
    session = make_session(on_flow)
    dumpcap = None
    if pcap_stream:
        src = open(pcap_stream, "rb", buffering=0)
    elif capture_file:
        dumpcap = DumpcapFileTail(iface, capture_file, err_log=err_log)
        src = dumpcap.tail
    else:
        dumpcap = DumpcapTail(iface)
        src = dumpcap.stream()
    sweeper_stop = threading.Event()

    def sweeper():
        while not sweeper_stop.wait(1.0):
            try:
                from .flow import sweep
                sweep(session, time.time(), on_flow)
            except Exception:
                pass

    threading.Thread(target=sweeper, daemon=True).start()

    # Watchdog: dumpcap's stdout is block-buffered, so a read() can stall long
    # after stop_event fires. On stop, terminate the dumpcap child — the
    # closing write end EOFs the blocked read and the loop unwinds to the
    # normal flush/shutdown path. (F1, live validation 2026-09-20:
    # src.close() alone cannot unblock a reader blocked inside read() on
    # a quiet interface — the run then hung forever, measured 5/5.)
    def watchdog():
        stop_event.wait()
        if dumpcap is not None:
            dumpcap.stop()
        try:
            src.close()
        except Exception:
            pass

    threading.Thread(target=watchdog, daemon=True).start()
    packets = 0
    interrupted = False
    try:
        with PcapReader(src) as reader:
            for pkt in reader:
                if stop_event.is_set():
                    interrupted = True
                    break
                session.process(pkt)
                packets += 1
    except (ValueError, OSError, struct.error):
        interrupted = True   # stream closed/short by the watchdog on stop
    finally:
        sweeper_stop.set()
        session.output_writer.emitter = "flush"
        session.flush_flows()
        if dumpcap is not None:
            dumpcap.stop()
    return {"packets": packets, "interrupted": interrupted}
