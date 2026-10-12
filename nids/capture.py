"""V1.9 capture — live dumpcap/FIFO producers + deterministic replay.

Provenance
# origin:   v13-live-inline/scripts/ingest.py
# source:   DumpcapTail, run_live, run_replay_pcaps
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    imports from nids.flow (module split only); + robustness
#           (2026-09-27): PcapTailFile accepts producer_alive so a dead
#           dumpcap ends the tail (no eternal EOF poll); DumpcapFileTail
#           closes err_log + reaps the child on ctor failure and in stop();
#           run_live closes pcap_stream src and reports producer_exited;
#           + sweeper join (2026-09-28): run_live keeps the sweeper
#           thread and joins it (10 s timeout) after sweeper_stop.set()
#           and BEFORE flush_flows — an in-flight sweep pass reads a
#           flow outside the lock, deletes it, then emits, so a sweep
#           racing the flush emitted the same flow twice (emitters
#           "sweep" + "flush" -> duplicate decision line).
# delta:    leveled logging (2026-10-11, application logging spec):
#           capture.started/capture.stopped INFO (backend, iface,
#           dumpcap pid when one runs); every previously swallowed
#           `except Exception: pass` (producer cleanup, sweeper pass,
#           tail/err-log/src closes) now logs WARNING/DEBUG with the
#           traceback instead of staying silent — stop/flush order,
#           control flow and every return value unchanged.
"""
import logging
import os
import struct
import subprocess
import threading
import time

from scapy.all import PcapReader

from . import logsetup
from .flow import make_session

log = logging.getLogger(__name__)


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
    cannot force drops).

    producer_alive: optional callable polled at EOF (--capture-file F3
    mode). When it turns False (dumpcap crashed / OOM-killed mid-run),
    ONE more read drains whatever was written before death, then read
    returns short — exactly the stop path, so the live run falls through
    to flush/shutdown instead of polling at EOF forever. None (default)
    keeps the legacy behavior: only stop_event ends the tail."""

    POLL_S = 0.02

    def __init__(self, path, stop_event, producer_alive=None):
        self._stop = stop_event
        self._alive = producer_alive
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
            if self._alive is not None and not self._alive():
                # Producer died mid-run: one final read to drain the
                # bytes it wrote before death (a regular-file read
                # returns everything up to EOF in one syscall), then
                # return short — ends PcapReader iteration like stop.
                chunk = self._f.read(n - len(buf))
                if chunk:
                    buf += chunk
                break
            time.sleep(self.POLL_S)
        return buf

    def close(self):
        try:
            self._f.close()
        except Exception:
            log.debug("pcap tail close failed", exc_info=True)


class DumpcapFileTail:
    """F3 producer: dumpcap writes a classic pcap FILE while the consumer
    tails it. stderr is captured to err_log (drop counts finally visible
    instead of /devnull). stop() releases the tail first (drain to EOF)
    and then terminates the child (F1 mechanism). The tail is NOT closed
    here — the consumer may still be draining it."""

    def __init__(self, iface, capture_file, err_log=None):
        self.capture_file = str(capture_file)
        self.tail_stop = threading.Event()
        self._err_h = open(err_log, "ab") if err_log else subprocess.DEVNULL
        self.proc = subprocess.Popen(
            ["dumpcap", "-i", iface, "-P", "-q", "-w", self.capture_file],
            stdout=subprocess.DEVNULL, stderr=self._err_h)
        try:
            for _ in range(100):          # wait for the pcap global header
                if self.proc.poll() is not None:
                    raise SystemExit(DumpcapTail.ABORT.format(
                        err=f"dumpcap exited rc={self.proc.returncode}"))
                if (os.path.exists(self.capture_file)
                        and os.path.getsize(self.capture_file) >= 24):
                    break
                time.sleep(0.1)
            self.tail = PcapTailFile(
                self.capture_file, self.tail_stop,
                # a dead dumpcap must end the tail (crash/OOM mid-run),
                # not poll at EOF forever
                producer_alive=lambda: self.proc.poll() is None)
        except BaseException:
            # Ctor failed after Popen (dumpcap exited during the header
            # wait -> SystemExit, or the header never appeared and the
            # tail open raised): never leak the child or the err log
            # handle. stop() cannot be used — self.tail may not exist.
            try:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            except Exception:
                log.warning("dumpcap cleanup failed", exc_info=True)
            self._close_err_h()
            raise

    def _close_err_h(self):
        """Idempotent close of the err_log handle (DEVNULL is an fd int,
        never a real file — leave it)."""
        if self._err_h is not subprocess.DEVNULL:
            try:
                self._err_h.close()
            except Exception:
                log.debug("err log close failed", exc_info=True)
            self._err_h = subprocess.DEVNULL

    def stop(self):
        self.tail_stop.set()          # drain, then EOF the reader
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self._close_err_h()           # leak fix: err_log was never closed


def run_replay_pcaps(pcaps, on_flow) -> dict:
    """V0.1 code path exactly: per-pcap session, PcapReader loop, EOF flush."""
    log.info("capture started",
             extra=logsetup.ev("capture.started", backend="pcap-file"))
    packets = 0
    for pcap in pcaps:
        session = make_session(on_flow)
        with PcapReader(str(pcap)) as reader:
            for pkt in reader:
                session.process(pkt)
                packets += 1
        session.output_writer.emitter = "flush"
        session.flush_flows()
    log.info("capture stopped",
             extra=logsetup.ev("capture.stopped", backend="pcap-file",
                               packets=packets))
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
    backend = ("fifo" if pcap_stream
               else "dumpcap-file" if capture_file else "dumpcap")
    cap_started = {"backend": backend, "iface": iface}
    if dumpcap is not None:
        cap_started["dumpcap_pid"] = dumpcap.proc.pid
    log.info("capture started",
             extra=logsetup.ev("capture.started", **cap_started))

    def sweeper():
        while not sweeper_stop.wait(1.0):
            try:
                from .flow import sweep
                sweep(session, time.time(), on_flow)
            except Exception:
                log.warning("sweep pass failed", exc_info=True)

    sweeper_thread = threading.Thread(target=sweeper, daemon=True)
    sweeper_thread.start()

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
            log.debug("capture src close failed", exc_info=True)

    threading.Thread(target=watchdog, daemon=True).start()
    packets = 0
    interrupted = False
    producer_exited = False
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
        # Sweeper join (2026-09-28): an in-flight sweep pass must fully
        # finish BEFORE flush_flows — sweep reads a flow outside the
        # lock, deletes it, then emits, so a sweep racing the flush
        # emitted the same flow twice (emitters "sweep" and "flush").
        # Bounded join: a stuck sweep must never hang shutdown.
        sweeper_thread.join(timeout=10.0)
        # Dead-producer detection must run BEFORE stop(): an operator stop
        # terminates the child too, which would look identical to a crash.
        # producer_exited == child gone + no operator stop requested.
        producer_exited = (dumpcap is not None
                           and dumpcap.proc.poll() is not None
                           and not stop_event.is_set())
        interrupted = interrupted or producer_exited
        session.output_writer.emitter = "flush"
        session.flush_flows()
        if dumpcap is not None:
            dumpcap.stop()
        try:
            src.close()       # pcap_stream mode: only the watchdog closed
        except Exception:     # this before — close here too (idempotent)
            log.debug("capture src close failed", exc_info=True)
    log.info("capture stopped",
             extra=logsetup.ev("capture.stopped", backend=backend,
                               iface=iface, packets=packets))
    return {"packets": packets, "interrupted": interrupted,
            "producer_exited": producer_exited}
