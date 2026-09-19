"""V1.9 capture — live dumpcap/FIFO producers + deterministic replay.

Provenance
# origin:   v13-live-inline/scripts/ingest.py
# source:   DumpcapTail, run_live, run_replay_pcaps
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    imports from nids.flow (module split only); behavior unchanged.
"""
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


def run_live(iface, pcap_stream, on_flow, stop_event) -> dict:
    """Live assembly: pcap-stream tail -> session; D9 sweeper thread; clean stop."""
    session = make_session(on_flow)
    dumpcap = None
    if pcap_stream:
        src = open(pcap_stream, "rb", buffering=0)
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
    # after stop_event fires. On stop, force-close the stream — the blocked
    # read raises and the loop unwinds to the normal flush/shutdown path.
    def watchdog():
        stop_event.wait()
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
    except (ValueError, OSError):
        interrupted = True   # stream closed by the watchdog on stop
    finally:
        sweeper_stop.set()
        session.output_writer.emitter = "flush"
        session.flush_flows()
        if dumpcap is not None:
            dumpcap.stop()
    return {"packets": packets, "interrupted": interrupted}
