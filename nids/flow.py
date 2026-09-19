"""V1.9 flow engine — cicflowmeter FlowSession wiring + D9 idle sweeper.

Provenance
# origin:   v13-live-inline/scripts/ingest.py
# source:   ACTIVE_TIMEOUT_S, HookWriter, make_session, sweep()
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    none (behavioral) — module split only (DumpcapTail/run_live/
#           run_replay_pcaps live in nids.capture; FlowSession import here).
"""
import os

from cicflowmeter.flow_session import FlowSession

ACTIVE_TIMEOUT_S = 30.0   # D9 flow timeout


class HookWriter:
    """cicflowmeter OutputWriter duck-type routing every write-out to a hook."""

    def __init__(self, on_flow, emitter="gc"):
        self.on_flow = on_flow
        self.emitter = emitter

    def write(self, data: dict) -> None:
        self.on_flow(data, self.emitter)


def make_session(on_flow) -> FlowSession:
    session = FlowSession(output_mode="csv", output=os.devnull)
    session.output_writer = HookWriter(on_flow, "gc")
    return session


def sweep(session, now: float, on_flow,
          active_timeout: float = ACTIVE_TIMEOUT_S) -> int:
    """D9 live sweep: emit flows idle > 30s (or longer than 30s). GC mechanics."""
    with session._lock:
        keys = list(session.flows.keys())
    n = 0
    for k in keys:
        with session._lock:
            flow = session.flows.get(k)
        if flow is None:
            continue
        if ((now - flow.latest_timestamp) > active_timeout
                or flow.duration > active_timeout):
            data = flow.get_data(None)
            with session._lock:
                if k in session.flows:
                    del session.flows[k]
            HookWriter(on_flow, "sweep").write(data)
            n += 1
    return n
