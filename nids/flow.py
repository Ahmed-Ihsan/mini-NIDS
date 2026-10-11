"""V1.9 flow engine — cicflowmeter FlowSession wiring + D9 idle sweeper.

Provenance
# origin:   v13-live-inline/scripts/ingest.py
# source:   ACTIVE_TIMEOUT_S, HookWriter, make_session, sweep()
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    sweep() per-flow isolation (2026-09-27): an unreadable flow
#           (get_data/attribute raise) is dropped from the session under
#           the lock + reported on stderr, instead of aborting the whole
#           pass — a poisoned flow left in place made EVERY later sweep
#           abort at the same key (idle flows never emitted again).
#           Module split note: DumpcapTail/run_live/run_replay_pcaps live
#           in nids.capture; FlowSession import here.
# delta:    sweep() single ownership (2026-09-28, spec A1): the idle
#           decision AND the pop now happen inside ONE _lock hold, before
#           get_data() — a flow still in session.flows while get_data()
#           runs could be emitted by cicflowmeter's own GC in that window
#           (measured: 484 duplicate keys / 4 h live run, 483 gc+sweep).
# delta:    leveled logging (2026-10-11, application logging spec): the
#           dropped-flow stderr print becomes a WARNING record on the
#           module logger (nids.flow), same text — sweep behaviour and
#           every emission unchanged.
"""
import logging
import os

from cicflowmeter.flow_session import FlowSession

log = logging.getLogger(__name__)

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
    """D9 live sweep: emit flows idle > 30s (or longer than 30s). GC mechanics.
    Per-flow isolation: a failure on ONE flow (unreadable state, raising
    get_data, raising hook) must not abort the whole pass — the poisoned
    flow is removed from session.flows (under _lock) so every later sweep
    no longer dies at the same key, and the sweep moves on.
    Single ownership (2026-09-28): decide AND pop under _lock, THEN
    read/emit — while get_data() runs the key is already gone, so
    cicflowmeter's GC can never emit the same flow (spec A1)."""
    with session._lock:
        keys = list(session.flows.keys())
    n = 0
    for k in keys:
        swept = None
        try:
            with session._lock:
                flow = session.flows.get(k)
                if (flow is not None
                        and ((now - flow.latest_timestamp) > active_timeout
                             or flow.duration > active_timeout)):
                    swept = session.flows.pop(k, None)
            if swept is not None:
                data = swept.get_data(None)
                HookWriter(on_flow, "sweep").write(data)
                n += 1
        except Exception as e:
            # Drop the unreadable flow (already popped when get_data or
            # the hook raised) or it poisons every subsequent sweep.
            with session._lock:
                if k in session.flows:
                    del session.flows[k]
            log.warning("NIDS: sweep dropped unreadable flow %s: %r", k, e)
    return n
