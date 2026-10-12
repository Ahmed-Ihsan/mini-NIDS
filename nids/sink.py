"""V1.10 incident syslog sink — one syslog message per closed incident.

Provenance
# origin:   new — V1.10 incident egress (no research equivalent)
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-10-03, spec B6). Forwards every closed
#           incident to the LOCAL syslog daemon as ONE message whose
#           body is exactly the incidents.jsonl record serialized with
#           json.dumps(record, sort_keys=True), at facility LOG_USER
#           and level WARNING (PRI <12> — incidents are alerts an
#           operator must notice; ERROR/CRITICAL are reserved for the
#           sink's own failures and would over-page). OFF by default:
#           the sink exists only when --syslog PATH is given. Hard
#           rails: submit() runs under the aggregator's lock, so it
#           NEVER blocks (O(1) enqueue), never does I/O (the JSON
#           encoding happens on the sender thread), never raises, and
#           must never fail the aggregator — whose on_close wrapper
#           additionally swallows anything. Handler failures are
#           COUNTED, never printed: logging's own handleError swallows
#           and prints, so the sink overrides it to re-raise (a dead
#           socket must count in `send_errors`, not inflate `sent`
#           with undelivered messages nor spam stderr per incident).
#           Memory is bounded: the
#           queue is a deque capped at QUEUE_CAP (1,000); when full the
#           OLDEST record is dropped and counted, so a dead or slow
#           syslog socket can lose forwarding evidence (counted in
#           `dropped`) but can never grow memory or stall detection.
#           Exactly ONE daemon sender thread serializes and emits
#           through a logging.Logger + SysLogHandler (injectable for
#           tests); any handler exception is counted (`send_errors`)
#           and never propagated; the thread keeps running. stop() is
#           idempotent and bounded by its timeout — a hung handler
#           delays shutdown by at most timeout_s, never forever. The
#           `pending_at_stop` counter is the queue length at the
#           moment stop() was requested (a record already handed to a
#           hanging emit is not counted — it is in flight, not
#           queued). Webhook/remote egress is out of scope (V1.10).
#           Spec:
#           docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md §5 B6.
#           Contract: PRODUCT_CONTRACTS.md section 8.1.
#           2026-10-11 (application logging): the module logger
#           nids.sink (NOT the per-instance syslog logger, which stays
#           isolated with propagate=False) logs sink.started and
#           sink.stopped (sent/dropped/send_errors) at DEBUG, and a
#           failed handler close at DEBUG. Egress behaviour unchanged.
"""
import json
import logging
import logging.handlers
import socket
import threading
from collections import deque

from . import logsetup

log = logging.getLogger(__name__)

QUEUE_CAP = 1000                 # drop-oldest bound — the only state
                                 # that grows, and it does not grow
SYSLOG_LEVEL = logging.WARNING   # PRI <12> with facility LOG_USER
STOP_TIMEOUT_S = 5.0             # bounded shutdown default


def make_syslog_handler(path):
    """The REAL handler factory: logging's SysLogHandler on the local
    syslog socket (e.g. /dev/log), facility LOG_USER. A missing or
    unusable PATH fails LOUDLY here (OSError) — since Python 3.13
    SysLogHandler swallows connect errors at construction and retries
    lazily at emit, so the probe below is what lets the CLI refuse a
    dead --syslog target BEFORE the scorer load instead of starting a
    run that silently never forwards."""
    target = str(path)
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        probe.connect(target)
    except OSError as e:
        raise OSError("syslog socket %s is not usable: %s"
                      % (target, e)) from e
    finally:
        probe.close()
    return logging.handlers.SysLogHandler(
        address=target,
        facility=logging.handlers.SysLogHandler.LOG_USER)


def _re_raise(record):
    """handleError replacement: re-raise the exception being handled.
    logging.Handler.handleError is ALWAYS called from inside the
    handler's own `except Exception:` block (SysLogHandler.emit wraps
    its send), so a bare `raise` sends the failure back into the
    sink's counting branch — instead of the logging default of
    printing "--- Logging error ---" to stderr while `sent` increments
    for a message that was never delivered. (If ever called with no
    active exception it raises RuntimeError — still counted, still
    never printed.)"""
    raise


class IncidentSyslogSink:
    """Bounded, non-blocking syslog forwarder for closed incidents.

    Lifecycle: construct (starts the ONE daemon sender thread) ->
    submit() per closed incident -> stop(timeout_s) at run end
    (drains, bounded, idempotent). The handler is injectable (a
    logging.Handler instance or a zero-arg factory) so tests never
    touch /dev/log, the network or root."""

    def __init__(self, target, handler=None, queue_cap=QUEUE_CAP,
                 level=SYSLOG_LEVEL):
        self.target = str(target)
        self.queue_cap = int(queue_cap)
        self.level = int(level)
        if handler is None:
            self._handler = make_syslog_handler(self.target)
        elif isinstance(handler, logging.Handler):
            self._handler = handler
        elif callable(handler):
            h = handler()
            if not isinstance(h, logging.Handler):
                raise TypeError(
                    "handler factory must return a logging.Handler, "
                    "got %r" % (type(h),))
            self._handler = h
        else:
            raise TypeError(
                "handler must be a logging.Handler or a zero-arg "
                "factory, got %r" % (type(handler),))
        # handler-internal failures must be visible to _emit: real
        # handlers swallow their own send errors into handleError
        # (stderr print, no exception), which would count undelivered
        # messages as `sent` and keep `send_errors` at 0 forever
        self._handler.handleError = _re_raise
        # a plain deque: submit() does the counted drop-oldest at the cap
        # (a maxlen here would double-bound it and drop silently/uncounted)
        self._queue = deque()
        self._cond = threading.Condition()
        self._sent = 0
        self._dropped = 0
        self._send_errors = 0
        self._pending_at_stop = 0
        self._stopped = False
        # a fresh logger per sink instance: handlers never leak between
        # runs/tests, and nothing reaches the root logger
        self._logger = logging.getLogger("nids.incident_sink.%x"
                                         % id(self))
        self._logger.setLevel(self.level)
        self._logger.propagate = False
        self._handler.setLevel(self.level)
        self._logger.addHandler(self._handler)
        self._thread = threading.Thread(
            target=self._run, name="nids-incident-syslog", daemon=True)
        self._thread.start()
        log.debug("sink started", extra=logsetup.ev(
            "sink.started", target=self.target, queue_cap=self.queue_cap))

    # -- submit (hot path: aggregator lock is held) --------------------
    def submit(self, record):
        """Enqueue one closed incident record. Non-blocking, O(1),
        never raises, no encoding, no I/O. When the queue is full the
        OLDEST record is dropped and counted; after stop() the record
        is dropped and counted too (the sender no longer drains)."""
        try:
            with self._cond:
                if self._stopped:
                    self._dropped += 1
                    return
                if len(self._queue) >= self.queue_cap:
                    self._queue.popleft()          # drop OLDEST
                    self._dropped += 1
                self._queue.append(record)
                self._cond.notify()
        except Exception:                          # last resort: the
            pass                                   # caller holds a lock

    # -- sender thread --------------------------------------------------
    def _run(self):
        while True:
            with self._cond:
                while not self._queue and not self._stopped:
                    self._cond.wait()
                if not self._queue:
                    return                 # stopped and fully drained
                record = self._queue.popleft()
            self._emit(record)             # I/O strictly OUTSIDE the lock

    def _emit(self, record):
        """Serialize and send ONE record. Any failure is counted and
        never propagated; the sender keeps running."""
        try:
            body = json.dumps(record, sort_keys=True)
            self._logger.log(self.level, body)
            with self._cond:
                self._sent += 1
        except Exception:
            with self._cond:
                self._send_errors += 1

    # -- shutdown / metrics ---------------------------------------------
    def stop(self, timeout_s=STOP_TIMEOUT_S):
        """Signal the sender to drain its queue and exit, then wait at
        most timeout_s (a hung handler delays shutdown by at most
        timeout_s — never forever). Idempotent."""
        with self._cond:
            if self._stopped:
                return
            self._stopped = True
            self._pending_at_stop = len(self._queue)
            self._cond.notify_all()
        if self._thread.is_alive():
            self._thread.join(timeout=max(float(timeout_s), 0.0))
        try:
            self._handler.close()
        except Exception:
            log.debug("syslog handler close failed", exc_info=True)
        s = self.summary()
        log.debug("sink stopped", extra=logsetup.ev(
            "sink.stopped", sent=s["sent"], dropped=s["dropped"],
            send_errors=s["send_errors"],
            pending_at_stop=s["pending_at_stop"]))

    def summary(self):
        """live_report.json `alert_sink` block (present only when the
        sink is enabled)."""
        with self._cond:
            return {
                "enabled": True,
                "target": self.target,
                "queue_cap": self.queue_cap,
                "sent": self._sent,
                "dropped": self._dropped,
                "send_errors": self._send_errors,
                "pending_at_stop": self._pending_at_stop,
            }
