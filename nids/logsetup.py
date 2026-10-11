"""V1.11 application logging — leveled app log to stderr + per-run JSONL file.

Provenance
# origin:   new — application logging (no research equivalent)
# source:   n/a
# baseline: 235240e55bbb32cf13d37a6e8c9b942fa7c762b0
# delta:    new module (2026-10-11, application logging spec). Gives
#           nids/ and the engine sidecar leveled, module-named logging
#           without changing any decision or existing output:
#           - configure(): idempotent setup of the "<app>" logger tree
#             (root propagate=False, --log-debug modules, the gated
#             "<app>.flow.trace" logger) and CRITICAL excepthook
#             wrappers for sys/threading (chained to the previous hook);
#           - a bounded queue handler so callers NEVER block: overflow
#             drops the record, counts it in dropped() and surfaces one
#             rate-limited (OVERFLOW_WARN_S) WARNING straight on the
#             console;
#           - one listener-side router fanning each record out to the
#             stderr console line format and — after attach_run_dir() —
#             a rotating app.jsonl whose records follow schema v1
#             (sort_keys, repr() fallback: the formatter never raises).
#             Records emitted before attach sit in a bounded deque that
#             drains into the file; a file-handler OSError disables the
#             file (one ERROR on the console) while console logging and
#             the pipeline continue;
#           - resolve_options(): flag > env (NIDS_LOG_*) > default;
#           - shutdown(): bounded drain, the `logsetup.shutdown`
#             record (only once a run dir is attached — it closes the
#             run's file/journald story) with the dropped total,
#             handlers closed, hooks restored, the app logger's
#             propagation restored to True (review 2026-10-12: a
#             configure()/shutdown() cycle in one process must not
#             leave nids records silently swallowed).
#           Logs go to stderr only — stdout is never touched. Spec:
#           docs/superpowers/specs/2026-10-11-application-logging-design.md
"""
import json
import logging
import logging.handlers
import queue
import sys
import threading
import time
import traceback
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence, TextIO

QUEUE_SIZE = 50000              # bounded queue — overflow drops, never blocks
BUFFER_SIZE = 10000             # pre-attach deque cap (oldest records dropped)
MAX_BYTES_PER_MB = 1024 * 1024
OVERFLOW_WARN_S = 60.0          # min spacing between queue-overflow WARNINGs
SENTINEL_RETRY_S = 0.001        # pause between full-queue sentinel retries
SCHEMA_VERSION = 1
DEFAULT_LEVEL = "INFO"
DEFAULT_MAX_MB = 50
DEFAULT_BACKUPS = 5
DEFAULT_FILENAME = "app.jsonl"
SHUTDOWN_TIMEOUT_S = 2.0
APPS = ("nids", "engine")

# module state — one logging setup per process; configure()/shutdown()
# own every variable below
_CTX = {"app": None, "run_id": None, "mode": None}
_dropped = 0                    # records lost to queue overflow
_handler_errors = 0             # handler/format failures (counted, not printed)
_overflow_last_warn = 0.0
_router = None
_listener = None
_queue_handler = None
_file_enabled = True
_debug_modules = ()             # loggers configure() forced to DEBUG
_max_bytes = DEFAULT_MAX_MB * MAX_BYTES_PER_MB
_backups = DEFAULT_BACKUPS
_prev_sys_hook = None
_prev_thread_hook = None
_overflow_lock = threading.Lock()


def ev(event: str, **fields) -> dict:
    """The extra= payload for a structured record: event key + fields."""
    return {"event": event, "fields": fields}


def resolve_options(cli_level: str | None, cli_debug: str | None,
                    cli_trace: bool,
                    env: Mapping[str, str]) -> tuple[str, list[str], bool]:
    """Flag > env (NIDS_LOG_LEVEL / NIDS_LOG_DEBUG / NIDS_LOG_TRACE=1)
    > default. Returns (level, debug_modules, trace)."""
    level = str(cli_level if cli_level is not None
                else env.get("NIDS_LOG_LEVEL") or DEFAULT_LEVEL).upper()
    raw_debug = (cli_debug if cli_debug is not None
                 else env.get("NIDS_LOG_DEBUG") or "")
    modules = [m.strip() for m in raw_debug.split(",") if m.strip()]
    trace = bool(cli_trace) or env.get("NIDS_LOG_TRACE") == "1"
    return level, modules, trace


# ------------------------------------------------------------- formatters


def _record_event(record: logging.LogRecord) -> str:
    """Schema v1 event key: the ev() one, or logger+".log" by default."""
    return getattr(record, "event", None) or record.name + ".log"


def _iso_utc_ms(created: float, msecs: float) -> str:
    """ISO-8601 UTC with milliseconds and a literal Z (schema v1 ts)."""
    dt = datetime.fromtimestamp(created, tz=timezone.utc)
    return "%s.%03dZ" % (dt.strftime("%Y-%m-%dT%H:%M:%S"), int(msecs))


def _json_safe(value):
    """repr() fallback for one value — a bad extra (set, bytes, NaN,
    object) must never break the record; NaN becomes the string "nan"."""
    try:
        json.dumps(value, allow_nan=False)
        return value
    except (TypeError, ValueError):
        return repr(value)


def _dumps(payload: dict) -> str:
    try:
        return json.dumps(payload, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        return json.dumps({k: _json_safe(v) for k, v in payload.items()},
                          sort_keys=True, allow_nan=False)


def _exc_payload(record: logging.LogRecord) -> dict | None:
    info = record.exc_info
    if not info or info[0] is None:
        return None
    return {"type": info[0].__name__,
            "message": str(info[1]),
            "traceback": "".join(
                traceback.format_exception(*info)).rstrip("\n")}


class _JsonFormatter(logging.Formatter):
    """One JSON object per line — app.jsonl schema v1. sort_keys=True;
    never raises into the handler (a failure degrades to a minimal
    record instead of losing the line)."""

    def format(self, record: logging.LogRecord) -> str:
        try:
            return _dumps(self._payload(record))
        except Exception:
            return _dumps({"ts": _iso_utc_ms(time.time(), 0.0),
                           "level": record.levelname,
                           "logger": record.name,
                           "msg": "<format error>",
                           "schema": SCHEMA_VERSION})

    def _payload(self, record: logging.LogRecord) -> dict:
        payload = {
            "ts": _iso_utc_ms(record.created, record.msecs),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "event": _record_event(record),
            "app": getattr(record, "app", None),
            "run_id": getattr(record, "run_id", None),
            "mode": getattr(record, "mode", None),
            "pid": record.process,
            "thread": record.threadName,
            "schema": SCHEMA_VERSION,
        }
        exc = _exc_payload(record)
        if exc is not None:
            payload["exc"] = exc
        payload.update(getattr(record, "fields", {}) or {})
        return payload


def _console_value(value) -> str:
    return value if isinstance(value, str) else repr(value)


class _ConsoleFormatter(logging.Formatter):
    """Human/journald line: `HH:MM:SS.mmm LEVEL logger event msg k=v`.
    The event is omitted when it is the logger+".log" default; a
    traceback follows on its own lines."""

    def format(self, record: logging.LogRecord) -> str:
        stamp = "%s.%03d" % (time.strftime(
            "%H:%M:%S", time.gmtime(record.created)), int(record.msecs))
        line = "%s %-5s %-17s" % (stamp, record.levelname, record.name)
        event = _record_event(record)
        if event != record.name + ".log":
            line += " " + event
        line += " " + record.getMessage()
        for key, value in (getattr(record, "fields", {}) or {}).items():
            line += " %s=%s" % (key, _console_value(value))
        if record.exc_info and record.exc_info[0] is not None:
            line += "\n" + "".join(
                traceback.format_exception(*record.exc_info)).rstrip("\n")
        return line


# ------------------------------------------------- handlers / infrastructure


def _quiet_handle_error(record) -> None:
    """logging.Handler.handleError replacement: count, never print
    (spec §9) — a failed handler must neither spam stderr nor raise
    into the listener thread. Assigned as an INSTANCE attribute, so it
    is called unbound: the single parameter IS the record (same as
    sink.py's _re_raise)."""
    global _handler_errors
    _handler_errors += 1


def _re_raise_handle_error(record) -> None:
    """handleError replacement for the FILE handler: re-raise the
    failure being handled (handleError always runs inside the
    handler's own except block, so a bare raise works). Silence here
    would leave a dead file handler quietly eating records all run —
    the router must see the failure to disable the file. Assigned as
    an INSTANCE attribute, hence no self in the signature."""
    raise


class _StderrProxy:
    """Stream stand-in resolving sys.stderr at WRITE time —
    contextlib.redirect_stderr (tests) and embedding code keep working
    after configure() captured the stream."""

    def write(self, s: str) -> int:
        return sys.stderr.write(s)

    def flush(self) -> None:
        sys.stderr.flush()


def _make_console_handler(stream: TextIO | None) -> logging.StreamHandler:
    handler = logging.StreamHandler(
        stream if stream is not None else _StderrProxy())
    handler.setFormatter(_ConsoleFormatter())
    handler.handleError = _quiet_handle_error
    return handler


class _BoundedQueueHandler(logging.handlers.QueueHandler):
    """put_nowait-only queue handler: a slow listener must never slow
    the pipeline. On overflow the record is dropped and counted; the
    overflow WARNING goes straight to the console — never through the
    queue that just overflowed, and never through handler locks the
    listener thread may be holding."""

    def enqueue(self, record) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            self._drop(record)

    def _drop(self, record) -> None:
        global _dropped, _overflow_last_warn
        with _overflow_lock:
            _dropped += 1
            due = time.monotonic() - _overflow_last_warn >= OVERFLOW_WARN_S
            if due:
                _overflow_last_warn = time.monotonic()
        if due and _router is not None:
            _router.warn_overflow(_dropped)

    def prepare(self, record):
        # Snapshot the run context at emit time, so records that entered
        # the queue pre-attach keep run_id/mode None in the file. exc_info
        # is deliberately kept: the queue is in-process (no pickling) and
        # the JSON formatter needs it on the listener side.
        record.app = _CTX["app"]
        record.run_id = _CTX["run_id"]
        record.mode = _CTX["mode"]
        record.msg = record.getMessage()
        record.args = None
        return record


class _Router(logging.Handler):
    """The single listener-side handler: fans one queued record out to
    the console (stderr) and, once a run dir is attached, the rotating
    JSON file. Until attach it keeps records in a bounded deque that
    drains into the file, so the file contains the full startup story.
    The file handler re-raises its own failures (handleError), so ANY
    failure here disables the file for the rest of the run — one ERROR
    on the console; console logging and the pipeline go on."""

    def __init__(self, console_handler):
        super().__init__()
        self._console = console_handler
        self._file = None
        self._attached = False
        self._pre_attach = deque(maxlen=BUFFER_SIZE)

    def emit(self, record) -> None:
        if not self._attached:
            self._pre_attach.append(record)
        if self._console is not None:
            self._console.handle(record)
        file_handler = self._file
        if file_handler is not None:
            try:
                file_handler.handle(record)
            except Exception as e:
                self._disable_file(e)

    def attach_file(self, file_handler) -> None:
        self._file = file_handler
        self._attached = True
        while self._pre_attach:
            record = self._pre_attach.popleft()
            try:
                file_handler.handle(record)
            except Exception as e:
                self._disable_file(e)
                break

    def warn_overflow(self, total_dropped: int) -> None:
        """Rate-limited overflow WARNING direct to the console —
        bypassing emit()/handle() locks, best-effort by design."""
        if self._console is None:
            return
        record = logging.LogRecord(
            _CTX["app"] + ".logsetup", logging.WARNING, __file__, 0, "%s",
            ("log queue overflow — dropped %d records so far"
             % total_dropped,), None)
        try:
            self._console.emit(record)
        except Exception:
            pass

    def _disable_file(self, err) -> None:
        self._file = None
        if self._console is None:
            return
        record = logging.LogRecord(
            _CTX["app"] + ".logsetup", logging.ERROR, __file__, 0, "%s",
            ("app log file disabled: %s" % (err,),), None)
        try:
            self._console.emit(record)
        except Exception:
            pass

    def close_handlers(self) -> None:
        for handler in (self._console, self._file):
            if handler is not None:
                try:
                    handler.close()
                except Exception:
                    pass


class _Listener(logging.handlers.QueueListener):
    """QueueListener with a bounded stop: the stdlib stop() joins the
    monitor thread without a timeout — a hung handler must delay
    process exit by at most timeout_s, never forever. The sentinel is
    retried while the queue is full (the monitor keeps draining)."""

    def stop(self, timeout_s: float | None = None) -> None:
        thread = getattr(self, "_thread", None)
        if thread is None or not thread.is_alive():
            return
        budget = SHUTDOWN_TIMEOUT_S if timeout_s is None else max(
            float(timeout_s), 0.0)
        deadline = time.monotonic() + budget
        self._enqueue_sentinel_until(deadline)
        thread.join(max(deadline - time.monotonic(), 0.0))

    def _enqueue_sentinel_until(self, deadline: float) -> None:
        while True:
            try:
                self.enqueue_sentinel()
                return
            except queue.Full:
                if time.monotonic() >= deadline:
                    return              # bounded bail-out — never forever
                time.sleep(SENTINEL_RETRY_S)


# ----------------------------------------------------------- public API


def _check_app(app: str) -> None:
    if app not in APPS:
        raise ValueError("unknown app: %s" % (app,))


def _level_number(level: str) -> int:
    number = logging.getLevelNamesMapping().get(str(level).upper())
    if number is None:
        raise ValueError("unknown level: %s" % (level,))
    return number


def _install_hooks(app: str) -> None:
    """Wrap sys.excepthook / threading.excepthook: log the uncaught
    exception at CRITICAL (with traceback), then chain to the previous
    hook so default behaviour is preserved."""
    global _prev_sys_hook, _prev_thread_hook
    log = logging.getLogger(app + ".logsetup")
    prev_sys, prev_thread = sys.excepthook, threading.excepthook

    def _sys_hook(exc_type, exc_value, exc_tb):
        log.critical("uncaught exception",
                     exc_info=(exc_type, exc_value, exc_tb),
                     extra=ev("logsetup.crash"))
        prev_sys(exc_type, exc_value, exc_tb)

    def _thread_hook(args) -> None:
        thread_name = getattr(args.thread, "name", "?")
        log.critical("uncaught exception in thread %s", thread_name,
                     exc_info=(args.exc_type, args.exc_value,
                               args.exc_traceback),
                     extra=ev("logsetup.thread_crash"))
        prev_thread(args)

    _prev_sys_hook, _prev_thread_hook = prev_sys, prev_thread
    sys.excepthook = _sys_hook
    threading.excepthook = _thread_hook


def _restore_hooks() -> None:
    global _prev_sys_hook, _prev_thread_hook
    if _prev_sys_hook is not None:
        sys.excepthook = _prev_sys_hook
    if _prev_thread_hook is not None:
        threading.excepthook = _prev_thread_hook
    _prev_sys_hook = _prev_thread_hook = None


def configure(app: str, level: str = DEFAULT_LEVEL,
              debug_modules: Sequence[str] = (), trace: bool = False,
              console: bool = True, file_enabled: bool = True,
              max_mb: int = DEFAULT_MAX_MB, backups: int = DEFAULT_BACKUPS,
              stream: TextIO | None = None) -> None:
    """(Re)install the app logging tree. Idempotent: an existing setup
    is shut down first, so repeated calls never stack handlers or leak
    the listener thread. `stream` defaults to sys.stderr resolved at
    emit time."""
    _check_app(app)
    level_num = _level_number(level)
    shutdown()
    global _file_enabled, _max_bytes, _backups, _dropped, _debug_modules
    global _overflow_last_warn, _router, _listener, _queue_handler
    _CTX.update(app=app, run_id=None, mode=None)
    _file_enabled = bool(file_enabled)
    _max_bytes = max(1, int(max_mb)) * MAX_BYTES_PER_MB
    _backups = max(0, int(backups))
    _dropped = 0
    _overflow_last_warn = 0.0
    root = logging.getLogger(app)
    root.setLevel(level_num)
    root.propagate = False
    _debug_modules = tuple(debug_modules)
    for name in _debug_modules:
        logging.getLogger(name).setLevel(logging.DEBUG)
    # the trace logger stays ABOVE its debug_modules parents when off:
    # its own WARNING wins over an inherited DEBUG
    logging.getLogger(app + ".flow.trace").setLevel(
        logging.DEBUG if trace else logging.WARNING)
    router = _Router(_make_console_handler(stream) if console else None)
    queue_handler = _BoundedQueueHandler(queue.Queue(maxsize=QUEUE_SIZE))
    root.addHandler(queue_handler)
    listener = _Listener(queue_handler.queue, router)
    listener.start()
    _install_hooks(app)
    _router, _listener, _queue_handler = router, listener, queue_handler


def attach_run_dir(run_dir: Path, run_id: str, mode: str,
                   filename: str = DEFAULT_FILENAME) -> Path | None:
    """Point the file sink at <run_dir>/<filename> and drain the
    pre-attach buffer into it. Returns the file path, or None when file
    logging is disabled or logging was never configured. Records logged
    from here on carry run_id/mode."""
    if not _file_enabled or _router is None:
        return None
    _CTX["run_id"] = run_id
    _CTX["mode"] = mode
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    path = run_dir / filename
    file_handler = logging.handlers.RotatingFileHandler(
        path, maxBytes=_max_bytes, backupCount=_backups, encoding="utf-8")
    file_handler.setFormatter(_JsonFormatter())
    # the file handler must SURFACE its failures to the router (which
    # then disables it) — the console handler stays count-only
    file_handler.handleError = _re_raise_handle_error
    _router.attach_file(file_handler)
    return path


def dropped() -> int:
    """Records lost to queue overflow since configure()."""
    return _dropped


def shutdown(timeout_s: float = SHUTDOWN_TIMEOUT_S) -> None:
    """Flush and stop the listener (bounded by timeout_s), close the
    handlers, remove the queue handler, restore the app logger's
    propagation and the excepthooks. Idempotent. After the drain it
    writes the `logsetup.shutdown` record carrying the dropped() total
    — the file's last line — but only when a run dir was attached (a
    run-less command has no file and no journald story to close)."""
    global _router, _listener, _queue_handler
    listener, router = _listener, _router
    queue_handler, app = _queue_handler, _CTX["app"]
    _router = _listener = _queue_handler = None
    if listener is None:
        return
    listener.stop(max(float(timeout_s), 0.0))
    _emit_shutdown_record(router, app)
    router.close_handlers()
    root = logging.getLogger(app)
    root.removeHandler(queue_handler)
    root.setLevel(logging.NOTSET)
    root.propagate = True
    # reset every level configure() forced, so a later configure()
    # without those modules is not silently stuck at DEBUG
    global _debug_modules
    for name in _debug_modules:
        logging.getLogger(name).setLevel(logging.NOTSET)
    _debug_modules = ()
    logging.getLogger(app + ".flow.trace").setLevel(logging.NOTSET)
    _restore_hooks()
    _CTX.update(app=None, run_id=None, mode=None)


def _emit_shutdown_record(router: "_Router", app: str) -> None:
    """The `logsetup.shutdown` record goes straight to the router after
    the listener has drained — never through the queue it might have
    overflowed, so the dropped total is always reported, always last.
    Written ONLY when a run dir is attached: it closes the run's
    app.jsonl/journald story; a command that never started a run
    (status, verify, the sims) has nothing to close and must stay
    quiet on the operator's terminal at the default level."""
    if _CTX["run_id"] is None:
        return
    record = logging.LogRecord(app + ".logsetup", logging.INFO,
                               __file__, 0, "%s", ("app log shutdown",), None)
    record.app = app
    record.run_id = _CTX["run_id"]
    record.mode = _CTX["mode"]
    record.event = "logsetup.shutdown"
    record.fields = {"dropped": _dropped}
    router.handle(record)
