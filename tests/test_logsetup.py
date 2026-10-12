"""V1.11 application logging core module verification suite.

Covers nids/logsetup.py (spec:
docs/superpowers/specs/2026-10-11-application-logging-design.md §4.2,
§5, §8, §9): the schema-v1 JSON record, the journald console line,
level/debug-module/trace gating, resolve_options precedence, the
pre-attach buffer (and its 10 000 cap), rotation, the overflow drop
counter (callers never block), formatter robustness against bad
extras, the idempotence of configure()/shutdown(), the CRITICAL
excepthooks and the untouched nids/sink.py logger.

Safety posture: no real stderr writes (every configure() gets an
io.StringIO), no network, no filesystem outside tmp_path; every test
tears the logging setup down via the autouse fixture so no listener
thread or handler outlives a test.
"""
import io
import json
import logging
import re
import sys
import threading
import time
from pathlib import Path

import pytest

from nids import logsetup


@pytest.fixture(autouse=True)
def _teardown_logging():
    """Every test leaves no listener thread and no handlers behind —
    even when it fails mid-arrange."""
    yield
    logsetup.shutdown()


def _stream():
    return io.StringIO()


def _records(tmp_path):
    return [json.loads(l)
            for l in (tmp_path / "app.jsonl").read_text().splitlines()]


def _wait_until(predicate, timeout_s=2.0, interval_s=0.001):
    """Bounded poll for an asynchronous (listener-thread) condition."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval_s)
    return predicate()


# ------------------------------------------------------- record schema


def test_json_record_schema(tmp_path):
    stream = _stream()
    logsetup.configure("nids", level="DEBUG", stream=stream)
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    logging.getLogger("nids.capture").info(
        "hi %s", "there", extra=logsetup.ev("capture.started", iface="eth0"))
    logsetup.shutdown()
    rec = _records(tmp_path)[-2]           # last is logsetup.shutdown
    assert rec["msg"] == "hi there" and rec["event"] == "capture.started"
    assert rec["iface"] == "eth0" and rec["level"] == "INFO"
    assert rec["logger"] == "nids.capture" and rec["app"] == "nids"
    assert rec["run_id"] == "run-x" and rec["mode"] == "replay"
    assert rec["schema"] == 1
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", rec["ts"])
    assert {"pid", "thread"} <= rec.keys()
    assert isinstance(rec["pid"], int) and isinstance(rec["thread"], str)


def test_default_event_is_logger_dot_log(tmp_path):
    logsetup.configure("nids", level="INFO", stream=_stream())
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    logging.getLogger("nids.capture").info("plain")
    logsetup.shutdown()
    rec = [r for r in _records(tmp_path) if r["msg"] == "plain"][0]
    assert rec["event"] == "nids.capture.log"


def test_console_line_format():
    stream = _stream()
    logsetup.configure("nids", level="INFO", stream=stream)
    logging.getLogger("nids.capture").info(
        "hi %s", "there", extra=logsetup.ev("capture.started", iface="eth0"))
    logsetup.shutdown()
    line = next(l for l in stream.getvalue().splitlines()
                if "capture.started" in l)
    assert re.fullmatch(
        r"\d\d:\d\d:\d\d\.\d{3} INFO  nids\.capture\s+capture\.started "
        r"hi there iface=eth0", line)


def test_console_line_omits_default_event():
    stream = _stream()
    logsetup.configure("nids", level="INFO", stream=stream)
    logging.getLogger("nids.capture").info("no event given")
    logsetup.shutdown()
    line = next(l for l in stream.getvalue().splitlines()
                if "no event given" in l)
    assert re.fullmatch(r"\d\d:\d\d:\d\d\.\d{3} INFO  nids\.capture\s+"
                        r"no event given", line)


def test_exception_carries_traceback(tmp_path):
    logsetup.configure("nids", level="INFO", stream=_stream())
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    try:
        raise ValueError("boom")
    except ValueError:
        logging.getLogger("nids.capture").exception("failed")
    logsetup.shutdown()
    rec = [r for r in _records(tmp_path) if r["msg"] == "failed"][0]
    assert rec["exc"]["type"] == "ValueError"
    assert rec["exc"]["message"] == "boom"
    assert "Traceback" in rec["exc"]["traceback"]


# ------------------------------------------------------------- levels


def test_level_filters_debug():
    stream = _stream()
    logsetup.configure("nids", level="INFO", stream=stream)
    logging.getLogger("nids.capture").debug("quiet")
    logsetup.shutdown()
    assert "quiet" not in stream.getvalue()


def test_debug_modules_prefix():
    stream = _stream()
    logsetup.configure("nids", level="INFO",
                       debug_modules=["nids.capture"], stream=stream)
    logging.getLogger("nids.capture.sub").debug("shown")
    logging.getLogger("nids.gate").debug("hidden")
    logsetup.shutdown()
    out = stream.getvalue()
    assert "shown" in out and "hidden" not in out


def test_trace_off_by_default():
    stream_off, stream_on = _stream(), _stream()
    logsetup.configure("nids", level="INFO",
                       debug_modules=["nids.flow"], stream=stream_off)
    logging.getLogger("nids.flow.trace").debug("t-off")
    logsetup.shutdown()
    logsetup.configure("nids", level="INFO", debug_modules=["nids.flow"],
                       trace=True, stream=stream_on)
    logging.getLogger("nids.flow.trace").debug("t-on")
    logsetup.shutdown()
    assert "t-off" not in stream_off.getvalue()
    assert "t-on" in stream_on.getvalue()


def test_resolve_options_precedence():
    assert logsetup.resolve_options(None, None, False, {}) == \
        ("INFO", [], False)
    assert logsetup.resolve_options(
        None, None, False,
        {"NIDS_LOG_LEVEL": "debug", "NIDS_LOG_DEBUG": "a,b",
         "NIDS_LOG_TRACE": "1"}) == ("DEBUG", ["a", "b"], True)
    assert logsetup.resolve_options(
        "WARNING", "c", False,
        {"NIDS_LOG_LEVEL": "DEBUG"}) == ("WARNING", ["c"], False)


def test_bad_level_raises():
    with pytest.raises(ValueError, match="unknown level: LOUD"):
        logsetup.configure("nids", level="LOUD")


# --------------------------------------------- pre-attach buffer / file


def test_prattach_buffer_flushed(tmp_path):
    stream = _stream()
    logsetup.configure("nids", level="INFO", stream=stream)
    logging.getLogger("nids.cli").info("early")
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    logging.getLogger("nids.cli").info("late")
    logsetup.shutdown()
    recs = _records(tmp_path)
    msgs = [r["msg"] for r in recs]
    assert msgs.index("early") < msgs.index("late")
    early, late = recs[msgs.index("early")], recs[msgs.index("late")]
    assert early["run_id"] is None and early["mode"] is None
    assert late["run_id"] == "run-x" and late["mode"] == "replay"


def test_buffer_capped_at_10000(tmp_path):
    stream = _stream()
    logsetup.configure("nids", level="DEBUG", stream=stream)
    log = logging.getLogger("nids.capture")
    for i in range(10050):
        log.info("m%d", i)
    # every record must have REACHED the router (console side) before
    # attach, or queue-resident records would bypass the deque cap
    assert _wait_until(lambda: "m10049" in stream.getvalue())
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    log.info("after")
    logsetup.shutdown()
    recs = _records(tmp_path)
    pre = [r for r in recs if r["run_id"] is None]
    assert len(pre) == logsetup.BUFFER_SIZE
    assert pre[0]["msg"] == "m50" and pre[-1]["msg"] == "m10049"
    post = [r for r in recs if r["run_id"] == "run-x"]
    assert post[0]["msg"] == "after"


def test_rotation(tmp_path, monkeypatch):
    monkeypatch.setattr(logsetup, "MAX_BYTES_PER_MB", 1)
    logsetup.configure("nids", level="INFO", max_mb=1, backups=5,
                       stream=_stream())
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    log = logging.getLogger("nids.capture")
    for i in range(40):
        log.info("rotation payload %03d %s", i, "x" * 60)
    logsetup.shutdown()
    rotated = sorted(p.name for p in tmp_path.glob("app.jsonl.*"))
    assert "app.jsonl.1" in rotated
    assert len(rotated) <= 5


def test_file_disabled(tmp_path):
    stream = _stream()
    logsetup.configure("nids", level="INFO", file_enabled=False,
                       stream=stream)
    assert logsetup.attach_run_dir(tmp_path, "run-x", "replay") is None
    logging.getLogger("nids.capture").info("console only")
    logsetup.shutdown()
    assert not (tmp_path / "app.jsonl").exists()
    assert "console only" in stream.getvalue()


class _FailingStream:
    """Stands in for the file handler's open stream: every access (the
    rotator's seek/tell probe first, then the write) hits the real
    OSError path inside RotatingFileHandler.emit — no monkeypatched
    emit, the stock try/except runs."""

    def seek(self, offset, whence=0):
        raise OSError("disk full")

    def tell(self):
        raise OSError("disk full")

    def write(self, s):
        raise OSError("disk full")

    def flush(self):
        raise OSError("disk full")


def test_file_failure_disables_file_handler_only(tmp_path, monkeypatch):
    stream = _stream()
    logsetup.configure("nids", level="INFO", stream=stream)
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    monkeypatch.setattr(logsetup._router._file, "stream", _FailingStream())
    log = logging.getLogger("nids.capture")
    log.info("kills the file")            # must not raise into the caller
    log.info("still on console")
    logsetup.shutdown()
    out = stream.getvalue()
    assert out.count("app log file disabled") == 1
    assert "disk full" in out and "ERROR" in out
    assert "still on console" in out
    assert not any(r["level"] == "ERROR" for r in _records(tmp_path))


def test_shutdown_resets_debug_modules():
    first = _stream()
    logsetup.configure("nids", level="INFO",
                       debug_modules=["nids.capture"], stream=first)
    logsetup.shutdown()
    second = _stream()
    logsetup.configure("nids", level="INFO", stream=second)
    logging.getLogger("nids.capture").debug("leaked debug")
    logsetup.shutdown()
    assert "leaked debug" not in second.getvalue()


def test_shutdown_restores_propagation():
    logsetup.configure("nids", level="INFO", stream=_stream())
    assert logging.getLogger("nids").propagate is False
    logsetup.shutdown()
    assert logging.getLogger("nids").propagate is True


# ----------------------------------------------- robustness / lifecycle


def test_bad_extras_never_raise(tmp_path):
    logsetup.configure("nids", level="DEBUG", stream=_stream())
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    logging.getLogger("nids.capture").info(
        "bad extras",
        extra=logsetup.ev("x", s={1}, b=b"\x00",
                          n=float("nan"), o=object()))
    logsetup.shutdown()
    recs = _records(tmp_path)             # every line is valid JSON
    rec = [r for r in recs if r["event"] == "x"][0]
    assert isinstance(rec["s"], str) and isinstance(rec["b"], str)
    assert rec["n"] == "nan"              # NaN survives as a safe string
    assert isinstance(rec["o"], str)


def test_configure_is_idempotent():
    baseline_threads = threading.active_count()
    for _ in range(3):
        logsetup.configure("nids", level="INFO", stream=_stream())
    assert len(logging.getLogger("nids").handlers) == 1
    logsetup.shutdown()
    assert threading.active_count() == baseline_threads
    assert logging.getLogger("nids").handlers == []


def test_overflow_counts_and_never_blocks(monkeypatch, tmp_path):
    monkeypatch.setattr(logsetup, "QUEUE_SIZE", 10)
    stream = _stream()
    logsetup.configure("nids", level="DEBUG", stream=stream)
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")
    pause, entered = threading.Event(), threading.Event()
    real_emit = logsetup._Router.emit

    def slow_emit(self, record):
        entered.set()
        pause.wait(5)
        real_emit(self, record)

    monkeypatch.setattr(logsetup._Router, "emit", slow_emit)
    log = logging.getLogger("nids.capture")
    start = time.perf_counter()
    for i in range(1000):
        log.debug("m%d", i)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5                  # callers never block
    assert _wait_until(entered.is_set)    # the listener really was paused
    assert logsetup.dropped() > 0
    pause.set()
    logsetup.shutdown()
    last = _records(tmp_path)[-1]
    assert last["event"] == "logsetup.shutdown" and last["dropped"] > 0


def test_excepthooks_log_critical(tmp_path, monkeypatch):
    chained = []

    def sys_prev(*args):
        chained.append("sys")

    def thread_prev(args):
        chained.append("thread")

    monkeypatch.setattr(sys, "excepthook", sys_prev)
    monkeypatch.setattr(threading, "excepthook", thread_prev)
    logsetup.configure("nids", level="INFO", stream=_stream())
    logsetup.attach_run_dir(tmp_path, "run-x", "replay")

    def crash():
        raise ValueError("thread died")

    thread = threading.Thread(target=crash, name="crasher")
    thread.start()
    thread.join()
    logsetup.shutdown()                   # restores the saved hooks
    crit = [r for r in _records(tmp_path) if r["level"] == "CRITICAL"]
    assert len(crit) == 1
    assert crit[0]["exc"]["type"] == "ValueError"
    assert crit[0]["event"] == "logsetup.thread_crash"
    assert chained == ["thread"]          # the previous hook was chained to
    assert sys.excepthook is sys_prev     # and both hooks were restored
    assert threading.excepthook is thread_prev


def test_sink_logger_untouched():
    sink_logger = logging.getLogger("nids.incident_sink.1")
    sink_logger.setLevel(logging.WARNING)
    sink_logger.propagate = False
    own = logging.Handler()
    sink_logger.addHandler(own)
    try:
        logsetup.configure("nids", level="DEBUG", stream=_stream())
        assert sink_logger.level == logging.WARNING
        assert sink_logger.propagate is False
        assert sink_logger.handlers == [own]
    finally:
        sink_logger.removeHandler(own)


def test_engine_copy_byte_identical():
    # the engine sidecar keeps its own copy so it never imports nids;
    # the two must stay one implementation
    root = Path(__file__).resolve().parent.parent
    assert (root / "nids" / "logsetup.py").read_bytes() == \
        (root / "engine" / "logsetup.py").read_bytes()
