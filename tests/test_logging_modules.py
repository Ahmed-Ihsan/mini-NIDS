"""V1.11 application logging — detection, correlation and support modules.

Each test pins one record a module emits (spec §6) without touching the
module's output: incidents, gate results and reports stay as before.
"""
import contextlib
import io
import json
import logging
from pathlib import Path

import pytest

from nids import logsetup


@pytest.fixture(autouse=True)
def _clean_logging():
    yield
    logsetup.shutdown()


def _attack(ts, dst="10.0.0.2", fused=0.97, fusion_pred=True,
            core_alert=True, reason="core_threshold", key=None):
    return {"type": "decision", "verdict": "attack", "ts": str(ts),
            "decision_wall_ts": 9000.0, "route": "confident_attack",
            "fused": fused, "fusion_pred": fusion_pred,
            "core_alert": core_alert, "reason": reason, "degraded": False,
            "key": key or "k%s" % ts, "specialist_alarms": {},
            "attrs": {"src_ip": "10.0.0.1", "src_port": "40000",
                      "dst_ip": dst, "dst_port": "443",
                      "protocol": "tcp"}}


def _events(caplog):
    return [getattr(r, "event", None) for r in caplog.records]


def test_aggregation_on_close_failure_is_logged(tmp_path, caplog):
    from nids.aggregation import AlertAggregator

    def boom(_record):
        raise RuntimeError("sink down")

    path = tmp_path / "incidents.jsonl"
    agg = AlertAggregator(path, gap_s=60.0, on_close=boom)
    agg.submit(_attack(1000.0))
    with caplog.at_level(logging.WARNING, logger="nids.aggregation"):
        agg.submit(_attack(2000.0, dst="10.0.0.3"))   # closes the first
    rec = next(r for r in caplog.records
               if getattr(r, "event", None) == "aggregation.on_close_failed")
    assert rec.levelno == logging.WARNING
    assert rec.exc_info[0] is RuntimeError
    assert len(path.read_text().splitlines()) == 1    # record still written


def test_aggregation_incident_events_debug(tmp_path, caplog):
    from nids.aggregation import AlertAggregator
    agg = AlertAggregator(tmp_path / "incidents.jsonl", gap_s=60.0)
    with caplog.at_level(logging.DEBUG, logger="nids.aggregation"):
        agg.submit(_attack(1000.0))
        agg.submit(_attack(2000.0, dst="10.0.0.3"))
    events = _events(caplog)
    assert "incident.opened" in events and "incident.closed" in events
    assert all(r.levelno == logging.DEBUG for r in caplog.records
               if getattr(r, "event", "").startswith("incident."))


def test_gate_config_logged(caplog):
    from nids.gate import IncidentGate
    with caplog.at_level(logging.DEBUG, logger="nids.gate"):
        IncidentGate(mm_floor=0.9, mcast=True, mode="shadow")
    rec = next(r for r in caplog.records
               if getattr(r, "event", None) == "gate.config")
    assert rec.levelno == logging.DEBUG
    assert rec.fields == {"mode": "shadow", "mm_floor": 0.9, "mcast": True}


def test_gate_evaluation_debug(caplog):
    from nids.gate import IncidentGate
    gate = IncidentGate(mm_floor=0.9, mcast=True)
    with caplog.at_level(logging.DEBUG, logger="nids.gate"):
        res = gate.evaluate(_attack(1.0, dst="224.0.0.251"))
    assert res["rule"] == "mcast"                     # result unchanged
    rec = next(r for r in caplog.records
               if getattr(r, "event", None) == "gate.evaluated")
    assert rec.fields["rule"] == "mcast"
    assert rec.fields["outcome"] == "match"


def test_integrity_verdict_logged(caplog):
    from nids import integrity
    out = io.StringIO()
    with caplog.at_level(logging.DEBUG, logger="nids.integrity"), \
            contextlib.redirect_stdout(out):
        integrity.verify()
    rec = next(r for r in caplog.records
               if getattr(r, "event", None) == "integrity.verdict")
    assert rec.fields["verdict"] == "PASS"
    assert "INTEGRITY: PASS" in out.getvalue()        # report unchanged


def test_archive_failure_logged(tmp_path, caplog, monkeypatch):
    from nids import archive
    run = tmp_path / "run-20260101T000000Z"
    run.mkdir()
    (run / "decisions.jsonl").write_text('{"a": 1}\n')

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(archive, "_gzip_with_sha", boom)
    report = {"archived": [], "errors": [], "bytes_before": 0,
              "bytes_after": 0}
    with caplog.at_level(logging.WARNING, logger="nids.archive"):
        archive._archive_file(run, "decisions.jsonl", False, report)
    assert report["errors"]                           # reported as before
    rec = next(r for r in caplog.records
               if getattr(r, "event", None) == "archive.skip")
    assert rec.levelno == logging.WARNING
    assert rec.fields["path"].endswith("decisions.jsonl")
    assert rec.exc_info[0] is OSError


def test_sink_logger_still_isolated():
    from nids.sink import IncidentSyslogSink
    logsetup.configure("nids", level="DEBUG", stream=io.StringIO())
    handler = logging.NullHandler()
    sink = IncidentSyslogSink("/dev/null", handler=handler)
    try:
        assert sink._logger.propagate is False
        assert sink._logger.handlers == [handler]
    finally:
        sink.stop(timeout_s=1.0)


def _write_decisions(run_dir, records):
    run_dir.mkdir(parents=True)
    with open(run_dir / "decisions.jsonl", "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def _gate_sim(runs, *log_flags):
    import nids.cli as cli
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        rc = cli.main(["gate-sim", "--runs", str(runs), "--mm-floor",
                       "0.90", "--mcast", "--json", *log_flags])
    assert rc == 0
    return err.getvalue()


def test_gate_sim_quiet_at_info(tmp_path):
    _write_decisions(tmp_path / "run-a",
                     [_attack(1000.0), _attack(1001.0, dst="224.0.0.251")])
    err = _gate_sim(tmp_path)
    for needle in ("gate.config", "gate.evaluated", "incident.opened"):
        assert needle not in err


def test_gate_sim_events_visible_at_debug(tmp_path):
    _write_decisions(tmp_path / "run-a",
                     [_attack(1000.0), _attack(1001.0, dst="224.0.0.251")])
    err = _gate_sim(tmp_path, "--log-level", "DEBUG")
    for needle in ("gate.config", "gate.evaluated", "incident.opened"):
        assert needle in err


def test_gate_logs_matches_only(caplog):
    # one record per evaluated attack decision would make DEBUG per-flow
    # during a scan (8,309 records in the 2026-10-12 lab run); non-matches
    # are already counted in the gate summary
    from nids.gate import IncidentGate
    gate = IncidentGate(mm_floor=0.9, mcast=True)
    with caplog.at_level(logging.DEBUG, logger="nids.gate"):
        assert gate.evaluate(_attack(1.0)) is None          # no rule fires
    assert "gate.evaluated" not in _events(caplog)
