"""V1.11 application logging — nids CLI wiring end-to-end (Task 2).

Covers the contract-facing behaviour of the log flags (spec:
docs/superpowers/specs/2026-10-11-application-logging-design.md §4.1,
§7): a fixture replay writes the app.jsonl lifecycle (cli.start →
run.attached → cli.exit → logsetup.shutdown), stdout stays
byte-identical with logging at DEBUG+trace, a contract refusal starts
nothing (P0-1 no litter — no run dir, no app log), an invalid
--log-level is the contract stderr refusal (exit 2), and a command
without a run dir logs to stderr only.

Safety posture: replays use the stub _FlowDurationScorer (no model
loads), tiny synthetic pcaps under tmp_path, and every test tears the
logging setup down via the autouse fixture so no listener thread or
handler outlives a test.
"""
import contextlib
import io
import json
from unittest import mock

import pytest

from nids import cli
from nids import logsetup


@pytest.fixture(autouse=True)
def _teardown_logging():
    """Every test leaves no listener thread and no handlers behind —
    even when it fails mid-arrange."""
    yield
    logsetup.shutdown()


def _write_pcap(tmp_path):
    from scapy.all import wrpcap
    from tests.test_evaluation import _flow_pkts
    pcap = tmp_path / "f.pcap"
    wrpcap(str(pcap), _flow_pkts(1789413000.0))
    return pcap


def _replay(tmp_path, out_name, log_args=()):
    """One deterministic fixture replay with the stub scorer injected.
    Returns (rc, stdout)."""
    from tests.test_evaluation import _FlowDurationScorer
    out = tmp_path / out_name
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        with mock.patch("nids.cli._scorer",
                        return_value=_FlowDurationScorer()):
            rc = cli.main(["replay", str(_write_pcap(tmp_path)),
                           "--out", str(out), *log_args])
    return rc, stdout.getvalue()


def _events(out):
    return [json.loads(l)["event"]
            for l in (out / "app.jsonl").read_text().splitlines()]


def test_replay_writes_app_log_lifecycle(tmp_path):
    rc, _ = _replay(tmp_path, "run", ["--log-level", "DEBUG"])
    assert rc == 0
    events = _events(tmp_path / "run")
    for e in ("cli.start", "run.attached", "cli.exit",
              "logsetup.shutdown"):
        assert e in events
    assert (events.index("cli.start") < events.index("run.attached")
            < events.index("cli.exit"))
    assert events[-1] == "logsetup.shutdown"


def test_stdout_identical_with_and_without_debug(tmp_path):
    rc_info, out_info = _replay(tmp_path, "info")
    rc_dbg, out_dbg = _replay(
        tmp_path, "debug", ["--log-level", "DEBUG", "--log-trace"])
    assert rc_info == 0 and rc_dbg == 0
    assert out_info == out_dbg

    def _decisions(name):
        lines = (tmp_path / name / "decisions.jsonl").read_text() \
            .splitlines()
        return [(d["key"], d["verdict"], d["route"])
                for d in map(json.loads, lines)]

    assert _decisions("info") == _decisions("debug")


def test_refusal_writes_no_app_log(tmp_path):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = cli.main(["replay", "x.pcap", "--known-resolvers",
                       "999.1.1.1", "--out", str(tmp_path / "r")])
    assert rc == 2
    assert "nids: invalid --known-resolvers:" in err.getvalue()
    assert not (tmp_path / "r").exists()
    assert list(tmp_path.rglob("app.jsonl")) == []


def test_invalid_log_level_refuses():
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = cli.main(["status", "--log-level", "LOUD"])
    assert rc == 2
    assert ("nids: invalid --log-level: unknown level: LOUD"
            in err.getvalue())


def test_status_logs_to_stderr_only(tmp_path):
    runs_root = tmp_path / "runs"
    stdout, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(err):
        rc = cli.main(["status", "--out", str(runs_root),
                       "--log-level", "DEBUG"])
    assert rc == 0
    assert "no report yet" in stdout.getvalue()
    assert "cli.start" in err.getvalue()          # the log went to stderr
    assert not runs_root.exists()
    assert list(tmp_path.rglob("app.jsonl")) == []


def test_interactive_command_is_quiet_at_info(tmp_path):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = cli.main(["status", "--out", str(tmp_path)])
    assert rc == 0
    # interactive subcommands narrate only at DEBUG — the operator's
    # default-level terminal stays clean (run commands do log: the
    # replay lifecycle test above)
    for e in ("cli.start", "cli.exit", "logsetup.shutdown"):
        assert e not in err.getvalue()
