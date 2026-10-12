"""ENGINE-V0.2 integration tests — sidecar over a synthetic run dir.

Provenance
# origin:   new — V1.9 ensemble engine sidecar (spec §10/§12)
# delta:    asserts the ISOLATION invariant directly: product files in
#           the run dir are byte-identical before/after the engine runs.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from engine.engine import DISCLAIMER, EnsembleEngine
from engine.tail import RunTail


def _x(seed):
    import numpy as np
    rng = np.random.default_rng(seed)
    return [float(v) for v in rng.uniform(0, 1000, size=59)]


def _decision(key, ts, x_raw, verdict="normal"):
    rec = {"type": "decision", "key": key, "ts": ts, "verdict": verdict,
           "runtime_version": "V1.9", "mode": "replay", "emitter": "t"}
    if x_raw is not None:
        rec["x_raw"] = x_raw
    return rec


def _snapshot(paths):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in paths if p.is_file()}


@pytest.fixture()
def run_dir(tmp_path):
    rd = tmp_path / "run-1"
    rd.mkdir()
    recs = [
        _decision("a|1", "1.0", _x(11)),                       # scored
        _decision("b|2", "2.0", _x(12), verdict="attack"),     # scored
        _decision("c|3", "3.0", None, verdict="error"),        # skip
        _decision("d|4", "4.0", [1.0] * 5),                    # skip
        _decision("e|5", "5.0", None),                         # skip
    ]
    with open(rd / "decisions.jsonl", "w") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")
    return rd


def _product_files(rd):
    return [rd / "decisions.jsonl"]


class TestIntegration:
    def test_once_run_report_and_isolation(self, run_dir):
        before = _snapshot(_product_files(run_dir))
        eng = EnsembleEngine()
        eng.load()
        report = RunTail(run_dir, eng, poll_s=0.01).run(once=True)
        after = _snapshot(_product_files(run_dir))
        assert before == after                     # ISOLATION invariant

        assert report["decisions_seen"] == 5
        assert report["scored"] == 2
        assert report["skipped"] == {"no_x_raw": 1, "bad_x_raw": 1,
                                     "error_verdict": 1, "score_error": 0}
        assert set(report["models"]) == {"knn25_dist", "hist_gb"}
        for m in report["models"].values():
            assert m["alert_rate"] == m["alerts"] / 2
        assert set(report["agreement"]) == {"both_attack", "d28_only",
                                            "engine_only", "neither",
                                            "unpaired"}
        assert report["latency_ms"]["p50"] is not None
        assert report["integrity"] == {"top3_sha256_verified": True,
                                       "contract_hash_verified": True,
                                       "versions_verified": True}
        assert report["disclaimer"] == DISCLAIMER
        assert report["runtime_version"] == "ENGINE-V0.2"

        lines = [json.loads(l) for l in
                 (run_dir / "engine_decisions.jsonl")
                 .read_text().splitlines()]
        assert len(lines) == 5
        # join keys verbatim from decisions.jsonl
        assert [l["key"] for l in lines] == ["a|1", "b|2", "c|3", "d|4",
                                             "e|5"]
        assert (run_dir / "engine_report.json").is_file()

    def test_append_then_rerun_scores_only_new(self, run_dir):
        eng = EnsembleEngine()
        eng.load()
        RunTail(run_dir, eng, poll_s=0.01).run(once=True)
        with open(run_dir / "decisions.jsonl", "a") as f:
            f.write(json.dumps(_decision("f|6", "6.0", _x(13))) + "\n")
        report = RunTail(run_dir, eng, poll_s=0.01).run(once=True)
        # state file SURVIVED -> offset-authoritative resume consumes
        # only the appended line; duplicates counts RE-read lines and
        # stays 0 (the state-lost re-read path is pinned by the unit
        # test_resume_state_and_dedup)
        assert report["scored"] == 1
        assert report["duplicates"] == 0
        lines = (run_dir / "engine_decisions.jsonl").read_text()
        assert len(lines.strip().splitlines()) == 6

    def test_no_record_features_honest_zeros(self, tmp_path):
        rd = tmp_path / "run-2"
        rd.mkdir()
        rec = _decision("a|1", "1.0", None)      # live ran WITHOUT x_raw
        with open(rd / "decisions.jsonl", "w") as f:
            f.write(json.dumps(rec) + "\n")
        eng = EnsembleEngine()
        eng.load()
        report = RunTail(rd, eng, poll_s=0.01).run(once=True)
        assert report["scored"] == 0
        assert report["skipped"]["no_x_raw"] == 1
        assert report["models"]["knn25_dist"]["alerts"] == 0
        assert report["ensemble"]["verdict_counts"]["attack"] == 0


import threading

from engine.cli import main


class TestCli:
    def test_run_requires_run_dir_or_follow(self):
        # neither target: argparse must refuse (exit 2), not crash at
        # Path(None) inside cmd_run
        with pytest.raises(SystemExit) as exc:
            main(["run"])
        assert exc.value.code == 2

    def test_run_once_on_fixture(self, run_dir, capsys):
        rc = main(["run", "--run-dir", str(run_dir), "--once"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["scored"] == 2

    def test_follow_resolves_latest_once(self, tmp_path, run_dir):
        root = tmp_path / "runs"
        root.mkdir()
        (root / "latest.json").write_text(json.dumps(
            {"run_id": run_dir.name, "run_dir": str(run_dir.resolve())}))
        stop = threading.Event()
        stop.set()          # resolve pointer -> drain to EOF -> report
        rc = main(["run", "--follow", str(root)], _stop=stop)
        assert rc == 0
        lines = (run_dir / "engine_decisions.jsonl").read_text()
        assert "a|1" in lines           # ran against the RESOLVED run_dir

    def test_follow_missing_pointer_refuses(self, tmp_path):
        rc = main(["run", "--follow", str(tmp_path)])   # no latest.json
        assert rc != 0

    def test_status(self, run_dir, capsys):
        main(["run", "--run-dir", str(run_dir), "--once"])
        rc = main(["status", "--run-dir", str(run_dir)])
        assert rc == 0
        # capsys holds BOTH main() stdout lines — parse the last (status)
        out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert out["engine_decisions"] == 5
        assert out["report"]["scored"] == 2

    def test_gate_failure_exit(self, tmp_path, capsys):
        bad = tmp_path / "MANIFEST.json"
        bad.write_text(json.dumps({"immutable_artifacts": {"top3.pkl": {
            "sha256": "0" * 64}}}))
        rc = main(["run", "--run-dir", str(tmp_path),
                   "--manifest", str(bad), "--once"])
        assert rc != 0


class TestReportScope:
    def test_report_is_session_scoped_after_restart(self, run_dir):
        # Review Important finding: after a restart (normal op — the
        # service unit has Restart=on-failure), report aggregates must
        # describe THIS engine session only; emitted lines stay
        # cumulative but the report may not mix scopes.
        eng = EnsembleEngine()
        eng.load()
        RunTail(run_dir, eng, poll_s=0.01).run(once=True)  # 2 scored
        with open(run_dir / "decisions.jsonl", "a") as f:
            f.write(json.dumps(_decision("g|7", "7.0", _x(14))) + "\n")
        report = RunTail(run_dir, eng, poll_s=0.01).run(once=True)
        assert report["scored"] == 1
        for m in report["models"].values():
            assert m["alerts"] <= 1
            assert m["alert_rate"] is None or m["alert_rate"] <= 1
        assert sum(report["ensemble"]["verdict_counts"].values()) == 1
        assert report["ensemble"]["alerts"] == \
            report["ensemble"]["verdict_counts"]["attack"]
        paired = sum(v for k, v in report["agreement"].items()
                     if k != "unpaired")
        assert paired <= 1
        assert report["scope"] == "session"


ENGINE_OWNED = {"engine_decisions.jsonl", "engine_report.json",
                "engine_state.json", "engine_app.jsonl"}


class TestEngineLogging:
    def test_once_writes_engine_app_log(self, run_dir):
        before = _snapshot(_product_files(run_dir))
        rc = main(["run", "--run-dir", str(run_dir), "--once",
                   "--log-level", "DEBUG"])
        assert rc == 0
        assert _snapshot(_product_files(run_dir)) == before
        created = {p.name for p in run_dir.iterdir()} - {"decisions.jsonl"}
        assert created <= ENGINE_OWNED              # write isolation
        recs = [json.loads(l) for l in
                (run_dir / "engine_app.jsonl").read_text().splitlines()]
        events = [r["event"] for r in recs]
        assert events.index("engine.started") < events.index("engine.stopped")
        assert {r["app"] for r in recs} == {"engine"}
        assert {r["run_id"] for r in recs if r["event"] == "engine.stopped"} \
            == {run_dir.name}

    def test_invalid_log_level_refuses(self, run_dir, capsys):
        rc = main(["run", "--run-dir", str(run_dir), "--once",
                   "--log-level", "LOUD"])
        assert rc == 2
        assert "engine: invalid --log-level: unknown level: LOUD" in \
            capsys.readouterr().err
        assert not (run_dir / "engine_decisions.jsonl").exists()

    def test_engine_does_not_import_nids(self):
        code = ("import sys, engine.cli; print([m for m in sys.modules "
                "if m == 'nids' or m.startswith('nids.')])")
        out = subprocess.run([sys.executable, "-c", code], check=True,
                             capture_output=True, text=True,
                             cwd=Path(__file__).resolve().parent.parent)
        assert out.stdout.strip() == "[]"


def test_engine_module_entrypoint_writes_app_log(run_dir):
    # `python -m engine.cli` (the systemd form) runs cli.py as __main__
    root = Path(__file__).resolve().parent.parent
    subprocess.run([sys.executable, "-m", "engine.cli", "run", "--run-dir",
                    str(run_dir), "--once"], check=True, capture_output=True,
                   cwd=root)
    events = [json.loads(l)["event"] for l in
              (run_dir / "engine_app.jsonl").read_text().splitlines()]
    assert "engine.started" in events and "engine.stopped" in events
