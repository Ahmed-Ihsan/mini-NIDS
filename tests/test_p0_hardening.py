"""V1.9 P0 hardening verification suite.

P0-1 run lifecycle  : evidence is never deleted at startup; every run
                      gets a run_id dir; `latest` is a pointer.
P0-2 fault isolation: one bad flow (NaN / scoring error) produces a
                      structured, auditable error decision + event and
                      counters — the run continues.
P0-3 artifact bound : manifest SHA-256 verification happens BEFORE
                      pickle.load; any mismatch refuses startup.

Hardening only: no detector logic, weights, thresholds, calibration or
frozen artifact is modified by these fixes or proven here.
"""
import contextlib
import hashlib
import io
import json
import os
import pickle
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PRODUCT = Path(__file__).resolve().parent.parent


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


# ---------------------------------------------------------------- P0-1


class P01RunLifecycle(unittest.TestCase):
    def _run_flows(self, td, tag_ts):
        """One pipeline 'run' writing evidence into td (no graceful close:
        a crash-restart simulation only re-constructs the pipeline).
        60 sweep-probe flows + 1 attack -> decisions + 1 incident +
        1 drained sweep event, all three evidence files non-empty."""
        from nids.runtime import AuditWorker, Pipeline

        class _Scorer:
            features = ["f1"]
            model_set = {"payload_sha256": "stub",
                         "fusion_artifact_sha256": None}
            load_info = {"stub": True}
            tau = {}

            def score_row(self, x):
                pred = float(x[0]) >= 0.9
                return {"pcts": {}, "fused": float(x[0]),
                        "fusion_pred": pred, "core_alert": pred,
                        "spec_alarms": {"multimodz": False},
                        "route": "confident_attack" if pred
                        else "confident_normal",
                        "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                        "scoring_latency_ms": 0.01}

        p = Pipeline("replay", _Scorer(), td)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        for i in range(60):
            p.handle_flow({"timestamp": tag_ts + i * 0.001,
                           "src_ip": "10.0.0.1", "src_port": 40000,
                           "dst_ip": "10.0.0.2", "dst_port": 10000 + i,
                           "protocol": "tcp", "f1": 0.10}, "gc")
        p.handle_flow({"timestamp": tag_ts + 5.0, "src_ip": "10.0.0.1",
                       "src_port": 40000, "dst_ip": "10.0.0.2",
                       "dst_port": 443, "protocol": "tcp",
                       "f1": 0.95}, "gc")
        p.run_common_tail({"packets": 0})
        return p

    def test_restart_preserves_previous_evidence(self):
        """Crash/restart in the SAME dir: run-1 evidence stays on disk;
        run-2 appends without touching run-1 lines."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._run_flows(td, tag_ts=1000.0)
            run1 = {f.name: _jsonl(f) for f in td.glob("*.jsonl")}
            self.assertTrue(all(run1.values()))          # evidence exists
            # --- crash-restart: same dir, new pipeline -------------
            self._run_flows(td, tag_ts=2000.0)
            for name, lines1 in run1.items():
                lines2 = _jsonl(td / name)
                self.assertGreaterEqual(len(lines2), len(lines1) * 2, name)
                # every run-1 line survives byte-identical, in order
                self.assertEqual(lines2[:len(lines1)], lines1, name)
            dec = _jsonl(td / "decisions.jsonl")
            self.assertEqual(dec[0]["ts"], "1000.0")     # run-1 preserved
            self.assertEqual(dec[-1]["ts"], "2005.0")    # run-2 appended

    def test_allocate_run_dir_unique_with_pointer(self):
        from nids.runtime import allocate_run_dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d1 = allocate_run_dir(root, "live")
            d2 = allocate_run_dir(root, "live")
            self.assertNotEqual(d1, d2)
            self.assertTrue(d1.is_dir() and d2.is_dir())
            self.assertTrue(d1.name.startswith("run-"))
            ptr = json.loads((root / "latest.json").read_text())
            self.assertEqual(ptr["run_id"], d2.name)
            self.assertEqual(Path(ptr["run_dir"]), d2.resolve())
            self.assertEqual(ptr["mode"], "live")
            self.assertIn("started_utc", ptr)

    def test_status_follows_latest_pointer(self):
        from nids.runtime import status
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_dir = root / "run-x"
            run_dir.mkdir()
            (run_dir / "live_report.json").write_text(json.dumps(
                {"version": "V1.9", "mode": "live", "flows": 7}))
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-x", "run_dir": str(run_dir.resolve()),
                 "mode": "live", "started_utc": "now"}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                status(root)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["flows"], 7)
            self.assertEqual(out["run_id"], "run-x")

    def test_status_reports_running_run_mid_flight(self):
        """Monitoring UX (48-72h watch): with the pointer active but no
        report yet (clean-stop artifact), status must report the RUNNING
        run identity + live decision count — not 'no report yet'."""
        from nids.runtime import status
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_dir = root / "run-live"
            run_dir.mkdir()
            (run_dir / "decisions.jsonl").write_text(
                '{"type":"decision"}\n' * 7)
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-live", "run_dir": str(run_dir.resolve()),
                 "mode": "live", "started_utc": "2026-09-22T01:00:00+00:00"}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                status(root)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["status"], "running")
            self.assertEqual(out["run_id"], "run-live")
            self.assertEqual(out["flows_so_far"], 7)
            self.assertEqual(out["started_utc"],
                             "2026-09-22T01:00:00+00:00")

    def test_status_direct_report_still_works(self):
        from nids.runtime import status
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "live_report.json").write_text(json.dumps(
                {"version": "V1.9", "mode": "replay", "flows": 3}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                status(d)
            self.assertEqual(json.loads(buf.getvalue())["flows"], 3)


# ---------------------------------------------------------------- P0-1
# (pointer-resolution follow-ups found in review: doctor + pointer ownership)


class P01PointerFollowUps(unittest.TestCase):
    def test_doctor_resolves_latest_pointer(self):
        """doctor (health_report) must resolve decisions.jsonl through
        the latest.json pointer — liveness signal stays alive when out
        is a runs root (the new default)."""
        import time as _time
        from nids.health import health_report
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_dir = root / "run-x"
            run_dir.mkdir()
            (run_dir / "decisions.jsonl").write_text(json.dumps(
                {"type": "decision",
                 "decision_wall_ts": _time.time()}) + "\n")
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-x", "run_dir": str(run_dir.resolve()),
                 "mode": "live", "started_utc": "now"}))
            rep = health_report(product_root=PRODUCT, out_dir=root)
            self.assertIsNotNone(rep["last_decision_age_s"])

    def test_finish_pointer_respects_ownership(self):
        from nids.cli import _finish_pointer
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_a = root / "run-a"
            run_b = root / "run-b"
            run_a.mkdir()
            run_b.mkdir()
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-a", "run_dir": str(run_a.resolve()),
                 "mode": "live", "started_utc": "t0"}))
            _finish_pointer(root, run_b, {"flows": 5})   # run B: NOT owner
            ptr = json.loads((root / "latest.json").read_text())
            self.assertNotIn("finished_utc", ptr)        # A untouched
            _finish_pointer(root, run_a, {"flows": 7})   # run A: owner
            ptr = json.loads((root / "latest.json").read_text())
            self.assertEqual(ptr["flows"], 7)
            self.assertIn("finished_utc", ptr)

    def test_finish_pointer_atomic_no_tmp_left(self):
        """Robustness 2026-09-28: the annotation lands via
        latest.json.tmp + atomic replace (mirrors allocate_run_dir) —
        the pointer always parses and no .tmp file is left behind."""
        from nids.cli import _finish_pointer
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_a = root / "run-a"
            run_a.mkdir()
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-a", "run_dir": str(run_a.resolve()),
                 "mode": "live", "started_utc": "t0"}))
            _finish_pointer(root, run_a, {"flows": 3})
            self.assertFalse((root / "latest.json.tmp").exists())
            ptr = json.loads((root / "latest.json").read_text())
            self.assertEqual(ptr["flows"], 3)
            self.assertIn("finished_utc", ptr)

    def test_resolve_prefers_pointer_over_stale_root_files(self):
        """A runs root with a LEGACY pre-P0-1 report sitting directly in
        it must still resolve through the latest.json pointer — the
        stale root report must never mask the active run."""
        from nids.runtime import resolve_run_dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # legacy loose evidence (pre-P0-1 layout)
            (root / "decisions.jsonl").write_text('{"old": true}\n')
            (root / "live_report.json").write_text(
                '{"flows": 1358, "mode": "live"}')
            run_dir = root / "run-active"
            run_dir.mkdir()
            (run_dir / "decisions.jsonl").write_text('{"new": true}\n')
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-active",
                 "run_dir": str(run_dir.resolve()),
                 "mode": "live", "started_utc": "t1"}))
            got, run_id = resolve_run_dir(root)
            self.assertEqual(got, run_dir.resolve())
            self.assertEqual(run_id, "run-active")

    def test_no_run_dir_litter_when_scorer_load_fails(self):
        """#4 live-test finding: the run dir + pointer must be allocated
        AFTER the scorer loads — a refused/failed load leaves no empty
        run-<id> dir and no misleading latest.json pointer."""
        import argparse as _argparse
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            eve = td / "eve.json"
            eve.write_text("")
            args = _argparse.Namespace(
                iface="lo", pcap_stream=None, eve=str(eve), out=str(td),
                record_features=False, capture_file=None)
            from nids import runtime as _rt
            with mock.patch.object(cli, "_scorer",
                                   side_effect=SystemExit("refused")), \
                 mock.patch.object(_rt, "allocate_run_dir",
                                   wraps=_rt.allocate_run_dir) as alloc:
                with self.assertRaises(SystemExit):
                    cli.cmd_live(args)
            alloc.assert_not_called()   # nothing littered on refusal


# ---------------------------------------------------------------- P0-2


class _BrokenScorer:
    """A scorer whose model_set lacks payload_sha256 — the error path
    itself must still survive (last-resort isolation)."""
    features = ["f1"]
    model_set = {"fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}

    def score_row(self, x):
        raise RuntimeError("boom")


class _CrashyScorer:
    """Mimics the verified production failure: sklearn raises
    ValueError('Input contains NaN') on a NaN row; normal rows score
    normally. Also supports an always-raise mode for generic errors."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}

    def __init__(self, always_raise=False):
        self.always_raise = always_raise

    def score_row(self, x):
        if x[0] != x[0]:                      # NaN propagated to sklearn
            raise ValueError("Input contains NaN")
        if self.always_raise:
            raise RuntimeError("detector exploded")
        pred = float(x[0]) >= 0.9
        return {"pcts": {}, "fused": float(x[0]), "fusion_pred": pred,
                "core_alert": pred, "spec_alarms": {"multimodz": False},
                "route": "confident_attack" if pred
                else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


class _OkTeacher:
    degraded = False
    alerts = []
    warning = None

    def start(self):
        pass

    def stop(self):
        pass

    def join(self, timeout=None):
        pass

    def correlate(self, flows):
        return {}


def _flow(ts, f1, dport=443):
    return {"timestamp": ts, "src_ip": "10.0.0.1", "src_port": 40000,
            "dst_ip": "10.0.0.2", "dst_port": dport, "protocol": "tcp",
            "f1": f1}


class P02PerFlowFaultIsolation(unittest.TestCase):
    def _pipeline(self, td, scorer):
        from nids.runtime import AuditWorker, Pipeline
        p = Pipeline("replay", scorer, td, teacher=_OkTeacher())
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def test_nan_flow_does_not_kill_run_and_routes_error(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _CrashyScorer())
            p.handle_flow(_flow(1000.0, float("nan")), "gc")   # must not raise
            p.handle_flow(_flow(1001.0, 0.10), "gc")           # run continues
            dec = _jsonl(td / "decisions.jsonl")
            self.assertEqual(len(dec), 2)
            err, ok = dec[0], dec[1]
            self.assertEqual(err["reason"], "ingest_error")
            self.assertEqual(err["route"], "uncertain")   # NOT normal
            self.assertEqual(err["verdict"], "error")     # NOT normal
            self.assertIsNone(err["fused"])
            self.assertEqual(ok["verdict"], "normal")     # processing lives
            self.assertEqual(ok["route"], "confident_normal")

    def test_nan_error_is_structured_and_auditable(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _CrashyScorer())
            p.handle_flow(_flow(1000.0, float("nan")), "gc")
            evs = [e for e in _jsonl(td / "loop_events.jsonl")
                   if e.get("type") == "ingest_error"]
            self.assertEqual(len(evs), 1)
            ev = evs[0]
            for k in ("error_class", "error", "key", "emitter", "ts"):
                self.assertIn(k, ev)
            self.assertEqual(ev["error_class"], "nan_feature")
            self.assertIn("NaN", ev["error"])
            self.assertEqual(p.ingest_errors,
                             {"ingest_errors_total": 1,
                              "nan_feature_errors": 1,
                              "scoring_errors": 0})

    def test_generic_scoring_error_isolated_and_counted(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _CrashyScorer(always_raise=True))
            p.handle_flow(_flow(1000.0, 0.10), "gc")   # must not raise
            p.handle_flow(_flow(1001.0, 0.10), "gc")   # still alive
            dec = _jsonl(td / "decisions.jsonl")
            self.assertEqual(len(dec), 2)
            self.assertTrue(all(d["verdict"] == "error" for d in dec))
            self.assertEqual(p.ingest_errors["scoring_errors"], 2)
            self.assertEqual(p.ingest_errors["ingest_errors_total"], 2)

    def test_error_counters_reach_report(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _CrashyScorer())
            p.handle_flow(_flow(1000.0, float("nan")), "gc")
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["ingest_errors"]["ingest_errors_total"], 1)
            self.assertEqual(rep["ingest_errors"]["nan_feature_errors"], 1)
            self.assertEqual(rep["ingest_errors"]["scoring_errors"], 0)

    def test_error_flow_not_aggregated_but_correlated(self):
        """An errored flow must never fabricate an incident (verdict !=
        attack) yet stays correlation-visible (EVERY decision rule)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _CrashyScorer())
            p.handle_flow(_flow(1000.0, float("nan")), "gc")
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["aggregation"]["incidents"], 0)
            self.assertEqual(len(_jsonl(td / "incidents.jsonl")), 0)

    def test_broken_error_path_does_not_kill_capture(self):
        """P0-2 last resort: even a failure INSIDE the error handler
        (here: scorer.model_set missing payload_sha256) must not raise
        out of handle_flow — the capture thread always survives and the
        failure is loudly recorded as an ingest_error_fatal EVENT (the
        decision stream is never polluted with a non-decision line)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _BrokenScorer())
            p.handle_flow(_flow(1000.0, 0.10), "gc")     # must not raise
            p.handle_flow(_flow(1001.0, 0.10), "gc")     # still alive
            evs = [e for e in _jsonl(td / "loop_events.jsonl")
                   if e.get("type") == "ingest_error_fatal"]
            self.assertEqual(len(evs), 2)
            self.assertEqual(_jsonl(td / "decisions.jsonl"), [])


# ---------------------------------------------------------------- P0-3


def _manifest_for(models_dir, pin):
    return {"version": "V1.9", "immutable_artifacts": {
        "live_trial.pkl": {
            "state": "promoted",
            "promoted_path": str(Path(models_dir) / "live_trial.pkl"),
            "promoted_sha256": pin},
        "d28_fusion.json": {
            "state": "promoted",
            "promoted_sha256": "x"}}}


class P03ArtifactBoundStartup(unittest.TestCase):
    def _models(self, payload_bytes):
        td = tempfile.mkdtemp(prefix="p03_models.")
        self.addCleanup(shutil.rmtree, td, ignore_errors=True)
        models = Path(td) / "models"
        models.mkdir(parents=True)
        (models / "live_trial.pkl").write_bytes(payload_bytes)
        return models

    def test_modified_payload_refused_before_pickle_load(self):
        from nids.scoring import D28Scorer
        models = self._models(b"\x80\x04 fake payload bytes")
        pin = "0" * 64                      # manifest pins DIFFERENT bytes
        (models.parent / "PRODUCT_MANIFEST.json").write_text(
            json.dumps(_manifest_for(models, pin)))
        s = D28Scorer(models_dir=models)    # manifest_path auto -> parent
        with mock.patch("nids.scoring.pickle.load",
                        side_effect=AssertionError("unpickled!")) as m:
            with self.assertRaises(SystemExit):
                s.load()
            m.assert_not_called()           # refused BEFORE unpickling

    def test_wrong_sha_in_manifest_refused(self):
        from nids.scoring import D28Scorer
        models = self._models(b"\x80\x04 fake payload bytes")
        (models.parent / "PRODUCT_MANIFEST.json").write_text(
            json.dumps(_manifest_for(models, "f" * 64)))
        s = D28Scorer(models_dir=models)
        with self.assertRaises(SystemExit):
            s.load()

    def test_matching_sha_reaches_pickle_load(self):
        from nids.features import ordering_sha256
        from nids.scoring import D28Scorer
        data = b"\x80\x04 fake payload bytes"
        models = self._models(data)
        # contract load happens before the sha guard — provide a minimal one
        feats = ["a", "b"]
        (models / "feature_contract.json").write_text(json.dumps(
            {"feature_count": 2, "features": feats,
             "ordering_sha256": ordering_sha256(feats)}))
        pin = hashlib.sha256(data).hexdigest()
        (models.parent / "PRODUCT_MANIFEST.json").write_text(
            json.dumps(_manifest_for(models, pin)))
        s = D28Scorer(models_dir=models)
        sentinel = RuntimeError("reached-pickle-load")
        with mock.patch("nids.scoring.pickle.load", side_effect=sentinel):
            with self.assertRaises(RuntimeError):
                s.load()                    # guard PASSED, load reached

    def test_missing_manifest_refuses_auto_startup(self):
        from nids.scoring import D28Scorer
        models = self._models(b"\x80\x04 fake payload bytes")
        s = D28Scorer(models_dir=models)    # auto: no manifest beside it
        with mock.patch("nids.scoring.pickle.load",
                        side_effect=AssertionError("unpickled!")):
            with self.assertRaises(SystemExit):
                s.load()

    def test_missing_manifest_entry_refuses(self):
        from nids.scoring import D28Scorer
        models = self._models(b"\x80\x04 fake payload bytes")
        m = _manifest_for(models, "0" * 64)
        del m["immutable_artifacts"]["live_trial.pkl"]
        (models.parent / "PRODUCT_MANIFEST.json").write_text(json.dumps(m))
        s = D28Scorer(models_dir=models)
        with self.assertRaises(SystemExit):
            s.load()

    def test_modified_fusion_artifact_refused(self):
        """Precise fusion guard: payload passes its pin (minimal valid
        contract+payload), the fusion artifact does NOT -> refused before
        fusion.load_fusion_artifact."""
        from nids.features import ordering_sha256
        from nids.scoring import D28Scorer
        feats = ["a", "b"]
        payload = pickle.dumps({"features": feats,
                                "scaler": {"min": [0.0, 0.0],
                                           "span": [1.0, 1.0]}})
        models = self._models(payload)
        (models / "feature_contract.json").write_text(json.dumps(
            {"feature_count": 2, "features": feats,
             "ordering_sha256": ordering_sha256(feats)}))
        (models / "d28_fusion.json").write_text('{"tau_deployed": 0.5}')
        m = _manifest_for(models, hashlib.sha256(payload).hexdigest())
        m["immutable_artifacts"]["d28_fusion.json"]["promoted_sha256"] = "e" * 64
        (models.parent / "PRODUCT_MANIFEST.json").write_text(json.dumps(m))
        s = D28Scorer(models_dir=models)
        with self.assertRaises(SystemExit) as cm:
            s.load()
        self.assertIn("d28_fusion.json", str(cm.exception))

    def test_promoted_artifacts_start_normally(self):
        """The real product startup: promoted models + product manifest
        (auto) -> load succeeds and is recorded as manifest-verified."""
        from nids.scoring import D28Scorer
        s = D28Scorer(models_dir=PRODUCT / "models")    # auto manifest
        info = s.load()
        self.assertEqual(len(s.features), 59)
        self.assertTrue(info["manifest_verified"])
        self.assertEqual(s.model_set["payload_sha256"], _sha(
            PRODUCT / "models" / "live_trial.pkl"))


# ---------------------------------------------------------------- P0-3
# (verify-gate follow-up: the integrity engine itself must obey the same
# contract — the payload sha is checked BEFORE unpickling, also in
# check_p5, because `verify` is the systemd ExecStartPre refusal gate and
# pickle.load executes attacker-controlled __reduce__ code)


def _verify_manifest(models_dir, pin):
    """Minimal manifest for the integrity engine: config schema copied +
    re-pinned so P1 passes; feature_contract entry WITHOUT a sha pin (P1
    skips it, content irrelevant on the refusal path); runtime_sources
    empty (P6/P7/P8 pass vacuously); payload entries pin `pin` for BOTH
    the promoted and research records (the exact chain P2/P5 enforce)."""
    return {"version": "V1.9", "immutable_artifacts": {
        "live_trial.pkl": {
            "state": "promoted",
            "research_path": "r/out/models/live_trial.pkl",
            "expected_sha256_research": pin,
            "promoted_path": str(Path(models_dir) / "live_trial.pkl"),
            "promoted_sha256": pin},
        "feature_contract.json": {
            "state": "defined",
            "path": "models/feature_contract.json"}},
        "config_schema": {
            "version": "v1", "path": "config/config.schema.json",
            "sha256": "re-pinned-by-_verify_manifest",
            "operational_keys_only": True,
            "forbidden_categories_rejected": True},
        "runtime_sources": {"files": {}}}


class _PickleBomb:
    """A payload whose unpickling EXECUTES __reduce__ (os.system) — the
    classic pickle bomb: exactly what a tampered live_trial.pkl must
    never get to do inside the verify gate."""

    def __init__(self, marker):
        self.marker = str(marker)

    def __reduce__(self):
        return (os.system, (f"touch {self.marker} 2>/dev/null",))


class P03VerifyGateShaBeforeUnpickle(unittest.TestCase):
    def _tree(self, payload_bytes, pin):
        td = tempfile.mkdtemp(prefix="p03_verify.")
        self.addCleanup(shutil.rmtree, td, ignore_errors=True)
        root = Path(td)
        models = root / "models"
        models.mkdir()
        (models / "live_trial.pkl").write_bytes(payload_bytes)
        (models / "feature_contract.json").write_text('{"feature_count": 59}')
        (root / "config").mkdir()
        shutil.copyfile(PRODUCT / "config" / "config.schema.json",
                        root / "config" / "config.schema.json")
        m = _verify_manifest(models, pin)
        m["config_schema"]["sha256"] = _sha(
            root / "config" / "config.schema.json")
        (root / "PRODUCT_MANIFEST.json").write_text(json.dumps(m))
        return root

    def test_tampered_payload_refused_without_unpickling(self):
        """A payload whose sha mismatches the pin must NEVER reach
        pickle.load: the manifest keeps the V1.8 pin while the file is a
        pickle bomb (__reduce__ -> os.system touch). Refusal = verify
        verdict FAIL + the four byte-identical P5 rows failing + the
        side effect never executed."""
        from nids.integrity import verify
        with tempfile.TemporaryDirectory() as side:
            marker = Path(side) / "PWNED"
            bomb = pickle.dumps(_PickleBomb(marker))
            root = self._tree(bomb, pin="e" * 64)     # file sha != pin
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res = verify(root)
            self.assertEqual(res["verdict"], "FAIL")
            rows = {c["check"]: c for c in res["checks"]}
            for name in ("P5 feature contract: count",
                         "P5 feature contract: ordering == payload",
                         "P5 feature contract: ordering sha recomputes",
                         "P5 scaler dimensions == feature count"):
                self.assertIn(name, rows, name)
                self.assertFalse(rows[name]["pass"], name)
                self.assertIn("sha unverified", rows[name]["detail"], name)
            self.assertFalse(marker.exists(),
                             "unpickled a tampered payload!")


# ---------------------------------------------------------------- memory
# (hardening follow-ups: the decision log is the ONLY per-decision store —
# the Pipeline keeps bounded aggregates and streams decisions.jsonl; the
# live stop Event armed across the scorer load survives into run_live_mode)


class _HitTeacher(_OkTeacher):
    """Teacher stub whose correlate() labels one known canonical 5-tuple
    (hit shape identical to LiveTeacher: teacher_label + confidence)."""

    def __init__(self, corr):
        self.alerts = []
        self.timings = {}
        self._corr = corr

    def correlate(self, flows):
        return dict(self._corr)


class _LiveScorer:
    """Minimal scorer for run_live_mode wiring (ref_fused feeds the audit
    worker's drift attach); no flow is scored in the preset-stop test."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub",
                 "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}
    ref_fused = [0.0]

    def score_row(self, x):
        pred = float(x[0]) >= 0.9
        return {"pcts": {}, "fused": float(x[0]),
                "fusion_pred": pred, "core_alert": pred,
                "spec_alarms": {"multimodz": False},
                "route": "confident_attack" if pred
                else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


def _hit_key():
    from nids.alerts import canon
    return "|".join(str(x) for x in
                    canon("10.0.0.1", 40000, "10.0.0.2", 443, "tcp"))


class MemoryHardenedPipeline(unittest.TestCase):
    def _pipeline(self, td, teacher):
        from nids.runtime import AuditWorker, Pipeline
        p = Pipeline("replay", _CrashyScorer(), td, teacher=teacher)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def test_teacher_merge_labels_hit_and_preserves_all_other_bytes(self):
        """The merge streams the on-disk run section: the hit line gains
        the teacher fields exactly as before, EVERY other byte (previous
        runs' lines included) survives byte-identical, and the report
        counts the single labeled flow."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            prev = "".join(
                json.dumps({"type": "decision", "prev": i}) + "\n"
                for i in range(3))
            (td / "decisions.jsonl").write_text(prev)  # BEFORE Pipeline
            teacher = _HitTeacher({_hit_key(): {"teacher_label": "attack",
                                                "confidence": 0.9}})
            p = self._pipeline(td, teacher)
            for i in range(5):
                p.handle_flow(_flow(1000.0 + i, 0.10,
                                    dport=443 if i == 2 else 10000 + i),
                              "gc")
            path = td / "decisions.jsonl"
            before = path.read_bytes().splitlines(keepends=True)
            rep = p.run_common_tail({"packets": 0})
            after = path.read_bytes().splitlines(keepends=True)
            self.assertEqual(len(after), len(before))
            changed = [i for i in range(len(after))
                       if before[i] != after[i]]
            self.assertEqual(changed, [3 + 2])   # prev offset + hit flow
            hit = json.loads(after[3 + 2])
            self.assertEqual(hit["teacher_label"], "attack")
            self.assertEqual(hit["teacher_confidence"], 0.9)
            # delta 19: honest rename — the field is the AGE from the
            # decision to the end-of-run label merge, not a latency
            self.assertIsNotNone(hit["teacher_label_age_ms"])
            self.assertGreaterEqual(hit["teacher_label_age_ms"], 0.0)
            self.assertNotIn("teacher_latency_ms", hit)
            self.assertEqual(rep["teacher"]["labeled_flows"], 1)
            self.assertEqual(rep["budgets"]["teacher_max_label_age_ms"],
                             hit["teacher_label_age_ms"])
            self.assertNotIn("budget_teacher_ms", rep["budgets"])

    def test_merge_skips_externally_truncated_log(self):
        """Evidence-tampering corner: if decisions.jsonl shrinks below
        this run's start offset, the merge must NOT rewrite (that would
        fabricate evidence) — it records teacher_merge_skipped instead."""
        import time as _time
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "decisions.jsonl").write_text('{"prev": 0}\n')
            teacher = _HitTeacher({_hit_key(): {"teacher_label": "attack",
                                                "confidence": 0.9}})
            p = self._pipeline(td, teacher)
            p.handle_flow(_flow(1000.0, 0.10, dport=443), "gc")
            (td / "decisions.jsonl").write_bytes(b"")   # external truncate
            n = p.merge_teacher(teacher._corr, _time.time())
            self.assertEqual(n, 0)
            self.assertEqual((td / "decisions.jsonl").read_bytes(), b"")
            evs = [e for e in _jsonl(td / "loop_events.jsonl")
                   if e.get("type") == "teacher_merge_skipped"]
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["reason"], "decisions.jsonl truncated")

    def test_pipeline_keeps_no_per_flow_decision_list(self):
        """The OOM fix: no attribute holds the run's decision dicts —
        only the bounded decision count survives."""
        with tempfile.TemporaryDirectory() as td:
            p = self._pipeline(Path(td), _OkTeacher())
            for i in range(7):
                p.handle_flow(_flow(1000.0 + i, 0.10), "gc")
            self.assertFalse(hasattr(p, "decisions"))
            self.assertEqual(p.n_decisions, 7)

    def test_report_aggregates_equal_disk_derived_values(self):
        """The report is built from the bounded aggregates yet must carry
        IDENTICAL values to deriving from the decision lines on disk
        (old route_counts/emitter_counts/budget_summary over the jsonl
        read back)."""
        from nids.runtime import (budget_summary, emitter_counts,
                                  route_counts)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, _OkTeacher())
            for i in range(4):
                p.handle_flow(_flow(1000.0 + i, 0.10), "gc")
            p.handle_flow(_flow(1004.0, 0.95), "gc")              # attack
            p.handle_flow(_flow(1005.0, float("nan")), "flush")   # error
            rep = p.run_common_tail({"packets": 0})
            dec = _jsonl(td / "decisions.jsonl")
            self.assertEqual(len(dec), 6)
            self.assertEqual(rep["flows"], 6)
            self.assertEqual(rep["flows"], len(dec))
            self.assertEqual(rep["route_counts"], route_counts(dec))
            self.assertEqual(rep["route_counts"],
                             {"confident_normal": 4,
                              "confident_attack": 1, "uncertain": 1})
            self.assertEqual(rep["emitter_counts"], emitter_counts(dec))
            self.assertEqual(rep["emitter_counts"],
                             {"gc": 5, "flush": 1})
            self.assertEqual(rep["budgets"], budget_summary(dec))

    def test_run_live_mode_uses_caller_stop_event(self):
        """SIGTERM-race fix: the Event armed in cmd_live BEFORE the
        scorer load must be the SAME event run_live_mode installs its
        handlers on and hands to nids.capture.run_live — a preset stop
        ends the run promptly instead of being lost."""
        import threading
        import nids.capture as capture_mod
        from nids.runtime import run_live_mode
        from scapy.all import IP, TCP, wrpcap
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            pcap = td / "tiny.pcap"
            wrpcap(str(pcap),
                   [IP(src="10.0.0.9", dst="10.0.0.10") /
                    TCP(sport=1234, dport=80, flags="S")
                    for _ in range(3)])
            stop = threading.Event()
            stop.set()                       # stop already requested
            out = {}
            with contextlib.redirect_stdout(io.StringIO()):
                with mock.patch.object(capture_mod, "run_live",
                                       wraps=capture_mod.run_live) as rl, \
                     mock.patch("signal.signal"):
                    t = threading.Thread(
                        target=lambda: out.update(
                            report=run_live_mode(
                                "lo", str(pcap), str(td), _LiveScorer(),
                                "unused-eve", teacher=_OkTeacher(),
                                stop_event=stop)),
                        daemon=True)
                    t.start()
                    t.join(timeout=30.0)
            self.assertFalse(t.is_alive(),
                             "run_live_mode ignored the preset stop")
            rl.assert_called_once()
            self.assertIs(rl.call_args.args[3], stop)
            self.assertEqual(out["report"]["mode"], "live")
            self.assertEqual(out["report"]["flows"], 0)
            self.assertTrue((td / "live_report.json").is_file())


# ------------------------------------------------------------------- A1
# (single emission per flow, 2026-09-28: cicflowmeter handed the same
# flow to the pipeline twice — gc + sweep, 484 keys / 4 h live run.
# Root cause fixed in nids/flow.sweep (race regression:
# tests/test_flow_sweep.py); the Pipeline recent-key guard here is the
# defence-in-depth layer: first emission of a key wins, bounded memory.)


class A1RecentKeyGuard(unittest.TestCase):
    def _pipeline(self, td):
        from nids.runtime import AuditWorker, Pipeline
        p = Pipeline("replay", _CrashyScorer(), td, teacher=_OkTeacher())
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def test_duplicate_flow_emits_one_decision_line_and_is_counted(self):
        """The measured live defect: the same key arriving twice (gc then
        sweep) must yield ONE decision line; the counter and the report
        field record the suppression; a different key is unaffected."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            p.handle_flow(_flow(1000.0, 0.10, dport=443), "gc")
            p.handle_flow(_flow(1000.0, 0.10, dport=443), "sweep")  # dup
            p.handle_flow(_flow(1001.0, 0.10, dport=443), "gc")     # new key
            dec = _jsonl(td / "decisions.jsonl")
            self.assertEqual(len(dec), 2)
            keys = [d["key"] for d in dec]
            self.assertEqual(len(set(keys)), 2)      # one line per key
            self.assertEqual(p.duplicates_suppressed, 1)
            self.assertEqual(p.n_decisions, 2)
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["ingest"]["duplicates_suppressed"], 1)

    def test_duplicate_of_errored_flow_is_suppressed_too(self):
        """The guard runs FIRST, so an errored flow is recorded in the
        recent keys and its duplicate is suppressed as well (the error
        evidence stays: one ingest_error decision + event, unchanged)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            p.handle_flow(_flow(1000.0, float("nan")), "gc")
            p.handle_flow(_flow(1000.0, float("nan")), "sweep")
            dec = _jsonl(td / "decisions.jsonl")
            self.assertEqual(len(dec), 1)
            self.assertEqual(dec[0]["reason"], "ingest_error")
            evs = [e for e in _jsonl(td / "loop_events.jsonl")
                   if e.get("type") == "ingest_error"]
            self.assertEqual(len(evs), 1)
            self.assertEqual(p.duplicates_suppressed, 1)

    def test_every_1000th_suppression_writes_one_loop_event(self):
        """Suppressed duplicates are never hidden silently: one
        duplicate_suppressed event per 1,000 (n=1000, n=2000 here)."""
        from nids.runtime import RUNTIME_VERSION
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            p.handle_flow(_flow(1000.0, 0.10), "gc")      # the original
            for i in range(2500):                         # duplicates
                p.handle_flow(_flow(1000.0, 0.10), "sweep")
            evs = [e for e in _jsonl(td / "loop_events.jsonl")
                   if e.get("type") == "duplicate_suppressed"]
            self.assertEqual(len(evs), 2)
            self.assertEqual(evs[0]["n"], 1000)
            self.assertEqual(evs[1]["n"], 2000)
            self.assertEqual(evs[1]["runtime_version"], RUNTIME_VERSION)
            self.assertEqual(p.duplicates_suppressed, 2500)

    def test_recent_keys_bounded_at_cap_and_oldest_evicted(self):
        """Bounded memory (hardening rule): 200k DISTINCT keys never
        leave more than RECENT_KEYS_MAX entries; eviction is
        insertion-ordered (the OLDEST key is the one evicted), so a
        re-emission of an evicted key is treated as a new flow."""
        from nids.runtime import RECENT_KEYS_MAX, _safe_flow_key
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            p.aggregator = mock.Mock()     # post-detection channels are
            p.correlation = mock.Mock()    # not what this test exercises
            with mock.patch("nids.runtime.jappend"):
                for i in range(200_000):
                    p.handle_flow(_flow(1000.0 + i, 0.10), "gc")
            self.assertEqual(len(p._recent_keys), RECENT_KEYS_MAX)
            kept = _flow(1000.0 + (200_000 - RECENT_KEYS_MAX), 0.10)
            dropped = _flow(1000.0 + (200_000 - RECENT_KEYS_MAX - 1), 0.10)
            self.assertIn(_safe_flow_key(kept), p._recent_keys)
            self.assertNotIn(_safe_flow_key(dropped), p._recent_keys)
            # evicted key is NOT remembered: re-emission is a new flow
            n_before = p.n_decisions
            with mock.patch("nids.runtime.jappend"):
                p.handle_flow(_flow(1000.0, 0.10), "gc")
            self.assertEqual(p.n_decisions, n_before + 1)
            self.assertEqual(p.duplicates_suppressed, 0)


class AuditWorkerBoundedCounters(unittest.TestCase):
    """Memory hardening (2026-09-28): the worker keeps ONLY a bounded
    counter — in degraded-teacher mode every flow is escalated, so the
    old per-case list materialized millions of dicts on a long run
    (OOM before live_report.json could be written). Delta 18
    (2026-10-04): the feedback_queue.jsonl mirror and the
    d7_trigger/update_denied loop events are gone; at drain end ONE PSI
    drift number is computed for live_report.json. Delta 19
    (2026-10-04): the second counter (n_trusted) is gone too — the
    `trusted` flag never fired with the live Suricata-only teacher and
    gated nothing."""

    def test_counters_only_no_mirror_no_trigger_events(self):
        from nids.runtime import AuditWorker
        events = []
        with tempfile.TemporaryDirectory() as td:
            w = AuditWorker(events.append, Path(td))
            self.assertFalse(hasattr(w, "cases"),
                             "per-case list is back — OOM risk")
            for i in range(60):
                w.submit({"correction": "c", "key": f"k{i}"})
            w.start()
            w.stop()
            w.join(timeout=5.0)
            self.assertFalse(w.is_alive())
            self.assertEqual(w.n_cases, 60)
            # delta 19: the dead n_trusted counter is gone — the
            # `trusted` flag never fired with the live Suricata-only
            # teacher (confidence <= 0.65 < old T_TRUST 0.80)
            self.assertFalse(hasattr(w, "n_trusted"),
                             "n_trusted is back — dead metric revived")
            # delta 18: no mirror file is written and NO loop events
            # are emitted — no d7_trigger, no update_denied
            self.assertFalse(
                (Path(td) / "feedback_queue.jsonl").exists())
            self.assertEqual(events, [])

    def test_drift_psi_computed_once_at_drain_end(self):
        """Same guard as the old trigger path: with a ref distribution
        and >= PSI_MIN_SAMPLE live samples, drain end yields a float
        psi_fused + bool exceeds; with too few live samples psi_fused
        stays None. Attributes exist even if the thread never ran."""
        import numpy as np
        from nids.runtime import AuditWorker, PSI_MIN_SAMPLE
        events = []
        rng = np.random.default_rng(7)
        ref = rng.normal(0.0, 1.0, 500)
        with tempfile.TemporaryDirectory() as td:
            w = AuditWorker(events.append, Path(td))
            self.assertIsNone(w.psi_fused)
            self.assertEqual(w.psi_n_live, 0)
            self.assertFalse(w.psi_exceeds)
            w.attach_drift(ref, rng.normal(0.0, 1.0, PSI_MIN_SAMPLE + 50))
            for i in range(3):
                w.submit({"key": f"k{i}"})
            w.start()
            w.stop()
            w.join(timeout=5.0)
            self.assertIsInstance(w.psi_fused, float)
            self.assertIsInstance(w.psi_exceeds, bool)
            self.assertFalse(w.psi_exceeds)      # same distribution
            self.assertEqual(w.psi_n_live, PSI_MIN_SAMPLE + 50)
            w2 = AuditWorker(events.append, Path(td))
            w2.attach_drift(ref, [0.1, 0.2])     # too few live samples
            w2.start()
            w2.stop()
            w2.join(timeout=5.0)
            self.assertIsNone(w2.psi_fused)
            self.assertEqual(w2.psi_n_live, 2)
            self.assertFalse(w2.psi_exceeds)

    def test_final_report_carries_drift_block_and_no_queue_update(self):
        """Delta 18: run_common_tail's report carries the single `drift`
        PSI block and queue = {n_cases} (delta 19: no n_trusted) — no
        `queue.update`."""
        import numpy as np
        from nids.runtime import AuditWorker, Pipeline, PSI_THRESHOLD
        rng = np.random.default_rng(11)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = Pipeline("replay", _CrashyScorer(), td,
                         teacher=_OkTeacher())
            p.worker = AuditWorker(p.sink, td)
            p.worker.attach_drift(rng.normal(0.0, 1.0, 500),
                                  rng.normal(0.0, 1.0, 300))
            p.worker.start()
            for i in range(4):
                p.handle_flow(_flow(1000.0 + i, 0.10), "gc")
            rep = p.run_common_tail({"packets": 0})
        self.assertEqual(rep["queue"], {"n_cases": 0})
        self.assertNotIn("update", rep["queue"])
        self.assertEqual(set(rep["drift"]),
                         {"psi_fused", "n_live", "threshold", "exceeds"})
        self.assertIsInstance(rep["drift"]["psi_fused"], float)
        self.assertEqual(rep["drift"]["n_live"], 300)
        self.assertEqual(rep["drift"]["threshold"], PSI_THRESHOLD)
        self.assertIsInstance(rep["drift"]["exceeds"], bool)


# ------------------------------------------------------------------- A2
# (checkpoint report, 2026-09-28: a run killed without a clean stop —
# power-off, SIGKILL, OOM — used to leave NO report at all; a real 8 h
# run lost its whole summary that way. live_report.partial.json is now
# rewritten atomically (tmp + replace) on a checkpoint interval from
# the bounded aggregates only; the final live_report.json is unchanged
# and still written only at a clean stop; the partial file is evidence
# (P0-1) and never deleted.)


class A2PartialReportCheckpoint(unittest.TestCase):
    def _pipeline(self, td, n_flows=3):
        from nids.runtime import AuditWorker, Pipeline
        p = Pipeline("live", _CrashyScorer(), td, teacher=_OkTeacher())
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        for i in range(n_flows):
            p.handle_flow(_flow(1000.0 + i, 0.10), "gc")
        return p

    @staticmethod
    def _no_lists(o):
        """No list anywhere in the snapshot => no per-decision data is
        even representable in the partial report."""
        if isinstance(o, list):
            return False
        if isinstance(o, dict):
            return all(A2PartialReportCheckpoint._no_lists(v)
                       for v in o.values())
        return True

    def test_write_partial_bounded_snapshot_valid_json_no_tmp_left(self):
        import time as _time
        from nids.runtime import Pipeline
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td, n_flows=4)
            p.write_partial(_time.time())
            path = td / "live_report.partial.json"
            self.assertTrue(path.is_file())
            r = json.loads(path.read_text())
            self.assertFalse(r["final"])
            for k in ("version", "mode", "generated", "uptime_s", "flows",
                      "ingest_errors", "duplicates_suppressed",
                      "route_counts", "emitter_counts", "budgets",
                      "queue", "run_dir"):
                self.assertIn(k, r, k)
            self.assertEqual(r["flows"], 4)
            self.assertEqual(r["route_counts"], {"confident_normal": 4})
            self.assertEqual(r["emitter_counts"], {"gc": 4})
            self.assertEqual(r["duplicates_suppressed"], 0)
            self.assertEqual(r["queue"], {"n_cases": 0})
            self.assertEqual(r["run_dir"], str(td))
            self.assertNotIn("decisions", r)
            self.assertTrue(self._no_lists(r), "per-decision data leaked")
            self.assertFalse(
                (td / "live_report.partial.json.tmp").exists())
            # a checkpoint may fire before the worker is wired: 0
            bare = Pipeline("live", _CrashyScorer(), td,
                            teacher=_OkTeacher())
            self.assertEqual(bare.partial_snapshot(_time.time())["queue"],
                             {"n_cases": 0})

    def test_write_partial_failure_never_raises_keeps_previous(self):
        """Atomicity: any failure inside the checkpoint (tmp write or
        replace) must neither escape write_partial nor damage the
        previous partial file — the last good checkpoint survives."""
        import time as _time
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            p.write_partial(_time.time())
            path = td / "live_report.partial.json"
            good = path.read_text()
            with self.assertLogs("nids.runtime", "ERROR") as cm:
                with mock.patch.object(Path, "write_text",
                                       side_effect=OSError("disk full")):
                    p.write_partial(_time.time())      # must NOT raise
            self.assertEqual(path.read_text(), good)
            self.assertFalse(
                (td / "live_report.partial.json.tmp").exists())
            self.assertIn("NIDS: partial report failed",
                          "\n".join(cm.output))

    def test_checkpoint_thread_writes_on_interval_and_stops_cleanly(self):
        import time as _time
        from nids.runtime import CheckpointThread
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            beats = []
            orig = p.write_partial

            def _beating(wall):
                orig(wall)
                beats.append(1)

            p.write_partial = _beating
            t = CheckpointThread(p, _time.time(), 0.05)
            self.assertTrue(t.daemon)   # a crash must never block exit
            t.start()
            deadline = _time.time() + 5.0
            while len(beats) < 2 and _time.time() < deadline:
                _time.sleep(0.01)
            self.assertGreaterEqual(len(beats), 2)
            path = td / "live_report.partial.json"
            self.assertTrue(path.is_file())
            self.assertFalse(json.loads(path.read_text())["final"])
            t.stop()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())
            settled = len(beats)        # stopped: no beat past the stop
            _time.sleep(0.15)
            self.assertEqual(len(beats), settled)

    def test_checkpoint_interval_zero_writes_nothing(self):
        """--checkpoint-s 0 disables the checkpoint entirely: the thread
        must not write even one partial file."""
        import time as _time
        from nids.runtime import CheckpointThread
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            t = CheckpointThread(p, _time.time(), 0)
            t.start()
            _time.sleep(0.2)
            self.assertFalse(
                (td / "live_report.partial.json").exists())
            t.stop()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())

    def test_status_running_shows_partial_report_block(self):
        from nids.runtime import status
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run_dir = root / "run-live"
            run_dir.mkdir()
            (run_dir / "decisions.jsonl").write_text(
                '{"type":"decision"}\n' * 3)
            (run_dir / "live_report.partial.json").write_text(json.dumps(
                {"version": "V1.9", "mode": "live", "final": False,
                 "generated": "2026-09-28T10:00:00+00:00",
                 "uptime_s": 125.3, "flows": 3,
                 "route_counts": {"confident_normal": 3}}))
            (root / "latest.json").write_text(json.dumps(
                {"run_id": "run-live", "run_dir": str(run_dir.resolve()),
                 "mode": "live", "started_utc": "t0"}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                status(root)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["status"], "running")   # keys unchanged
            self.assertEqual(out["run_id"], "run-live")
            self.assertEqual(out["flows_so_far"], 3)
            self.assertEqual(out["partial_report"],
                             {"generated": "2026-09-28T10:00:00+00:00",
                              "uptime_s": 125.3, "flows": 3,
                              "route_counts": {"confident_normal": 3}})

    def test_status_survives_corrupt_partial_file(self):
        """A truncated or non-dict partial file must never crash
        status: the running block prints, the partial block is skipped."""
        from nids.runtime import status
        for garbage in ('{"final": fals', "[1, 2]"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                run_dir = root / "run-live"
                run_dir.mkdir()
                (run_dir / "decisions.jsonl").write_text(
                    '{"type":"decision"}\n')
                (run_dir / "live_report.partial.json").write_text(garbage)
                (root / "latest.json").write_text(json.dumps(
                    {"run_id": "run-live",
                     "run_dir": str(run_dir.resolve()),
                     "mode": "live", "started_utc": "t0"}))
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    status(root)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["status"], "running")
                self.assertEqual(out["flows_so_far"], 1)
                self.assertNotIn("partial_report", out)

    def test_run_replay_writes_no_partial_file(self):
        """A2 scope: the checkpoint thread is LIVE-only — replay is
        deterministic and short, and its run dir must stay free of
        live_report.partial.json (replay outputs byte-identical, no
        new file)."""
        from scapy.all import IP, TCP, wrpcap
        from nids.runtime import run_replay
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            pcap = td / "tiny.pcap"
            wrpcap(str(pcap),
                   [IP(src="10.0.0.9", dst="10.0.0.10") /
                    TCP(sport=1234, dport=80, flags="S")
                    for _ in range(3)])
            out_dir = td / "replay-run"
            with contextlib.redirect_stdout(io.StringIO()):
                run_replay([str(pcap)], str(out_dir), _LiveScorer(),
                           teacher=_OkTeacher())
            self.assertTrue((out_dir / "live_report.json").is_file())
            self.assertFalse(
                (out_dir / "live_report.partial.json").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
