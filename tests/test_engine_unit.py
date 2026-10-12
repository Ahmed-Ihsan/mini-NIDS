"""ENGINE-V0.2 unit tests — engine package (new; no existing test touched).

Provenance
# origin:   new — V1.9 ensemble engine sidecar (spec
#           2026-09-23-ensemble-engine-design.md)
# delta:    tests cover only engine/*; nids/, models/, config/ untouched
"""
import array
import numpy as np
import pytest


class TestInfToMedianShim:
    def test_inf_and_nan_replaced_by_train_median(self):
        from engine.shim.bakeoff_lib import InfToMedian
        X = np.array([[1.0, 10.0],
                      [np.inf, 20.0],
                      [3.0, np.nan],
                      [-np.inf, 40.0]])
        t = InfToMedian().fit(X)
        out = t.transform(X)
        assert out.dtype == np.float64
        assert np.isfinite(out).all()
        # column 0: finite {1,3} median = 2.0 -> inf rows replaced by
        # 2.0, finite rows preserved (1.0, 3.0); column 1: nan -> 20.0
        assert out[1, 0] == 2.0 and out[3, 0] == 2.0
        assert out[0, 0] == 1.0 and out[2, 0] == 3.0
        assert out[2, 1] == 20.0

    def test_all_inf_column_falls_back_to_zero(self):
        from engine.shim.bakeoff_lib import InfToMedian
        X = np.array([[np.inf], [np.inf], [5.0 * np.inf]])
        t = InfToMedian().fit(X)
        assert float(t.median_[0]) == 0.0
        assert float(t.transform(X)[0, 0]) == 0.0

    def test_finite_values_pass_through(self):
        from engine.shim.bakeoff_lib import InfToMedian
        X = np.array([[1.0, 2.0], [3.0, 4.0]])
        out = InfToMedian().fit(X).transform(X)
        assert np.array_equal(out, X)


import hashlib
import logging
import json
import pickle
import threading
import time
from pathlib import Path

import numpy as np

PRODUCT_ROOT = Path(__file__).resolve().parent.parent
REAL_MANIFEST = PRODUCT_ROOT / "engine" / "artifacts" / "MANIFEST.json"
REAL_PAYLOAD = PRODUCT_ROOT / "engine" / "artifacts" / "top3.pkl"
PIN = ("f76b9f4194b27a8fb3c790e030fbfd25d8ba6066038c685ca2e7e215f860a765")

from engine.engine import (DISCLAIMER, EngineArtifactError, EnsembleEngine,
                           contract_hash, sha256_of)


def _product_contract():
    return json.loads((PRODUCT_ROOT / "models" / "feature_contract.json")
                      .read_text())


def _fake_product_root(tmp_path, features, feature_count=None):
    """A models/feature_contract.json stand-in with controlled features."""
    root = tmp_path / "fakeprod"
    (root / "models").mkdir(parents=True)
    fc = {"features": list(features),
          "feature_count": len(features) if feature_count is None
          else feature_count}
    (root / "models" / "feature_contract.json").write_text(
        json.dumps(fc))
    return root


def _fake_payload(tmp_path, **overrides):
    """Minimal top3.pkl stand-in for gate tests (no real sklearn fits)."""
    base = {
        "contract_hash": contract_hash(_product_contract()["features"]),
        "features": list(_product_contract()["features"]),
        "versions": {"python": "3.13.5", "sklearn": "1.9.0",
                     "numpy": "2.5.2", "pandas": "2.2.3"},
        "models": {n: {"threshold": 0.5} for n in
                   ("knn25_dist", "hist_gb", "extra_tree")},
    }
    base.update(overrides)
    p = tmp_path / "payload.pkl"
    with open(p, "wb") as fh:
        pickle.dump(base, fh)
    return p


def _tmp_engine(tmp_path, payload: Path, product_root=None, manifest=None):
    man = manifest or (tmp_path / "MANIFEST.json")
    man.write_text(json.dumps({"immutable_artifacts": {"top3.pkl": {
        "sha256": sha256_of(payload), "bytes": payload.stat().st_size}}}))
    return EnsembleEngine(product_root=product_root or tmp_path,
                          manifest_path=man,
                          payload_path=payload)


class TestIntegrityGates:
    def test_constants(self):
        assert DISCLAIMER.startswith("v27/D34 thresholds are frozen")
        from engine import ENGINE_VERSION
        assert ENGINE_VERSION == "ENGINE-V0.2"

    def test_sha256_of_matches_hashlib(self, tmp_path):
        p = tmp_path / "f.bin"
        p.write_bytes(b"engine")
        assert sha256_of(p) == hashlib.sha256(b"engine").hexdigest()

    def test_happy_load_real_artifact(self):
        eng = EnsembleEngine()          # real product root + manifest
        info = eng.load()
        # extra_tree stays in the pinned pickle but is IGNORED (V0.2)
        assert eng.thresholds == {"knn25_dist": 0.614144,
                                  "hist_gb": 0.46177}
        assert set(eng.models) == {"knn25_dist", "hist_gb"}
        assert len(eng.features) == 59
        assert eng.payload_sha256 == PIN
        assert info["gates"] == 5

    def test_gate1_payload_missing_refuses(self, tmp_path):
        eng = _tmp_engine(tmp_path, _fake_payload(tmp_path))
        eng.payload_path.unlink()
        with pytest.raises(EngineArtifactError):
            eng.load()

    def test_gate1_payload_drift_refuses(self, tmp_path):
        payload = _fake_payload(tmp_path)
        eng = _tmp_engine(tmp_path, payload)
        data = bytearray(payload.read_bytes())
        data[-1] ^= 0xFF                       # corrupt one byte
        payload.write_bytes(bytes(data))
        with pytest.raises(EngineArtifactError):
            eng.load()

    def test_gate2_contract_hash_drift_refuses(self, tmp_path):
        fake = _fake_product_root(
            tmp_path, _product_contract()["features"][:-1])   # 58 feats
        payload = _fake_payload(tmp_path)    # pinned to the REAL 59 feats
        eng = _tmp_engine(tmp_path, payload, product_root=fake)
        with pytest.raises(EngineArtifactError):
            eng.load()

    def test_gate3_feature_list_drift_refuses(self, tmp_path):
        feats = list(_product_contract()["features"])
        swapped = feats[:]; swapped[0], swapped[1] = swapped[1], swapped[0]
        fake = _fake_product_root(tmp_path, swapped)          # same hash? no:
        # order-sensitive hash changes, and payload list != production list
        payload = _fake_payload(tmp_path,
                                contract_hash=contract_hash(swapped))
        eng = _tmp_engine(tmp_path, payload, product_root=fake)
        with pytest.raises(EngineArtifactError):
            eng.load()

    def test_gate4_version_mismatch_refuses(self, tmp_path):
        payload = _fake_payload(
            tmp_path, versions={"python": "3.13.5", "sklearn": "0.0.1",
                                "numpy": "2.5.2"})
        eng = _tmp_engine(tmp_path, payload)
        with pytest.raises(EngineArtifactError):
            eng.load()

    def test_gate5_missing_model_refuses(self, tmp_path):
        models = {n: {"threshold": 0.5} for n in
                  ("knn25_dist", "hist_gb", "extra_tree")}
        del models["hist_gb"]              # a REQUIRED model (V0.2)
        payload = _fake_payload(tmp_path, models=models)
        eng = _tmp_engine(tmp_path, payload)
        with pytest.raises(EngineArtifactError):
            eng.load()

    def test_shim_registered_no_research_tree(self):
        import sys
        from engine import engine as eng_mod
        assert "bakeoff_lib" in sys.modules
        assert eng_mod.__name__ == "engine.engine"
        assert not any("MazeGame" in p for p in sys.path)


from engine.engine import ensemble_rule, pipeline_scores


@pytest.fixture(scope="module")
def loaded_engine():
    eng = EnsembleEngine()
    eng.load()
    return eng


def _synthetic_vector(seed=0, inf=False):
    rng = np.random.default_rng(seed)
    x = rng.uniform(0.0, 1000.0, size=59)
    if inf:
        x[3] = np.inf
        x[7] = -np.inf
    return x


class TestScoreVector:
    def test_scores_equal_manual_proba(self, loaded_engine):
        x = _synthetic_vector(1)
        models_out, ens = loaded_engine.score_vector(x)
        xa = np.asarray(x, dtype=np.float64).reshape(1, -1)
        for name in ("knn25_dist", "hist_gb"):
            pipe = loaded_engine.models[name]["pipeline"]
            # full-pipeline predict on the RAW vector: sklearn applies
            # clean/sc exactly once — the v27 pipeline_scores semantics
            # (pipe.predict_proba(pipe[:-1].transform(x)) would
            # double-transform and is NOT the reference)
            ref = float(pipe.predict_proba(xa)[0, 1])
            # score is the rounded (6dp) emitted value — spec §7 schema
            assert models_out[name]["score"] == round(ref, 6)
            assert abs(models_out[name]["score"] - ref) <= 5e-7
            assert models_out[name]["threshold"] == \
                loaded_engine.thresholds[name]
            assert models_out[name]["alert"] == \
                (models_out[name]["score"]
                 >= models_out[name]["threshold"])

    def test_inf_vector_scores_finite(self, loaded_engine):
        models_out, _ = loaded_engine.score_vector(
            _synthetic_vector(2, inf=True))
        for name, m in models_out.items():
            assert np.isfinite(m["score"]), name

    def test_wrong_length_refused(self, loaded_engine):
        with pytest.raises(ValueError):
            loaded_engine.score_vector(np.zeros(58))


class TestEnsembleRule:
    def test_majority(self):
        # V0.2: attack iff BOTH (2-of-2) models alert
        assert ensemble_rule({"a": {"alert": True},
                              "b": {"alert": True}}) == \
            {"alerts": 2, "verdict": "attack", "rule": "majority2of2"}
        assert ensemble_rule({"a": {"alert": True},
                              "b": {"alert": False}})["verdict"] == "normal"
        assert ensemble_rule({"a": {"alert": False},
                              "b": {"alert": False}})["verdict"] == "normal"

    def test_boundary_score_equals_threshold_alerts(self):
        m = {"knn25_dist": {"score": 0.614144, "threshold": 0.614144,
                            "alert": True},
             "hist_gb": {"score": 0.0, "threshold": 0.46177,
                         "alert": False}}
        out = ensemble_rule(m)
        assert out == {"alerts": 1, "verdict": "normal",
                       "rule": "majority2of2"}


import json as _json

from engine.tail import RunTail, classify_line


def _decision(key, ts, x_raw=None, verdict="normal"):
    rec = {"type": "decision", "key": key, "ts": ts,
           "verdict": verdict, "runtime_version": "V1.9"}
    if x_raw is not None:
        rec["x_raw"] = list(x_raw)
    return rec


def _write_decisions(run_dir, recs):
    p = run_dir / "decisions.jsonl"
    with open(p, "a") as f:
        for r in recs:
            f.write(_json.dumps(r) + "\n")
    return p


class TestClassifyLine:
    N = 59

    def test_scoreable(self):
        assert classify_line(_decision("k", "1.0",
                                       [0.1] * 59), 59) is None

    def test_error_verdict(self):
        assert classify_line(_decision("k", "1.0", None,
                                       verdict="error"), 59) == \
            "error_verdict"

    def test_no_x_raw(self):
        assert classify_line(_decision("k", "1.0", None), 59) == "no_x_raw"

    def test_bad_x_raw_length(self):
        assert classify_line(_decision("k", "1.0", [0.1] * 5), 59) == \
            "bad_x_raw"

    def test_bad_x_raw_null_element(self):
        x = [0.1] * 59
        x[10] = None
        assert classify_line(_decision("k", "1.0", x), 59) == "bad_x_raw"

    def test_inf_is_scoreable(self):
        x = [0.1] * 59
        x[3] = float("inf")
        assert classify_line(_decision("k", "1.0", x), 59) is None


class TestRunTail:
    def test_score_skip_and_schema(self, tmp_path, loaded_engine):
        x = [float(i) for i in range(59)]
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [
            _decision("k1|1", "1.0", x),
            _decision("k2|2", "2.0", None, verdict="error"),
            _decision("k3|3", "3.0", [0.1] * 5),
            _decision("k4|4", "4.0", None),
        ])
        tail = RunTail(rd, loaded_engine, poll_s=0.01)
        tail.run(once=True)
        lines = [json.loads(l) for l in
                 (rd / "engine_decisions.jsonl").read_text().splitlines()]
        assert [l["key"] for l in lines] == ["k1|1", "k2|2", "k3|3",
                                             "k4|4"]
        first = lines[0]
        assert first["type"] == "engine_decision" and first["scored"]
        assert first["contract_hash"] == loaded_engine.contract_hash
        assert set(first["models"]) == {"knn25_dist", "hist_gb"}
        assert first["ensemble"]["rule"] == "majority2of2"
        assert first["runtime_version"] == "ENGINE-V0.2"
        assert first["provenance"]["top3_sha256"] == \
            loaded_engine.payload_sha256
        for l in lines[1:]:
            assert l["scored"] is False and l["models"] is None
        assert lines[1]["skip_reason"] == "error_verdict"
        assert lines[2]["skip_reason"] == "bad_x_raw"
        assert lines[3]["skip_reason"] == "no_x_raw"

    def test_resume_state_and_dedup(self, tmp_path, loaded_engine):
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [_decision("k1|1", "1.0",
                                        [0.5] * 59)])
        tail = RunTail(rd, loaded_engine, poll_s=0.01)
        tail.run(once=True)
        # simulate crash with LOST state file, then a restart that also
        # re-reads from offset 0 — dedup must prevent re-emission
        (rd / "engine_state.json").unlink()
        tail2 = RunTail(rd, loaded_engine, poll_s=0.01)
        tail2.run(once=True)
        lines = [json.loads(l) for l in
                 (rd / "engine_decisions.jsonl").read_text().splitlines()]
        assert len(lines) == 1 and lines[0]["key"] == "k1|1"

    def test_partial_last_line_not_consumed(self, tmp_path, loaded_engine):
        rd = tmp_path / "run"
        rd.mkdir()
        p = rd / "decisions.jsonl"
        full = _json.dumps(_decision("k1|1", "1.0", [0.5] * 59)) + "\n"
        partial = '{"type": "decision", "key": "k2|2"'   # no newline
        p.write_text(full + partial)
        tail = RunTail(rd, loaded_engine, poll_s=0.01)
        tail.run(once=True)
        lines = (rd / "engine_decisions.jsonl").read_text().splitlines()
        assert len(lines) == 1
        st = json.loads((rd / "engine_state.json").read_text())
        assert st["offset"] == len(full)          # partial bytes NOT consumed
        # complete the line -> next run scores it
        with open(p, "a") as f:
            f.write(', "ts": "2.0", "verdict": "normal"}\n')
        RunTail(rd, loaded_engine, poll_s=0.01).run(once=True)
        lines = (rd / "engine_decisions.jsonl").read_text().splitlines()
        assert len(lines) == 2

    def test_seen_keys_survive_inode_reset(self, tmp_path, loaded_engine):
        # merge_teacher rewrites decisions.jsonl via tmp+rename (new
        # inode -> offset resets to 0): the same-session `seen` set
        # must absorb already-emitted keys or they re-emit
        rd = tmp_path / "run"
        rd.mkdir()
        rec1 = _decision("k1|1", "1.0", [0.5] * 59)
        rec2 = _decision("k2|2", "2.0", [0.6] * 59)
        p = rd / "decisions.jsonl"
        p.write_text(_json.dumps(rec1) + "\n")
        tail = RunTail(rd, loaded_engine, poll_s=0.01)
        seen = tail._seen_keys()
        tail._poll_once(seen, None)            # poll 1: emits k1|1
        tmp = rd / "decisions.jsonl.tmp"       # product-style rewrite:
        tmp.write_text(                        # same lines + one new,
            _json.dumps(rec1) + "\n"           # NEW inode
            + _json.dumps(rec2) + "\n")
        tmp.replace(p)
        tail._poll_once(seen, tail._load_state())   # poll 2: re-read k1
        lines = [json.loads(l) for l in
                 (rd / "engine_decisions.jsonl").read_text().splitlines()]
        assert [l["key"] for l in lines] == ["k1|1", "k2|2"]
        assert tail.counters["duplicates"] == 1     # the re-read k1|1

    def test_chunk_cut_mid_multibyte_not_consumed(self, tmp_path,
                                                   loaded_engine):
        # a chunk ending inside a multi-byte UTF-8 sequence must not be
        # consumed (U+FFFD re-encodes to 3 bytes: str-level consumed
        # miscounts) — split on b"\n" at the byte level instead
        rd = tmp_path / "run"
        rd.mkdir()
        p = rd / "decisions.jsonl"
        full1 = (_json.dumps(_decision("k1|1", "1.0", [0.5] * 59))
                 + "\n").encode("utf-8")
        full2 = (_json.dumps(_decision("k2|é", "2.0", [0.6] * 59),
                             ensure_ascii=False)
                 + "\n").encode("utf-8")
        cut = full2.index("é".encode("utf-8")) + 1   # mid multi-byte
        p.write_bytes(full1 + full2[:cut])
        tail = RunTail(rd, loaded_engine, poll_s=0.01)
        tail.run(once=True)
        st = json.loads((rd / "engine_state.json").read_text())
        assert st["offset"] == len(full1)     # partial byte NOT consumed
        with open(p, "ab") as f:              # complete the cut line
            f.write(full2[cut:])
        RunTail(rd, loaded_engine, poll_s=0.01).run(once=True)
        lines = [json.loads(l) for l in
                 (rd / "engine_decisions.jsonl").read_text().splitlines()]
        assert [l["key"] for l in lines] == ["k1|1", "k2|é"]


class TestReportAgreement:
    def test_unpaired_d28_counts_by_verdict(self, tmp_path, loaded_engine):
        # spec §7: unpaired keys count as neither-side for their missing
        # half — a D28 key without an engine verdict is d28_only ONLY
        # when its D28 verdict is "attack", else "neither"
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [
            _decision("n|1", "1.0", None, verdict="normal"),   # skip
            _decision("a|2", "2.0", None, verdict="attack"),   # skip
        ])
        report = RunTail(rd, loaded_engine, poll_s=0.01).run(once=True)
        assert report["scored"] == 0
        assert report["agreement"]["d28_only"] == 1
        assert report["agreement"]["neither"] == 1
        assert report["agreement"]["unpaired"] == 0

    def test_agreement_and_latency_mixed_scenario(self, tmp_path):
        # memory hardening (2026-09-28): the agreement matrix is folded
        # incrementally from bounded counters + one key-None pair slot
        # (no per-key verdict dicts), latencies in an array.array("d").
        # A duck-typed engine keeps the expected numbers hand-derived.
        class _FakeEngine:
            features = ["f1", "f2", "f3"]
            thresholds = {"m1": 0.5}
            contract_hash = "h"
            payload_sha256 = "p"

            def score_vector(self, x):
                att = float(x[0]) >= 0.5
                return ({"m1": {"score": float(x[0]), "threshold": 0.5,
                                "alert": att}},
                        {"alerts": 1 if att else 0,
                         "verdict": "attack" if att else "normal",
                         "rule": "majority2of2"})

        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [
            # a: both attack -> both_attack; b: both normal -> neither
            _decision("a|1", "1.0", [1.0] * 3, verdict="attack"),
            _decision("b|2", "2.0", [0.0] * 3, verdict="normal"),
            # c: D28 attack, engine normal -> d28_only
            _decision("c|3", "3.0", [0.0] * 3, verdict="attack"),
            # d: D28 normal, engine attack -> engine_only
            _decision("d|4", "4.0", [1.0] * 3, verdict="normal"),
            # e: no_x_raw skip, D28 normal -> neither
            _decision("e|5", "5.0", None, verdict="normal"),
            # f: no_x_raw skip, D28 attack -> d28_only
            _decision("f|6", "6.0", None, verdict="attack"),
            # None key (never deduplicated): attack/attack -> both_attack
            _decision(None, "7.0", [1.0] * 3, verdict="attack"),
        ])
        tail = RunTail(rd, _FakeEngine(), poll_s=0.01)
        report = tail.run(once=True)
        # hand-derived with the old dict-join algorithm:
        # both = {a, None}; d28_only = {c, f}; engine_only = {d};
        # neither = {b, e}; engine keys all paired -> unpaired 0
        assert report["agreement"] == {"both_attack": 2, "d28_only": 2,
                                       "engine_only": 1, "neither": 2,
                                       "unpaired": 0}
        assert not hasattr(tail, "engine_verdicts")   # dicts are gone
        assert not hasattr(tail, "session_d28")
        assert isinstance(tail.latencies_ms, array.array)
        assert len(tail.latencies_ms) == 5            # one per scored line
        lat = report["latency_ms"]
        assert lat["p50"] is not None and lat["p99"] is not None
        assert lat["max"] is not None
        assert 0 <= lat["p50"] <= lat["p99"] <= lat["max"]
        # a LATER None-key line overwrites the pair (dict semantics):
        # None becomes normal/normal -> neither; the old dict join
        # likewise loses the earlier None pair from both_attack
        _write_decisions(rd, [
            _decision(None, "8.0", [0.0] * 3, verdict="normal")])
        report2 = tail.run(once=True)                 # resume: only line 8
        assert report2["agreement"] == {"both_attack": 1, "d28_only": 2,
                                        "engine_only": 1, "neither": 3,
                                        "unpaired": 0}


class _ThreadEngine:
    """Duck-typed engine as in TestReportAgreement — no sklearn."""
    features = ["f1", "f2", "f3"]
    thresholds = {"m1": 0.5}
    contract_hash = "h"
    payload_sha256 = "p"

    def score_vector(self, x):
        att = float(x[0]) >= 0.5
        return ({"m1": {"score": float(x[0]), "threshold": 0.5,
                        "alert": att}},
                {"alerts": 1 if att else 0,
                 "verdict": "attack" if att else "normal",
                 "rule": "majority2of2"})


class TestPeriodicReport:
    """A3 (2026-09-28): a follow that dies without a clean stop must
    not lose the whole session summary — the tail rewrites
    engine_report.json (final: false) every report_every_s; the
    stop/--once report stays final: true."""

    @staticmethod
    def _spy(monkeypatch, fail_first_periodic=False):
        """Patch engine.report.build_report (the tail imports it at
        call time); return the list of `final` flags per invocation;
        the FIRST periodic (final=False) call raises when asked."""
        import engine.report as report_mod
        real = report_mod.build_report
        calls = []

        def spy(tail, final=True):
            calls.append(final)
            if fail_first_periodic and not final \
                    and calls.count(False) == 1:
                raise RuntimeError("boom")
            return real(tail, final=final)

        monkeypatch.setattr(report_mod, "build_report", spy)
        return calls

    @staticmethod
    def _follow(tail, stop):
        th = threading.Thread(target=tail.run,
                              kwargs={"stop_event": stop})
        th.start()
        return th

    def test_periodic_report_final_false_before_stop(self, tmp_path):
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [_decision("k1|1", "1.0", [0.7] * 3)])
        stop = threading.Event()
        timer = threading.Timer(0.3, stop.set)
        timer.start()
        tail = RunTail(rd, _ThreadEngine(), poll_s=0.01,
                       report_every_s=0.05)
        try:
            th = self._follow(tail, stop)
            # bounded poll in THIS thread: a periodic report (final
            # false) must appear long before the 0.3 s stop fires
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                rp = rd / "engine_report.json"
                if rp.is_file():
                    periodic = json.loads(rp.read_text())
                    if periodic.get("final") is False:
                        break
                time.sleep(0.01)
            else:
                periodic = None
            assert periodic is not None, \
                "no periodic engine_report.json while following"
            assert periodic["final"] is False
        finally:
            timer.join()
            th.join(timeout=2.0)
        assert not th.is_alive()
        final = json.loads((rd / "engine_report.json").read_text())
        assert final["final"] is True

    def test_report_every_zero_only_final_report(self, tmp_path,
                                                 monkeypatch):
        calls = self._spy(monkeypatch)
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [_decision("k1|1", "1.0", [0.7] * 3)])
        stop = threading.Event()
        timer = threading.Timer(0.15, stop.set)
        timer.start()
        tail = RunTail(rd, _ThreadEngine(), poll_s=0.01,
                       report_every_s=0)
        try:
            th = self._follow(tail, stop)
            th.join(timeout=2.0)
        finally:
            timer.join()
            th.join(timeout=2.0)
        assert not th.is_alive()
        assert calls == [True]          # the final one, nothing before
        report = json.loads((rd / "engine_report.json").read_text())
        assert report["final"] is True

    def test_once_writes_exactly_one_final_report(self, tmp_path,
                                                  monkeypatch):
        calls = self._spy(monkeypatch)
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [_decision("k1|1", "1.0", [0.7] * 3)])
        tail = RunTail(rd, _ThreadEngine(), poll_s=0.01,
                       report_every_s=0.05)
        report = tail.run(once=True)
        assert calls == [True]
        assert report["final"] is True
        assert (rd / "engine_report.json").is_file()

    def test_periodic_failure_does_not_stop_tail(self, tmp_path,
                                                 monkeypatch, caplog):
        calls = self._spy(monkeypatch, fail_first_periodic=True)
        rd = tmp_path / "run"
        rd.mkdir()
        _write_decisions(rd, [_decision("k1|1", "1.0", [0.7] * 3)])
        stop = threading.Event()
        timer = threading.Timer(0.3, stop.set)
        timer.start()
        tail = RunTail(rd, _ThreadEngine(), poll_s=0.01,
                       report_every_s=0.05)
        try:
            th = self._follow(tail, stop)
            th.join(timeout=2.0)
        finally:
            timer.join()
            th.join(timeout=2.0)
        assert not th.is_alive(), "periodic failure must not stop the tail"
        assert calls.count(False) >= 2  # the loop continued after it
        assert calls[-1] is True
        failures = [r for r in caplog.records
                    if r.name == "engine.tail" and r.levelno == logging.ERROR]
        assert any("engine: periodic report failed: boom" in r.getMessage()
                   for r in failures)
        final = json.loads((rd / "engine_report.json").read_text())
        assert final["final"] is True
