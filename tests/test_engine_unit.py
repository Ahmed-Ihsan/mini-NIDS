"""ENGINE-V0.1 unit tests — engine package (new; no existing test touched).

Provenance
# origin:   new — V1.9 ensemble engine sidecar (spec
#           2026-09-23-ensemble-engine-design.md)
# delta:    tests cover only engine/*; nids/, models/, config/ untouched
"""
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
import json
import pickle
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

    def test_sha256_of_matches_hashlib(self, tmp_path):
        p = tmp_path / "f.bin"
        p.write_bytes(b"engine")
        assert sha256_of(p) == hashlib.sha256(b"engine").hexdigest()

    def test_happy_load_real_artifact(self):
        eng = EnsembleEngine()          # real product root + manifest
        info = eng.load()
        assert eng.thresholds == {"knn25_dist": 0.614144,
                                  "hist_gb": 0.46177, "extra_tree": 1.0}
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
        del models["extra_tree"]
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
        for name in ("knn25_dist", "hist_gb", "extra_tree"):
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
        assert ensemble_rule({"a": {"alert": True}, "b": {"alert": True},
                              "c": {"alert": False}})["verdict"] == "attack"
        assert ensemble_rule({"a": {"alert": True}, "b": {"alert": False},
                              "c": {"alert": False}})["verdict"] == "normal"
        assert ensemble_rule({"a": {"alert": True}, "b": {"alert": True},
                              "c": {"alert": True}})["alerts"] == 3

    def test_boundary_score_equals_threshold_alerts(self):
        m = {"knn25_dist": {"score": 0.614144, "threshold": 0.614144,
                            "alert": True},
             "hist_gb": {"score": 0.0, "threshold": 0.46177,
                         "alert": False},
             "extra_tree": {"score": 0.0, "threshold": 1.0,
                            "alert": False}}
        out = ensemble_rule(m)
        assert out == {"alerts": 1, "verdict": "normal",
                       "rule": "majority2of3"}
