"""V1.9 tree — EnsembleEngine: pinned top3.pkl load + integrity gates.

Provenance
# origin:   new — V1.9 ensemble engine sidecar (ENGINE-V0.1; V0.2 uses
#           only knn25_dist + hist_gb — extra_tree in the payload is
#           IGNORED, verdict is 2-of-2 unanimous)
# source:   fit_top3.py payload contract rules (contract hash, versions);
#           v27 bakeoff_lib.pipeline_scores carried verbatim into
#           pipeline_scores() below (Task 3)
# delta:    refuse-to-run gates per spec §4; production feature contract
#           is READ-ONLY input; nids/ and models/ are never written.
#           (2026-10-11, application logging) load() logs
#           engine.artifact_loaded at DEBUG once all five gates pass.
"""
import hashlib
import json
import logging
import pickle
import sys
from pathlib import Path

import numpy as np

from . import ENGINE_VERSION, logsetup
from .shim import bakeoff_lib as _shim_bakeoff

log = logging.getLogger(__name__)

# Spec §4 gate 5: make the pickle's InfToMedian importable WITHOUT the
# research tree. setdefault: a real bakeoff_lib already imported is
# never clobbered (identical class semantics, verbatim copy).
sys.modules.setdefault("bakeoff_lib", _shim_bakeoff)

ENSEMBLE_MODELS = ("knn25_dist", "hist_gb")

DISCLAIMER = ("v27/D34 thresholds are frozen research evidence from the "
              "training manifold; the engine layer is an advisory second "
              "opinion, NOT a validated production detector. Production "
              "D28/V1.9 is untouched.")


class EngineArtifactError(SystemExit):
    """A startup integrity gate failed — refuse to run (spec §4)."""


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def contract_hash(features):
    """Order-sensitive sha256 of the feature list (fit_top3.py rule)."""
    return hashlib.sha256(json.dumps(list(features)).encode()).hexdigest()


def pipeline_scores(pipe, X):
    """Native ranking score. Verbatim v27 bakeoff_lib.pipeline_scores
    (score_source order: centroid > proba > decision)."""
    est = pipe.steps[-1][1]
    Xt = X if len(pipe.steps) == 1 else pipe[:-1].transform(X)
    if hasattr(est, "score_samples"):
        return np.asarray(est.score_samples(Xt), dtype=np.float64)
    if hasattr(est, "predict_proba"):
        return np.asarray(est.predict_proba(Xt), dtype=np.float64)[:, 1]
    return np.asarray(est.decision_function(Xt), dtype=np.float64)


def ensemble_rule(models_out):
    """Fixed 2-of-2 unanimous vote over per-model alerts (V0.2). Pure."""
    alerts = sum(1 for m in models_out.values() if m["alert"])
    return {"alerts": alerts,
            "verdict": "attack" if alerts >= 2 else "normal",
            "rule": "majority2of2"}


class EnsembleEngine:
    """Loads engine/artifacts/top3.pkl behind 5 refuse-to-run gates."""

    def __init__(self, product_root=None, manifest_path=None,
                 payload_path=None):
        self.engine_dir = Path(__file__).resolve().parent
        self.artifacts_dir = self.engine_dir / "artifacts"
        # payload_path override exists for TESTS ONLY — it keeps every
        # gate test off the real pinned artifact (spec §10 isolation).
        self.payload_path = (Path(payload_path) if payload_path
                             else self.artifacts_dir / "top3.pkl")
        self.manifest_path = (Path(manifest_path) if manifest_path
                              else self.artifacts_dir / "MANIFEST.json")
        self.product_root = (Path(product_root) if product_root
                             else self.engine_dir.parent)
        self.features = None
        self.models = None
        self.thresholds = {}
        self.payload_sha256 = None
        self.contract_hash = None
        self.versions = None

    def _refuse(self, gate, msg):
        raise EngineArtifactError(
            f"ENGINE_ARTIFACT_FAILURE [{ENGINE_VERSION}] gate {gate}: "
            f"{msg} — refusing to start")

    def load(self):
        # Gate 1 — payload pin (manifest sha256, byte-exact)
        if not self.manifest_path.is_file():
            self._refuse(1, f"engine manifest missing: {self.manifest_path}")
        if not self.payload_path.is_file():
            self._refuse(1, f"payload missing: {self.payload_path}")
        try:
            man = json.loads(self.manifest_path.read_text())
            expected = man["immutable_artifacts"]["top3.pkl"]["sha256"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            self._refuse(1, f"engine manifest unreadable: {e}")
        self.payload_sha256 = sha256_of(self.payload_path)
        if self.payload_sha256 != expected:
            self._refuse(1, f"top3.pkl sha256 {self.payload_sha256[:16]}…"
                            f" != pin {expected[:16]}…")

        # Gate 2 — payload contract_hash == production contract hash
        fc_path = self.product_root / "models" / "feature_contract.json"
        if not fc_path.is_file():
            self._refuse(2, f"production feature contract missing: {fc_path}")
        try:
            fc = json.loads(fc_path.read_text())
            prod_hash = contract_hash(fc["features"])
        except (OSError, ValueError, KeyError, TypeError) as e:
            self._refuse(2, f"production feature contract unreadable: {e}")

        # Gate 5 prerequisite — shim registered before pickle.load
        sys.modules.setdefault("bakeoff_lib", _shim_bakeoff)
        with open(self.payload_path, "rb") as fh:
            payload = pickle.load(fh)
        if payload.get("contract_hash") != prod_hash:
            self._refuse(2, "payload contract_hash != production "
                            "feature-contract hash")

        # Gate 3 — feature list exact (names AND order) + count
        if list(payload.get("features", [])) != list(fc["features"]):
            self._refuse(3, "payload feature list != production "
                            "feature_contract.json features")
        if len(fc["features"]) != fc.get("feature_count"):
            self._refuse(3, "production feature_count != len(features)")

        # Gate 4 — sklearn/numpy versions == payload record
        import sklearn
        rec = payload.get("versions", {})
        if (rec.get("sklearn") != sklearn.__version__
                or rec.get("numpy") != np.__version__):
            self._refuse(4, f"version drift: runtime sklearn "
                            f"{sklearn.__version__}/numpy {np.__version__} "
                            f"!= payload {rec.get('sklearn')}/"
                            f"{rec.get('numpy')}")

        # Gate 5 — exactly the ENSEMBLE_MODELS present with thresholds
        # (extra_tree may remain in the payload; it is ignored — V0.2)
        models = payload.get("models", {})
        missing = [n for n in ENSEMBLE_MODELS if n not in models]
        if missing:
            self._refuse(5, f"top3.pkl missing models: {missing}")
        self.models = {n: models[n] for n in ENSEMBLE_MODELS}
        self.thresholds = {n: float(self.models[n]["threshold"])
                           for n in ENSEMBLE_MODELS}
        self.features = list(payload["features"])
        self.contract_hash = prod_hash
        self.versions = dict(rec)
        log.debug("artifact loaded", extra=logsetup.ev(
            "engine.artifact_loaded", sha256=self.payload_sha256,
            contract_hash=self.contract_hash))
        return {"engine_version": ENGINE_VERSION,
                "payload_sha256": self.payload_sha256,
                "contract_hash": self.contract_hash,
                "thresholds": dict(self.thresholds),
                "versions": dict(self.versions),
                "gates": 5}

    def score_vector(self, x):
        """One raw contract-order feature vector -> (models_out,
        ensemble). x_raw is the product's build_vector output BEFORE
        clip_scale — the exact vector the v27/v28 live path consumed."""
        xa = np.asarray(x, dtype=np.float64)
        if xa.ndim != 1 or xa.shape[0] != len(self.features):
            raise ValueError(
                f"bad feature vector: shape {xa.shape}, expected "
                f"({len(self.features)},)")
        models_out = {}
        for name in ENSEMBLE_MODELS:
            m = self.models[name]
            s = float(pipeline_scores(m["pipeline"],
                                      xa.reshape(1, -1))[0])
            models_out[name] = {"score": round(s, 6),
                                "threshold": self.thresholds[name],
                                "alert": bool(s >= self.thresholds[name])}
        return models_out, ensemble_rule(models_out)
