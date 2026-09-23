# Ensemble Engine Sidecar (ENGINE-V0.1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an out-of-process advisory ensemble engine (`knn25_dist` / `hist_gb` / `extra_tree`, frozen v27/D34 thresholds) that tails a product run's `decisions.jsonl` and writes additive `engine_decisions.jsonl` + `engine_report.json` — with ZERO edits to `nids/`, `models/`, `config/`, existing tests, or `PRODUCT_MANIFEST.json`.

**Architecture:** New top-level package `engine/` (sibling of `nids/`). `EnsembleEngine` loads the pinned `top3.pkl` behind 5 refuse-to-run integrity gates and scores raw 59-feature vectors. `RunTail` tails `decisions.jsonl` with byte-offset resume and key-dedup idempotence. `cli.py` offers `run --once|--follow` + `status`. The only existing-file edit is one additive README paragraph (documentation).

**Tech Stack:** Python 3 stdlib (json, hashlib, pickle, argparse, threading, pathlib) + the already-pinned numpy 2.5.2 / scikit-learn 1.9.0. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-09-23-ensemble-engine-design.md` — the plan argues from the spec; executors read both.

## Global Constraints

- ZERO modifications to: `nids/**`, `models/**`, `config/**`, `tests/test_*` (existing files), `PRODUCT_MANIFEST.json`, `PRODUCT_CONTRACTS.md`, existing `service/*` files.
- Allowed paths: `engine/**` (new), `tests/test_engine_unit.py` + `tests/test_engine_integration.py` (new), `service/engine.service` (new), one additive paragraph in `README.md`, this plan + the spec under `docs/superpowers/`.
- Version tag `ENGINE-V0.1` (constant `ENGINE_VERSION`), distinct from product `RUNTIME_VERSION "V1.9"`.
- Frozen thresholds, verbatim: `knn25_dist 0.614144`, `hist_gb 0.46177`, `extra_tree 1.0`. Never tuned.
- Artifact sha256 pin, verbatim: `f76b9f4194b27a8fb3c790e030fbfd25d8ba6066038c685ca2e7e215f860a765`.
- Contract-hash rule (order-sensitive, identical to `fit_top3.py`/`live_eval_lib.contract_hash`): `hashlib.sha256(json.dumps(list(features)).encode()).hexdigest()`; measured production match `9c408e9ed69cba1b…`.
- Versions enforced at load: payload `versions.sklearn == sklearn.__version__` and `versions.numpy == np.__version__` (payload records sklearn 1.9.0 / numpy 2.5.2).
- Disclaimer string carried verbatim (§11 of spec): *"v27/D34 thresholds are frozen research evidence from the training manifold; the engine layer is an advisory second opinion, NOT a validated production detector. Production D28/V1.9 is untouched."*
- The engine never writes inside a run dir except: `engine_decisions.jsonl`, `engine_report.json`, `engine_state.json`.
- Every new Python file starts with the repo's provenance header style (`# origin: … # source: … # delta: …`).
- Test command: `python3 -m pytest tests/test_engine_unit.py tests/test_engine_integration.py -v` (engine); full suite `python3 -m pytest tests/ -v` must stay green and untouched.
- The research tree (`MazeGame/test 10/…`) must NEVER be on `sys.path` at runtime or in tests.

## Review Focus

Uncovered input classes most likely to bite a person running this:

1. **Live run started WITHOUT `--record-features`** — every decision line lacks `x_raw`; expect the engine to keep running, emit `skip_reason: "no_x_raw"` lines, and report honest zeros — never crash, never fabricate scores. (Pinned by Task 5 integration test.)
2. **`decisions.jsonl` growing while being tailed** — a partially written last JSON line must never be emitted or advance the offset; expect the engine to wait for the newline. (Pinned by Task 4 partial-line test.)
3. **Engine restarted after a crash with a lost/stale `engine_state.json`** — offset resets to 0; expect zero duplicate `engine_decision` lines thanks to the key-dedup scan. (Pinned by Task 4 dedup test.)
4. **`x_raw` containing `±inf`** (cicflowmeter zero-duration divisions) — inf is a *legal* value under the training contract (`InfToMedian` handles it); expect scoring to succeed with finite scores. Only `None`/wrong-length/non-numeric are `bad_x_raw`. (Pinned by Task 3 inf-vector test.)
5. **`--follow` on a runs root whose `latest.json` changes mid-run** — the pointer is resolved ONCE at start; the engine keeps tailing that run dir and never cross-joins a newer run. (Pinned by Task 6 resolve-once test + README paragraph.)

---

### Task 1: Package skeleton + `InfToMedian` shim

**Files:**
- Create: `engine/__init__.py`
- Create: `engine/shim/__init__.py`
- Create: `engine/shim/bakeoff_lib.py`
- Test: `tests/test_engine_unit.py`

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `engine.shim.bakeoff_lib.InfToMedian` — sklearn transformer with `fit(X, y=None)` setting `median_` and `transform(X)` returning float64 array with ±inf/nan replaced by train medians (all-inf column → 0.0). Task 2 registers this module as `sys.modules["bakeoff_lib"]` before unpickling `top3.pkl`.

- [ ] **Step 1: Write the failing test**

Create `tests/test_engine_unit.py`:

```python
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
        # column 0 median of finite {1,3} = 2.0 ; column 1 median of
        # finite {10,20,40} = 20.0
        assert out[1, 0] == 2.0 and out[2, 0] == 2.0 and out[3, 0] == 2.0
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest tests/test_engine_unit.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'engine'`

- [ ] **Step 3: Write minimal implementation**

Create `engine/__init__.py`:

```python
"""V1.9 tree — Ensemble Engine sidecar (ENGINE-V0.1).

Advisory supervised second opinion (knn25_dist / hist_gb / extra_tree,
frozen v27/D34 thresholds) over product runs. OUT-OF-PROCESS by design:
this package never modifies nids/, models/, config/, or any product
run artifact. Spec: docs/superpowers/specs/2026-09-23-ensemble-engine-design.md

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   MazeGame/test 10/v27-fast-classifiers (D33 bakeoff),
#           MazeGame/test 10/v28-live-eval/scripts/fit_top3.py (D34 payload)
# delta:    sidecar adaptation; no research-tree imports at runtime
"""
ENGINE_VERSION = "ENGINE-V0.1"
```

Create `engine/shim/__init__.py`:

```python
"""ENGINE-V0.1 unpickle shim package (spec §4 gate 5)."""
```

Create `engine/shim/bakeoff_lib.py`:

```python
"""ENGINE-V0.1 — unpickle shim registered as sys.modules["bakeoff_lib"].

Provenance
# origin:   MazeGame/test 10/v27-fast-classifiers/scripts/bakeoff_lib.py
# source:   class InfToMedian (verbatim)
# delta:    ONLY the transformer the top3.pkl pipelines reference; no
#           other bakeoff code, no research-tree imports. Registration
#           happens in nids-adjacent engine.engine (setdefault — a real
#           bakeoff_lib already on sys.path is never clobbered).
"""
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin


class InfToMedian(BaseEstimator, TransformerMixin):
    """First stage of every chain: +-inf -> nan -> train median
    (CICFlowMeter emits inf on zero-duration divisions). Verbatim."""

    def fit(self, X, y=None):
        Xa = np.asarray(X, dtype=np.float64)
        with np.errstate(invalid="ignore"):
            med = np.nanmedian(np.where(np.isfinite(Xa), Xa, np.nan), axis=0)
        self.median_ = np.where(np.isfinite(med), med, 0.0)
        return self

    def transform(self, X):
        Xa = np.asarray(X, dtype=np.float64).copy()
        bad = ~np.isfinite(Xa)
        Xa[bad] = np.nan
        nan_r, nan_c = np.where(np.isnan(Xa))
        if nan_r.size:
            Xa[nan_r, nan_c] = self.median_[nan_c]
        return Xa
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest tests/test_engine_unit.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add engine/__init__.py engine/shim/__init__.py engine/shim/bakeoff_lib.py tests/test_engine_unit.py
git commit -m "feat(engine): package skeleton + verbatim InfToMedian unpickle shim"
```

---

### Task 2: Artifact pins + `EnsembleEngine.load` integrity gates

**Files:**
- Create: `engine/artifacts/top3.pkl` (byte-copy of
  `/home/ahmed/Documents/myProject/MazeGame/test 10/v28-live-eval/out/models/top3.pkl`)
- Create: `engine/artifacts/MANIFEST.json`
- Create: `engine/engine.py`
- Test: `tests/test_engine_unit.py` (append)

**Interfaces:**
- Consumes: `engine.shim.bakeoff_lib.InfToMedian` (Task 1).
- Produces (used by Tasks 3–6):
  - `ENGINE_VERSION` re-export, `DISCLAIMER: str`
  - `class EngineArtifactError(SystemExit)`
  - `sha256_of(path: Path) -> str` (1 MiB chunks)
  - `contract_hash(features) -> str` (order-sensitive sha256 of JSON list)
  - `class EnsembleEngine(product_root=None, manifest_path=None)` with:
    - `.load() -> dict` (runs the 5 gates; returns load info dict)
    - `.features: list[str]`, `.thresholds: dict[str, float]`,
      `.payload_sha256: str`, `.contract_hash: str`, `.versions: dict`
    - attribute `TOP3 = ("knn25_dist", "hist_gb", "extra_tree")` (module-level)

- [ ] **Step 1: Copy the artifact + write MANIFEST.json**

```bash
cp "/home/ahmed/Documents/myProject/MazeGame/test 10/v28-live-eval/out/models/top3.pkl" engine/artifacts/top3.pkl
chmod 600 engine/artifacts/top3.pkl
sha256sum engine/artifacts/top3.pkl
```

Expected sha256: `f76b9f4194b27a8fb3c790e030fbfd25d8ba6066038c685ca2e7e215f860a765`. If it differs, STOP — the source artifact drifted; re-verify against the v28 tree before proceeding.

Create `engine/artifacts/MANIFEST.json` (substitute the byte count printed by `stat -c %s engine/artifacts/top3.pkl`):

```json
{
  "manifest_version": 1,
  "owner": "engine (ENGINE-V0.1)",
  "created_utc": "2026-09-23",
  "immutable_artifacts": {
    "top3.pkl": {
      "sha256": "f76b9f4194b27a8fb3c790e030fbfd25d8ba6066038c685ca2e7e215f860a765",
      "bytes": 0,
      "source": "MazeGame/test 10/v28-live-eval/out/models/top3.pkl",
      "decision": "D34",
      "parity_reference": "MazeGame/test 10/v27-fast-classifiers/out/classifier_table.csv"
    }
  },
  "contract_hash_expected_prefix": "9c408e9ed69cba1b",
  "versions_recorded": {"python": "3.13.5", "sklearn": "1.9.0", "numpy": "2.5.2"},
  "disclaimer": "v27/D34 thresholds are frozen research evidence from the training manifold; the engine layer is an advisory second opinion, NOT a validated production detector. Production D28/V1.9 is untouched."
}
```

Then set `"bytes"` to the real value (edit the file, replacing `0`).

- [ ] **Step 2: Write the failing tests**

Append to `tests/test_engine_unit.py`:

```python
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
                          manifest_path=man)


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
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `python3 -m pytest tests/test_engine_unit.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'engine.engine'`

- [ ] **Step 4: Write `engine/engine.py`**

```python
"""V1.9 tree — EnsembleEngine: pinned top3.pkl load + integrity gates.

Provenance
# origin:   new — V1.9 ensemble engine sidecar (ENGINE-V0.1)
# source:   fit_top3.py payload contract rules (contract hash, versions);
#           v27 bakeoff_lib.pipeline_scores carried verbatim into
#           pipeline_scores() below (Task 3)
# delta:    refuse-to-run gates per spec §4; production feature contract
#           is READ-ONLY input; nids/ and models/ are never written.
"""
import hashlib
import json
import pickle
import sys
from pathlib import Path

import numpy as np

from . import ENGINE_VERSION
from .shim import bakeoff_lib as _shim_bakeoff

# Spec §4 gate 5: make the pickle's InfToMedian importable WITHOUT the
# research tree. setdefault: a real bakeoff_lib already imported is
# never clobbered (identical class semantics, verbatim copy).
sys.modules.setdefault("bakeoff_lib", _shim_bakeoff)

TOP3 = ("knn25_dist", "hist_gb", "extra_tree")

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


class EnsembleEngine:
    """Loads engine/artifacts/top3.pkl behind 5 refuse-to-run gates."""

    def __init__(self, product_root=None, manifest_path=None):
        self.engine_dir = Path(__file__).resolve().parent
        self.artifacts_dir = self.engine_dir / "artifacts"
        self.payload_path = self.artifacts_dir / "top3.pkl"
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

        # Gate 5 — exactly the TOP3 models present with thresholds
        models = payload.get("models", {})
        missing = [n for n in TOP3 if n not in models]
        if missing:
            self._refuse(5, f"top3.pkl missing models: {missing}")
        self.models = {n: models[n] for n in TOP3}
        self.thresholds = {n: float(self.models[n]["threshold"])
                           for n in TOP3}
        self.features = list(payload["features"])
        self.contract_hash = prod_hash
        self.versions = dict(rec)
        return {"engine_version": ENGINE_VERSION,
                "payload_sha256": self.payload_sha256,
                "contract_hash": self.contract_hash,
                "thresholds": dict(self.thresholds),
                "versions": dict(self.versions),
                "gates": 5}
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest tests/test_engine_unit.py -v`
Expected: PASS (all, including Task 1's 3)

- [ ] **Step 6: Commit**

```bash
git add engine/artifacts/top3.pkl engine/artifacts/MANIFEST.json engine/engine.py tests/test_engine_unit.py
git commit -m "feat(engine): pinned top3.pkl artifact + 5 refuse-to-run integrity gates"
```

---

### Task 3: `pipeline_scores` + `ensemble_rule` + `score_vector`

**Files:**
- Modify: `engine/engine.py` (append)
- Test: `tests/test_engine_unit.py` (append)

**Interfaces:**
- Consumes: `EnsembleEngine` from Task 2; `engine.shim.bakeoff_lib.InfToMedian` (inside pickled pipelines).
- Produces (used by Task 4):
  - `pipeline_scores(pipe, X) -> np.ndarray` — verbatim v27 ranking rule (score_samples > predict_proba > decision_function).
  - `ensemble_rule(models_out: dict) -> dict` — pure: `{"alerts": int, "verdict": "attack"|"normal", "rule": "majority2of3"}`; attack iff ≥2 model alerts.
  - `EnsembleEngine.score_vector(x) -> tuple[dict, dict]` — `(models_out, ensemble)` where `models_out[name] = {"score": float, "threshold": float, "alert": bool}`; raises `ValueError` on wrong length.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_engine_unit.py`:

```python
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
            ref = float(pipe.predict_proba(
                pipe[:-1].transform(xa))[0, 1])
            assert abs(models_out[name]["score"] - ref) <= 1e-9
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest tests/test_engine_unit.py -k "ScoreVector or EnsembleRule" -v`
Expected: FAIL — `ImportError: cannot import name 'ensemble_rule'`

- [ ] **Step 3: Write minimal implementation**

Append to `engine/engine.py`:

```python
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
    """Fixed 2-of-3 majority over per-model alerts (spec §5). Pure."""
    alerts = sum(1 for m in models_out.values() if m["alert"])
    return {"alerts": alerts,
            "verdict": "attack" if alerts >= 2 else "normal",
            "rule": "majority2of3"}
```

Then add `score_vector` as the LAST METHOD of the `EnsembleEngine` class (indent one level, inside the class body, after `load()`):

```python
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
        for name in TOP3:
            m = self.models[name]
            s = float(pipeline_scores(m["pipeline"],
                                      xa.reshape(1, -1))[0])
            models_out[name] = {"score": round(s, 6),
                                "threshold": self.thresholds[name],
                                "alert": bool(s >= self.thresholds[name])}
        return models_out, ensemble_rule(models_out)
```

(`pipeline_scores` and `ensemble_rule` stay at MODULE level, defined before the class uses them at call time — order in the file does not matter for runtime, but keep both above the class for readability.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest tests/test_engine_unit.py -v`
Expected: PASS (all)

- [ ] **Step 5: Commit**

```bash
git add engine/engine.py tests/test_engine_unit.py
git commit -m "feat(engine): score_vector with verbatim pipeline_scores + 2-of-3 majority rule"
```

---

### Task 4: `tail.py` — line classification + resumable `RunTail`

**Files:**
- Create: `engine/tail.py`
- Test: `tests/test_engine_unit.py` (append)

**Interfaces:**
- Consumes: `EnsembleEngine.score_vector(x)` (Task 3 — returns `(models_out, ensemble)`), `engine.ENGINE_VERSION`, `EnsembleEngine.payload_sha256`, `EnsembleEngine.features`, `EnsembleEngine.contract_hash`.
- Produces (used by Tasks 5–6):
  - `classify_line(rec: dict, n_features: int) -> str | None` — `None` = scoreable; else one of `"error_verdict"`, `"no_x_raw"`, `"bad_x_raw"`.
  - `class RunTail(run_dir, engine, poll_s=1.0)` with:
    - `.run(once=False, stop_event=None) -> dict` — consumes to EOF (once) or until `stop_event.set()`; then finalizes and returns the report dict.
    - `.decisions_path`, `.out_path` (`engine_decisions.jsonl`), `.state_path` (`engine_state.json`), `.report_path` (`engine_report.json`) attributes.
    - Line-emission contract (Task 5 asserts it): one JSON line per consumed decision line — scored per spec §7 schema; skipped variant `{"type": "engine_decision", "key": …, "ts": …, "contract_hash": …, "scored": false, "skip_reason": …, "models": null, "ensemble": null, "runtime_version": …, "provenance": …}`; `score_error` variant adds `"error_class": "<ExcClassName>"` (message truncated to 300 chars).

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_engine_unit.py`:

```python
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
        assert set(first["models"]) == {"knn25_dist", "hist_gb",
                                        "extra_tree"}
        assert first["ensemble"]["rule"] == "majority2of3"
        assert first["runtime_version"] == "ENGINE-V0.1"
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest tests/test_engine_unit.py -k "ClassifyLine or RunTail" -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'engine.tail'`

- [ ] **Step 3: Write `engine/tail.py`**

```python
"""V1.9 tree — ENGINE-V0.1 run tailer: decisions.jsonl -> engine lines.

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   spec 2026-09-23-ensemble-engine-design.md §6/§7/§8
# delta:    byte-offset resume + inode reset + key dedup idempotence;
#           product files are READ-ONLY here — the tailer writes ONLY
#           engine_decisions.jsonl / engine_state.json (report: Task 5).
"""
import json
import math
import time
from pathlib import Path

from . import ENGINE_VERSION


def classify_line(rec, n_features):
    """None = scoreable; else a spec §7 skip_reason. Pure."""
    if rec.get("verdict") == "error":
        return "error_verdict"
    x = rec.get("x_raw")
    if x is None:
        return "no_x_raw"
    if not isinstance(x, list) or len(x) != n_features:
        return "bad_x_raw"
    for v in x:
        if v is None or isinstance(v, bool) or not isinstance(v, (int, float)):
            return "bad_x_raw"
        if isinstance(v, float) and math.isnan(v):
            return "bad_x_raw"
    return None


class RunTail:
    """Tails ONE run dir's decisions.jsonl (spec §6)."""

    def __init__(self, run_dir, engine, poll_s=1.0):
        self.run_dir = Path(run_dir)
        self.engine = engine
        self.poll_s = poll_s
        self.decisions_path = self.run_dir / "decisions.jsonl"
        self.out_path = self.run_dir / "engine_decisions.jsonl"
        self.state_path = self.run_dir / "engine_state.json"
        self.report_path = self.run_dir / "engine_report.json"
        self.counters = {"decisions_seen": 0, "scored": 0,
                         "duplicates": 0,
                         "skipped": {"no_x_raw": 0, "bad_x_raw": 0,
                                     "error_verdict": 0, "score_error": 0}}
        self.latencies_ms = []
        self.engine_verdicts = {}      # key -> "attack"|"normal"

    # -- state ----------------------------------------------------------
    def _load_state(self):
        try:
            return json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            return None

    def _save_state(self, offset, st):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "offset": offset, "inode": f"{st.st_dev}:{st.st_ino}",
            "updated_utc": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}) + "\n")
        tmp.replace(self.state_path)

    def _seen_keys(self):
        seen = set()
        if self.out_path.is_file():
            with open(self.out_path) as f:
                for line in f:
                    try:
                        seen.add(json.loads(line).get("key"))
                    except ValueError:
                        continue
        seen.discard(None)
        return seen

    # -- emission -------------------------------------------------------
    def _emit(self, rec):
        line = {"type": "engine_decision", "key": rec.get("key"),
                "ts": rec.get("ts"),
                "contract_hash": self.engine.contract_hash}
        reason = classify_line(rec, len(self.engine.features))
        if reason is None:
            try:
                t0 = time.perf_counter()
                models_out, ens = self.engine.score_vector(rec["x_raw"])
                lat = (time.perf_counter() - t0) * 1000.0
                self.latencies_ms.append(lat)
                line.update({"scored": True, "models": models_out,
                             "ensemble": ens})
                self.counters["scored"] += 1
                self.engine_verdicts[line["key"]] = ens["verdict"]
            except Exception as e:
                line.update({"scored": False, "skip_reason": "score_error",
                             "error_class": type(e).__name__,
                             "error": str(e)[:300],
                             "models": None, "ensemble": None})
                self.counters["skipped"]["score_error"] += 1
        else:
            line.update({"scored": False, "skip_reason": reason,
                         "models": None, "ensemble": None})
            self.counters["skipped"][reason] += 1
        line["runtime_version"] = ENGINE_VERSION
        line["provenance"] = {"top3_sha256": self.engine.payload_sha256}
        with open(self.out_path, "a") as f:
            f.write(json.dumps(line) + "\n")

    # -- consumption ----------------------------------------------------
    def _poll_once(self, seen, state):
        if not self.decisions_path.is_file():
            return
        st = self.decisions_path.stat()
        inode = f"{st.st_dev}:{st.st_ino}"
        if state is None or state.get("inode") != inode:
            offset = 0                      # rotated/recreated file
        else:
            offset = int(state.get("offset", 0))
        if offset > st.st_size:             # truncated underneath us
            offset = 0
        with open(self.decisions_path, "rb") as f:
            f.seek(offset)
            new = f.read()
        if not new:
            return
        text = new.decode("utf-8", errors="replace")
        lines = text.split("\n")
        complete, tail_fragment = lines[:-1], lines[-1]
        consumed = len(new) - len(tail_fragment.encode("utf-8"))
        for raw in complete:
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                self._emit_skip_only(raw)   # counter lives in the emitter
                continue
            if rec.get("type") != "decision":
                continue
            self.counters["decisions_seen"] += 1
            if rec.get("key") in seen:
                self.counters["duplicates"] += 1
                continue
            self._emit(rec)
        self._save_state(offset + consumed, st)

    def _emit_skip_only(self, raw):
        """A line that is not JSON at all: still evidence, never silent,
        never crashing the tail (spec §8). Emits a scored=false line
        with a synthetic key from the raw-text hash."""
        import hashlib as _hl
        self.counters["skipped"]["bad_x_raw"] += 1
        line = {"type": "engine_decision",
                "key": "unparsed|" + _hl.sha256(
                    raw.encode("utf-8", "replace")).hexdigest()[:16],
                "ts": None,
                "contract_hash": self.engine.contract_hash,
                "scored": False, "skip_reason": "bad_x_raw",
                "models": None, "ensemble": None,
                "runtime_version": ENGINE_VERSION,
                "provenance": {"top3_sha256":
                               self.engine.payload_sha256}}
        with open(self.out_path, "a") as f:
            f.write(json.dumps(line) + "\n")

    def run(self, once=False, stop_event=None):        seen = self._seen_keys()
        state = self._load_state()
        while True:
            self._poll_once(seen, self._load_state() or state)
            if once:
                break
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(self.poll_s)
        return self.finalize()

    # -- report (Task 5 completes finalize) ------------------------------
    def finalize(self):
        from .report import build_report
        return build_report(self)
```

- [ ] **Step 4: Run tests to verify they fail on the missing report module**

Run: `python3 -m pytest tests/test_engine_unit.py -k "ClassifyLine or RunTail" -v`
Expected: classification + tail tests still FAIL with `ModuleNotFoundError: No module named 'engine.report'` (Task 5 delivers `finalize`'s import target). If any classification/schema assertion fails, fix `tail.py` first.

- [ ] **Step 5: Add the interim `engine/report.py` stub so Task 4 is green**

Create `engine/report.py`:

```python
"""ENGINE-V0.1 report builder — Task 5 replaces build_report's body.

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# delta:    interim stub returning counters only; full spec §7 report
#           (agreement matrix, latency, integrity, disclaimer) lands in
#           Task 5 and the Task 4 tests above pin only emission schema.
"""


def build_report(tail):
    return {"counters": dict(tail.counters)}
```

Run: `python3 -m pytest tests/test_engine_unit.py -v`
Expected: PASS (all)

- [ ] **Step 6: Commit**

```bash
git add engine/tail.py engine/report.py tests/test_engine_unit.py
git commit -m "feat(engine): resumable decisions.jsonl tailer — classify/skip/dedup/partial-line"
```

---

### Task 5: Report builder — counters, agreement matrix, latency, integrity

**Files:**
- Modify: `engine/report.py` (replace the stub body)
- Test: `tests/test_engine_integration.py` (new file)

**Interfaces:**
- Consumes: `RunTail` attributes from Task 4 (`counters`, `latencies_ms`, `engine_verdicts`, `engine`, `run_dir`, `decisions_path`, `report_path`, `out_path`).
- Produces: `build_report(tail) -> dict` — the full spec §7 report; writes `tail.report_path`. Report dict keys: `runtime_version`, `run_dir`, `generated`, `decisions_seen`, `scored`, `duplicates`, `skipped` (4 reasons), `models` (`{name: {"alerts": int, "alert_rate": float|None}}`), `ensemble` (`{"alerts": int, "verdict_counts": {...}}`), `agreement` (`both_attack|d28_only|engine_only|neither|unpaired`), `latency_ms` (`p50|p99|max`, rounded 3), `integrity` (3 booleans), `disclaimer`. Used by Task 6's CLI.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_engine_integration.py`:

```python
"""ENGINE-V0.1 integration tests — sidecar over a synthetic run dir.

Provenance
# origin:   new — V1.9 ensemble engine sidecar (spec §10/§12)
# delta:    asserts the ISOLATION invariant directly: product files in
#           the run dir are byte-identical before/after the engine runs.
"""
import hashlib
import json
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
        assert set(report["models"]) == {"knn25_dist", "hist_gb",
                                         "extra_tree"}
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
        assert report["runtime_version"] == "ENGINE-V0.1"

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
        assert report["scored"] == 1
        assert report["duplicates"] == 5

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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest tests/test_engine_integration.py -v`
Expected: FAIL — `KeyError: 'decisions_seen'` (the stub report lacks the full schema)

- [ ] **Step 3: Replace `engine/report.py` with the full builder**

```python
"""ENGINE-V0.1 — engine_report.json builder (spec §7).

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# source:   spec 2026-09-23-ensemble-engine-design.md §7; agreement
#           joins on the product decision `key` (read-only)
# delta:    advisory evidence only; never writes any product file.
"""
import json
from datetime import datetime, timezone

import numpy as np

from . import ENGINE_VERSION
from .engine import DISCLAIMER


def _pctl(values, q):
    if not values:
        return None
    return round(float(np.percentile(np.asarray(values), q)), 3)


def build_report(tail):
    """Full §7 report from a finished RunTail; writes engine_report.json."""
    # per-model alerts from emitted lines
    model_alerts = {n: 0 for n in tail.engine.thresholds}
    verdict_counts = {"attack": 0, "normal": 0}
    if tail.out_path.is_file():
        with open(tail.out_path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("scored") and rec.get("models"):
                    for name, m in rec["models"].items():
                        if m.get("alert"):
                            model_alerts[name] += 1
                    if rec.get("ensemble"):
                        v = rec["ensemble"]["verdict"]
                        verdict_counts[v] = verdict_counts.get(v, 0) + 1
    n_scored = tail.counters["scored"]

    # agreement matrix: engine verdicts vs D28 verdicts by key (§7)
    d28 = {}
    if tail.decisions_path.is_file():
        with open(tail.decisions_path) as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("type") == "decision":
                    d28[rec.get("key")] = rec.get("verdict")
    both = d28_only = engine_only = neither = unpaired = 0
    for key, ev in tail.engine_verdicts.items():
        dv = d28.get(key)
        if dv is None:
            unpaired += 1
            continue
        e_att = ev == "attack"
        d_att = dv == "attack"
        if e_att and d_att:
            both += 1
        elif d_att:
            d28_only += 1
        elif e_att:
            engine_only += 1
        else:
            neither += 1
    unpaired += sum(1 for k in d28 if k not in tail.engine_verdicts)

    report = {
        "runtime_version": ENGINE_VERSION,
        "run_dir": str(tail.run_dir.resolve()),
        "generated": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "decisions_seen": tail.counters["decisions_seen"],
        "scored": n_scored,
        "duplicates": tail.counters["duplicates"],
        "skipped": dict(tail.counters["skipped"]),
        "models": {name: {"alerts": a,
                          "alert_rate": (round(a / n_scored, 6)
                                         if n_scored else None)}
                   for name, a in model_alerts.items()},
        "ensemble": {"alerts": verdict_counts.get("attack", 0),
                     "verdict_counts": verdict_counts},
        "agreement": {"both_attack": both, "d28_only": d28_only,
                      "engine_only": engine_only, "neither": neither,
                      "unpaired": unpaired},
        "latency_ms": {"p50": _pctl(tail.latencies_ms, 50),
                       "p99": _pctl(tail.latencies_ms, 99),
                       "max": (round(max(tail.latencies_ms), 3)
                               if tail.latencies_ms else None)},
        "integrity": {"top3_sha256_verified": True,
                      "contract_hash_verified": True,
                      "versions_verified": True},
        "disclaimer": DISCLAIMER,
    }
    tmp = tail.report_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(report, indent=2) + "\n")
    tmp.replace(tail.report_path)
    return report
```

- [ ] **Step 4: Run the full engine test set**

Run: `python3 -m pytest tests/test_engine_unit.py tests/test_engine_integration.py -v`
Expected: PASS (all)

- [ ] **Step 5: Commit**

```bash
git add engine/report.py tests/test_engine_integration.py
git commit -m "feat(engine): full engine_report — counters, D28 agreement matrix, latency, integrity, disclaimer"
```

---

### Task 6: CLI — `run --once|--follow`, `status`, latest.json resolve-once

**Files:**
- Create: `engine/cli.py`
- Test: `tests/test_engine_integration.py` (append)

**Interfaces:**
- Consumes: `EnsembleEngine` (Task 2), `RunTail` (Task 4), report dict (Task 5).
- Produces: `main(argv=None) -> int` with subcommands
  - `run --run-dir DIR [--once] [--poll-s S]` or `run --follow RUNS_ROOT [--poll-s S]` (`--follow` resolves `RUNS_ROOT/latest.json` → `run_dir` ONCE at start; SIGINT/SIGTERM set a stop event, the tail drains, the report is written, exit 0)
  - `status --run-dir DIR` — prints JSON `{"run_dir", "engine_decisions": n, "state": {...}|null, "report": {...}|null}`
  - Exit codes: 0 success; non-zero via `EngineArtifactError` (SystemExit) on gate failure.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_engine_integration.py`:

```python
import threading

from engine.cli import main


class TestCli:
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
        out = json.loads(capsys.readouterr().out)
        assert out["engine_decisions"] == 5
        assert out["report"]["scored"] == 2

    def test_gate_failure_exit(self, tmp_path, capsys):
        bad = tmp_path / "MANIFEST.json"
        bad.write_text(json.dumps({"immutable_artifacts": {"top3.pkl": {
            "sha256": "0" * 64}}}))
        rc = main(["run", "--run-dir", str(tmp_path),
                   "--manifest", str(bad), "--once"])
        assert rc != 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest tests/test_engine_integration.py -k Cli -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'engine.cli'`

- [ ] **Step 3: Write `engine/cli.py`**

```python
"""ENGINE-V0.1 CLI — run / status for the ensemble engine sidecar.

Usage:
  python -m engine.cli run --run-dir DIR [--once] [--poll-s S]
                           [--manifest PATH]
  python -m engine.cli run --follow RUNS_ROOT [--poll-s S]
  python -m engine.cli status --run-dir DIR

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# delta:    --follow resolves latest.json ONCE at start (spec Review
#           Focus 5); SIGINT/SIGTERM drain + report; gate failures exit
#           non-zero via EngineArtifactError (SystemExit subclass).
"""
import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from . import ENGINE_VERSION
from .engine import EnsembleEngine
from .tail import RunTail


def _resolve_follow(runs_root):
    ptr = Path(runs_root) / "latest.json"
    if not ptr.is_file():
        print(f"engine: --follow: no latest.json under {runs_root}",
              file=sys.stderr)
        return None
    try:
        p = json.loads(ptr.read_text())
        rd = Path(p["run_dir"])
    except (OSError, ValueError, KeyError, TypeError):
        print(f"engine: --follow: unreadable pointer {ptr}", file=sys.stderr)
        return None
    if not rd.is_dir():
        print(f"engine: --follow: resolved run dir missing: {rd}",
              file=sys.stderr)
        return None
    print(f"engine: following {rd} (resolved once at start)")
    return rd


def cmd_run(args, _stop=None):
    if args.follow:
        run_dir = _resolve_follow(args.follow)
        if run_dir is None:
            return 2
        once = False
    else:
        run_dir = Path(args.run_dir)
        once = args.once
    eng = EnsembleEngine(manifest_path=args.manifest)
    eng.load()                              # gates: SystemExit on failure
    stop = _stop if _stop is not None else threading.Event()

    def _bye(signum, frame):
        stop.set()

    if not once:
        signal.signal(signal.SIGINT, _bye)
        signal.signal(signal.SIGTERM, _bye)
    tail = RunTail(run_dir, eng, poll_s=args.poll_s)
    report = tail.run(once=once, stop_event=None if once else stop)
    print(json.dumps({k: report[k] for k in
                      ("runtime_version", "decisions_seen", "scored",
                       "duplicates", "skipped", "agreement")}))
    return 0


def cmd_status(args):
    run_dir = Path(args.run_dir)
    n = 0
    out_path = run_dir / "engine_decisions.jsonl"
    if out_path.is_file():
        with open(out_path, "rb") as f:
            n = sum(1 for _ in f)
    state = None
    sp = run_dir / "engine_state.json"
    if sp.is_file():
        try:
            state = json.loads(sp.read_text())
        except ValueError:
            state = None
    report = None
    rp = run_dir / "engine_report.json"
    if rp.is_file():
        try:
            report = json.loads(rp.read_text())
        except ValueError:
            report = None
    print(json.dumps({"run_dir": str(run_dir.resolve()),
                      "engine_decisions": n,
                      "state": state, "report": report}))
    return 0


def main(argv=None, _stop=None):
    ap = argparse.ArgumentParser(prog="engine.cli",
                                 description=f"Ensemble engine {ENGINE_VERSION}"
                                 " — advisory sidecar (never alters D28)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="tail a run dir and score decisions")
    r.add_argument("--run-dir")
    r.add_argument("--follow", help="runs root; resolves latest.json once")
    r.add_argument("--once", action="store_true",
                   help="consume to EOF, write report, exit")
    r.add_argument("--poll-s", type=float, default=1.0)
    r.add_argument("--manifest", default=None,
                   help="override engine manifest path (tests)")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("status", help="counters from state + report")
    s.add_argument("--run-dir", required=True)
    s.set_defaults(fn=cmd_status)

    args = ap.parse_args(argv)
    return args.fn(args, _stop) if args.cmd == "run" else args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest tests/test_engine_integration.py -v`
Expected: PASS (all, including Task 5's)

- [ ] **Step 5: Commit**

```bash
git add engine/cli.py tests/test_engine_integration.py
git commit -m "feat(engine): CLI run/status — latest.json resolve-once follow, clean drain, gate exits"
```

---

### Task 7: Service unit + README paragraph + full-suite acceptance

**Files:**
- Create: `service/engine.service`
- Modify: `README.md` (one additive paragraph under `## Layout` — the ONLY existing-file edit)
- Test: none new (acceptance = full suite + cleanliness check)

**Interfaces:**
- Consumes: `python -m engine.cli run --follow` (Task 6).
- Produces: operational unit + documentation; final acceptance evidence (§12).

- [ ] **Step 1: Write `service/engine.service`**

Mirror the existing `service/nids.service` hardening exactly (user unit, absolute WorkingDirectory, validated interpreter, `Restart=on-failure`):

```ini
[Unit]
Description=V1.9 NIDS - Ensemble Engine sidecar ENGINE-V0.1 (advisory, user service)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# Advisory second-opinion engine over the product's live runs root.
# Resolves latest.json ONCE at start (spec Review Focus 5); a NEW run
# needs a NEW engine invocation (documented in README).
# Start the NIDS live run with --record-features or the engine reports
# honest no_x_raw skips.
WorkingDirectory=/home/ahmed/Documents/myProject/product/v1.9
Environment="PYTHONPATH=/home/ahmed/Documents/myProject/product/v1.9"
ExecStart=/home/ahmed/anaconda3/bin/python3 -m engine.cli run --follow "/home/ahmed/Documents/myProject/product/v1.9/out/live_runs/service" --poll-s 2.0
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

- [ ] **Step 2: Add the README paragraph**

In `README.md`, inside the `## Layout` section, after the `nids/correlation.py` bullet, add:

```markdown
- `engine/` — **advisory** ensemble-engine sidecar (`ENGINE-V0.1`,
  out-of-process; spec
  `docs/superpowers/specs/2026-09-23-ensemble-engine-design.md`).
  Second opinion from the frozen v27/D34 supervised top-3
  (`knn25_dist` / `hist_gb` / `extra_tree`), tailed from a run's
  `decisions.jsonl` and written additively to `engine_decisions.jsonl`
  + `engine_report.json` — it never alters a verdict, a route, or any
  product artifact, and `nids/`/`models/` are untouched by design.
  Start live with `--record-features` so the engine has vectors; run
  `python -m engine.cli run --follow out/live_runs/service`; optional
  user unit `service/engine.service`. `--follow` resolves
  `latest.json` once at start — a NEW run needs a NEW engine run.
  Evidence disclaimer: thresholds are frozen training-manifold
  research evidence; the engine is NOT a validated production detector.
```

- [ ] **Step 3: Run the FULL suite (acceptance §12.1/§12.2)**

Run: `python3 -m pytest tests/ -v`
Expected: PASS — every pre-existing test file green and UNMODIFIED (`git status` must show no `M` on any existing test), plus the two new engine test files.

- [ ] **Step 4: Acceptance cleanliness check (§12.5)**

Run: `git status --porcelain`
Expected: ONLY new/modified paths from this exact set: `engine/**`, `tests/test_engine_unit.py`, `tests/test_engine_integration.py`, `service/engine.service`, `README.md`, `docs/superpowers/plans/2026-09-23-ensemble-engine.md`.

- [ ] **Step 5: Commit**

```bash
git add service/engine.service README.md
git commit -m "feat(engine): user service unit + README sidecar paragraph; full suite green"
```
