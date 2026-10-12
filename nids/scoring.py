"""V1.9 scoring — the D28 detector (core-4 + optional multimodz specialist).

Provenance
# origin:   v20-weighted-fusion/scripts/d28.py (D28Scorer, percentile math)
#           v09-model-zoo/scripts/zoo_detectors.py (ZOO order, model_seed,
#           _gmm, fit_lof, fit_gmm_5/10/50, fit_multimodz; score branches
#           for lof/gmm_*/multimodz)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    (1) rrcf_native REMOVED entirely (disabled by D28; S4 gate
#               failed; live path never used it);
#            (2) 5 live members only — fit/score functions carried verbatim
#               for lof, gmm_5, gmm_10, gmm_50, multimodz; ZOO tuple carried
#               verbatim because D16 model seeds derive from pool position;
#            (3) thresholds/weights from the promoted artifact via
#               nids.fusion (no literals — P4);
#            (4) paths injected (promoted models dir), no research paths;
#            (5) score_row returns the Step 3 decision-log contract fields;
#               score_matrix kept for parity tests only (not the live path);
#            (6) P0-3 hardening: manifest-bound artifact verification —
#               sha256(payload) and sha256(fusion artifact) are compared
#               against the PRODUCT_MANIFEST pins BEFORE any load
#               (unpickle happens only after a PASS; mismatch/missing
#               pin/missing manifest refuses startup). Verification only:
#               weights/thresholds/artifacts themselves are untouched.
#           (2026-10-11, application logging) load() logs model.loaded
#               at DEBUG (payload sha256, n_fit, load time). Scores,
#               thresholds and load behaviour are unchanged.
#           (2026-10-13, change list item 1) the multimodz OR-gate follows
#               the artifact status (fusion.SPEC_ENABLED). Disabled: the
#               model is still fit and pcts["multimodz"] is still reported
#               (explain/xai context), but spec_alarms["multimodz"] is
#               always False and never makes fusion_pred true.
"""
import json
import logging
import pickle
import time
from pathlib import Path

import numpy as np

from . import fusion, logsetup
from .features import FeatureContractMismatch, clip_scale

log = logging.getLogger(__name__)


class ArtifactIntegrityError(SystemExit):
    """Raised when a promoted artifact fails manifest-bound sha256
    verification BEFORE load. Startup must be refused (P0-3): pickle is
    arbitrary-code-execution if the payload is untrusted."""


# --- v09-model-zoo canonical pool order (verbatim; defines D16 seeds) ---
ZOO = (
    "iforest_50", "iforest", "iforest_asd", "mcd", "ocsvm",
    "ocsvm_refwindow", "lof", "knn_mean_5", "knn_median_50", "kde",
    "gmm_5", "gmm_10", "gmm_50", "gmm10_onefit", "gmm50_onefit",
    "dbscan", "dbscan_native", "cblof", "inne", "xstream", "kitnet",
    "sampling", "sampling_onefit", "modz", "modifiedz", "multimodz",
    "enhancedz", "ctmc", "rrcf", "rrcf_native", "hst", "hst_native",
)
SEED = 42
_MODEL_INDEX = {n: i for i, n in enumerate(ZOO)}

LIVE_MEMBERS = ("lof", "gmm_5", "gmm_50", "gmm_10", "multimodz")


def model_seed(name):
    """Stable per-model seed (D16): SEED + 7919 * pool index. Verbatim."""
    return SEED + 7919 * _MODEL_INDEX[name]


def _fit_rng(name):
    return np.random.default_rng(model_seed(name))


# --- fit functions (verbatim math from zoo_detectors.py) ---

def _gmm(k, seed):
    from sklearn.mixture import GaussianMixture
    return GaussianMixture(n_components=k, covariance_type="full",
                           reg_covar=1e-5, random_state=seed, n_init=1)


def fit_lof(Xf):
    from sklearn.neighbors import LocalOutlierFactor
    return {"model": LocalOutlierFactor(n_neighbors=20, novelty=True).fit(Xf)}


def fit_gmm_5(Xf, rng):
    return {"model": _gmm(5, int(rng.integers(1 << 31))).fit(Xf)}


def fit_gmm_10(Xf, rng):
    return {"model": _gmm(10, int(rng.integers(1 << 31))).fit(Xf)}


def fit_gmm_50(Xf, rng):
    return {"model": _gmm(50, int(rng.integers(1 << 31))).fit(Xf)}


def fit_multimodz(Xf, rng):
    # MultiModZScore: per-cluster (GMM k=5) robust median/MAD; each flow is
    # scored against its own cluster's robust stats. Verbatim.
    gm = _gmm(5, int(rng.integers(1 << 31))).fit(Xf)
    comp = gm.predict(Xf)
    med = np.zeros((5, Xf.shape[1]))
    mad = np.zeros((5, Xf.shape[1]))
    for c in range(5):
        m = comp == c
        med_all = np.median(Xf, axis=0)
        med[c] = np.median(Xf[m], axis=0) if m.sum() >= 2 else med_all
        mad[c] = np.median(np.abs(Xf[m] - med[c]), axis=0) + 1e-9 if m.sum() >= 2 \
            else np.median(np.abs(Xf - med_all), axis=0) + 1e-9
    return {"gm": gm, "med": med, "mad": mad}


_FITTERS = {
    "lof": lambda Xf: fit_lof(Xf),
    "gmm_5": lambda Xf: fit_gmm_5(Xf, _fit_rng("gmm_5")),
    "gmm_10": lambda Xf: fit_gmm_10(Xf, _fit_rng("gmm_10")),
    "gmm_50": lambda Xf: fit_gmm_50(Xf, _fit_rng("gmm_50")),
    "multimodz": lambda Xf: fit_multimodz(Xf, _fit_rng("multimodz")),
}


def zoo_score(name, st, Xs):
    """Raw anomaly scores, higher = more anomalous. Verbatim branches for
    the carried members (zoo_detectors.py:375-442)."""
    if name == "lof":
        return -st["model"].score_samples(Xs)
    if name in ("gmm_5", "gmm_10", "gmm_50"):
        return -st["model"].score_samples(Xs)
    if name == "multimodz":
        comp = st["gm"].predict(Xs)
        return np.abs((Xs - st["med"][comp]) / st["mad"][comp]).max(axis=1)
    raise KeyError(f"unknown product scorer: {name}")


def fuse(core_pcts):
    return fusion.fuse(core_pcts)


class D28Scorer:
    """The V1.9 detector: core-4 weighted ECDF-percentile fusion with the
    multimodz specialist OR-gate (when the artifact pins it). Duck-types the validated V1.8
    scorer interface (features/score_row/model_set/load_info/tau/ref_fused).
    """

    def __init__(self, models_dir, artifact_path=None, manifest_path="auto"):
        self.models_dir = Path(models_dir)
        self.artifact_path = (Path(artifact_path) if artifact_path
                              else self.models_dir / "d28_fusion.json")
        # P0-3: "auto" -> PRODUCT_MANIFEST.json beside models_dir; None
        # -> explicit research-harness opt-out (recorded, never silent
        # in the product path); explicit Path -> that manifest.
        self.manifest_path = manifest_path
        self.features = None
        self.tau = None
        self.model_set = None
        self.load_info = None
        self.ref_fused = None

    def _verify_manifest_sha(self, name, path):
        """P0-3: manifest -> locate entry -> sha256 -> compare. Returns
        True when verified, False only for the explicit opt-out
        (manifest_path=None). Any failure REFUSES startup."""
        if self.manifest_path is None:
            return False
        mp = (Path(self.manifest_path) if self.manifest_path != "auto"
              else self.models_dir.parent / "PRODUCT_MANIFEST.json")
        if not mp.is_file():
            raise ArtifactIntegrityError(
                f"ARTIFACT_INTEGRITY_FAILURE: manifest missing: {mp}; "
                f"refusing to load {Path(path).name}")
        try:
            entry = json.loads(mp.read_text()).get(
                "immutable_artifacts", {}).get(name)
        except (OSError, ValueError) as e:
            raise ArtifactIntegrityError(
                f"ARTIFACT_INTEGRITY_FAILURE: manifest unreadable: {mp} "
                f"({e}); refusing to load {Path(path).name}")
        if not entry:
            raise ArtifactIntegrityError(
                f"ARTIFACT_INTEGRITY_FAILURE: no immutable_artifacts "
                f"entry for {name} in {mp}; refusing to load")
        expected = (entry.get("promoted_sha256")
                    or entry.get("expected_sha256_research")
                    or entry.get("sha256"))
        actual = hashlib_sha256(path)
        if not expected or actual != expected:
            raise ArtifactIntegrityError(
                f"ARTIFACT_INTEGRITY_FAILURE: {Path(path).name} sha256 "
                f"{actual[:16]}... does not match the manifest pin; "
                f"refusing to load")
        return True

    def load(self, feature_contract_path=None):
        t0 = time.perf_counter()
        fc_path = (Path(feature_contract_path) if feature_contract_path
                   else self.models_dir / "feature_contract.json")
        from .features import load_feature_contract, verify_payload_against_contract
        contract = load_feature_contract(fc_path)

        payload_path = self.models_dir / "live_trial.pkl"
        if not payload_path.is_file():
            raise FeatureContractMismatch(
                f"ERROR: promoted payload missing: {payload_path}")
        # P0-3: manifest -> sha256 -> compare BEFORE pickle.load
        payload_verified = self._verify_manifest_sha(
            "live_trial.pkl", payload_path)
        with open(payload_path, "rb") as fh:
            payload = pickle.load(fh)
        checked = verify_payload_against_contract(payload, contract)
        self.features = checked["features"]
        self.mn, self.span = checked["min"], checked["span"]

        # P0-3: the fusion artifact (weights/thresholds) is bound too
        artifact_verified = self._verify_manifest_sha(
            "d28_fusion.json", self.artifact_path)
        fusion.load_fusion_artifact(self.artifact_path)
        self.tau = dict(fusion.TAU)
        self.spec_enabled = dict(fusion.SPEC_ENABLED)
        manifest_verified = payload_verified and artifact_verified

        Xf = np.asarray(payload["fit_X"], dtype=np.float64)
        self.n_fit = len(Xf)
        Xs_fit = clip_scale(Xf, self.mn, self.span)
        self.fit_Xs = Xs_fit
        self.fit_Xs.flags.writeable = False
        self.cal = {n: np.asarray(payload["fit_sorted"][n], dtype=np.float64)
                    for n in LIVE_MEMBERS}

        t1 = time.perf_counter()
        self.states = {n: _FITTERS[n](Xs_fit) for n in LIVE_MEMBERS}
        # fit-set percentiles in fit-row order (D7 drift reference)
        self.raw_fit, self.pcts_fit = {}, {}
        for n in LIVE_MEMBERS:
            self.raw_fit[n] = zoo_score(n, self.states[n], Xs_fit).astype(np.float64)
            self.pcts_fit[n] = np.searchsorted(
                self.cal[n], self.raw_fit[n], side="left") / self.n_fit
        self.ref_fused = fuse({n: self.pcts_fit[n] for n in
                               ("lof", "gmm_5", "gmm_50", "gmm_10")})

        self.model_set = {
            "version": "V1.9", "decision": "D28",
            "fusion": "core-4 weighted ECDF percentiles "
                      "(lof .35 / gmm_5 .25 / gmm_50 .20 / gmm_10 .20)",
            "payload_sha256": hashlib_sha256(payload_path),
            "artifact": str(self.artifact_path),
            "specialists": {
                "multimodz": ("pinned" if self.spec_enabled["multimodz"]
                              else "disabled"),
                "rrcf_native": "absent"},
            "manifest_verified": manifest_verified,
        }
        self.load_info = {
            "refit_s": round(time.perf_counter() - t1, 2),
            "load_s": round(time.perf_counter() - t0, 2),
            "n_fit": int(self.n_fit),
            "manifest_verified": manifest_verified,
            "note": "states rebuilt from the promoted payload + D16 seeds; "
                    "fit_sorted ECDFs frozen (no recalibration)",
        }
        log.debug("model loaded", extra=logsetup.ev(
            "model.loaded", payload_sha256=self.model_set["payload_sha256"],
            artifact=self.model_set["artifact"], n_fit=self.load_info["n_fit"],
            load_s=self.load_info["load_s"],
            manifest_verified=manifest_verified))
        return dict(self.load_info)

    def _percentiles(self, raw):
        return {n: np.searchsorted(self.cal[n], raw[n], side="left") / self.n_fit
                for n in raw}

    def score_matrix(self, X_raw):
        """Batch scoring — parity-test use only (not the live path)."""
        X = clip_scale(X_raw, self.mn, self.span)
        raw = {n: zoo_score(n, self.states[n], X).astype(np.float64)
               for n in LIVE_MEMBERS}
        pcts = self._percentiles(raw)
        return {"pcts": pcts, "fused": fuse(pcts)}

    def score_row(self, x_raw):
        """Live per-row scoring path (D9). Returns the Step 3 decision-log
        contract fields."""
        t0 = time.perf_counter()
        x = clip_scale(x_raw, self.mn, self.span)
        pcts = {}
        for n in LIVE_MEMBERS:
            r = float(zoo_score(n, self.states[n], x[None, :])[0])
            pcts[n] = float(np.searchsorted(self.cal[n], r, side="left")
                            / self.n_fit)
        fused = float(fuse(pcts))
        core_alert = fused >= self.tau["att"]
        mm_alarm = (self.spec_enabled["multimodz"]
                    and pcts["multimodz"] >= self.tau["spec_multimodz"])
        pred = bool(core_alert or mm_alarm)          # D28 OR-gate
        disp = float(np.std([pcts[n] for n in
                             ("lof", "gmm_5", "gmm_50", "gmm_10")], ddof=0))
        ood_frac = float(((x_raw < self.mn)
                          | (x_raw > self.mn + self.span)).mean())
        gray = self.tau["norm"] <= fused < self.tau["att"]
        uncertain = gray or ood_frac > self.tau["ood"]
        route = ("uncertain" if uncertain else
                 "confident_attack" if pred else "confident_normal")
        return {
            "pcts": pcts, "fused": fused, "fusion_pred": pred,
            "core_alert": bool(core_alert),
            "spec_alarms": {"multimodz": bool(mm_alarm)},
            "route": route, "gray": bool(gray), "dispersion": disp,
            "ood_frac": ood_frac,
            "scoring_latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }


def hashlib_sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
