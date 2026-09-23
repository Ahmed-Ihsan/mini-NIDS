"""ENGINE-V0.2 — unpickle shim registered as sys.modules["bakeoff_lib"].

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
