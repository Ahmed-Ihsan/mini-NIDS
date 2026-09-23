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
