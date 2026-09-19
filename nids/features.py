"""V1.9 features — Feature Contract v1 verification + preprocessing.

Provenance
# origin:   product contract (PRODUCT_CONTRACTS.md; models/feature_contract.json)
#           preprocessing formula from v20-weighted-fusion/scripts/d28.py
#           (score_row/score_matrix clip-scale) and the live_trial payload
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module — implements the Step 3 contract verification rule
#           (no research equivalent existed as a standalone check); the
#           clip-scale formula is carried unchanged from the validated
#           scorer paths.
"""
import hashlib
import json
from pathlib import Path

import numpy as np


class FeatureContractMismatch(SystemExit):
    """Raised when the payload contradicts the feature contract.
    Detection must not start (Feature Contract v1)."""


def load_feature_contract(path):
    p = Path(path)
    if not p.is_file():
        raise FeatureContractMismatch(
            f"ERROR: feature contract missing: {p}")
    return json.loads(p.read_text())


def ordering_sha256(features):
    """Canonical ordering hash — the contract's documented rule."""
    return hashlib.sha256(("\n".join(features) + "\n").encode("utf-8")).hexdigest()


def verify_payload_against_contract(payload, contract):
    """Payload (loaded live_trial pickle) vs Feature Contract v1.

    Checks: count == contract.feature_count, exact ordered equality,
    ordering sha, scaler dimensions. Any failure => detection does not
    start (FEATURE_CONTRACT_MISMATCH).
    """
    features = list(payload["features"])
    if len(features) != contract["feature_count"]:
        raise FeatureContractMismatch(
            f"FEATURE_CONTRACT_MISMATCH: payload has {len(features)} "
            f"features, contract says {contract['feature_count']}")
    if features != list(contract["features"]):
        raise FeatureContractMismatch(
            "FEATURE_CONTRACT_MISMATCH: feature ordering differs from "
            "the contract")
    if ordering_sha256(features) != contract["ordering_sha256"]:
        raise FeatureContractMismatch(
            "FEATURE_CONTRACT_MISMATCH: recomputed ordering sha does not "
            "match the contract")
    mn = np.asarray(payload["scaler"]["min"], dtype=np.float64)
    span = np.asarray(payload["scaler"]["span"], dtype=np.float64)
    if not (len(mn) == len(span) == len(features)):
        raise FeatureContractMismatch(
            "FEATURE_CONTRACT_MISMATCH: scaler dimensions != feature count")
    return {"features": features, "min": mn, "span": span}


def build_vector(data, features):
    """Flow dict -> raw feature vector in contract order (NaN for missing),
    carried unchanged from the validated v13 handle_flow path."""
    return np.array([np.nan if data.get(f) is None else float(data.get(f))
                     for f in features], dtype=np.float64)


def clip_scale(x_raw, mn, span):
    """x_scaled = clip((x_raw - min)/span, 0, 1) — the validated D19
    preprocessing; never altered at runtime."""
    return np.clip((np.asarray(x_raw, dtype=np.float64) - mn) / span, 0.0, 1.0)
