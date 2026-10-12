"""V1.9 fusion — D28 core-4 weighted ECDF-percentile fusion (detection math).

Provenance
# origin:   v20-weighted-fusion/scripts/d28.py
# source:   WEIGHTS/CORE_ORDER constants, fuse(), artifact validation
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    (1) thresholds/weights are NOT literals here — they are loaded
#               from the promoted d28_fusion.json artifact and structurally
#               validated (P4: thresholds read from artifact only);
#            (2) spec_tau() derivation removed (build-time concern, already
#               pinned inside the artifact);
#            (3) scorer class moved to nids.scoring; benchmark/gate helpers
#               (metrics/legs) not carried into the product;
#            (4) 2026-10-13 (change list item 1): the multimodz specialist
#               status may be "pinned" or "disabled"; SPEC_ENABLED tells
#               the scorer whether its OR-gate is live. Core-4 weights and
#               thresholds are unchanged.
"""
import json
from pathlib import Path

CORE_ORDER = ("lof", "gmm_5", "gmm_50", "gmm_10")
WEIGHTS = None      # loaded from the promoted artifact — never a literal
TAU = None          # {'att','norm','ood','spec_multimodz'} — same rule
SPEC_ENABLED = None  # {'multimodz': bool} — from the artifact status
SPEC_STATUSES = ("pinned", "disabled")


class ArtifactError(SystemExit):
    """Raised when the promoted fusion artifact is missing or malformed."""


def load_fusion_artifact(path):
    """Load + structurally validate the promoted d28_fusion.json.

    Sets module-level WEIGHTS/TAU. No numeric detection parameter is
    accepted from anywhere else (contracts: config can never alter
    detection behavior).
    """
    global WEIGHTS, TAU, SPEC_ENABLED
    p = Path(path)
    if not p.is_file():
        raise ArtifactError(f"ERROR: fusion artifact missing: {p}")
    art = json.loads(p.read_text())
    try:
        weights = art["weights"]
        if sorted(weights) != sorted(CORE_ORDER):
            raise KeyError("weights members != core order")
        if abs(sum(float(v) for v in weights.values()) - 1.0) > 1e-9:
            raise KeyError("weights do not sum to 1")
        tau = {
            "att": float(art["tau_deployed"]),
            "norm": float(art["tau_norm"]),
            "ood": float(art["ood_cut"]),
            "spec_multimodz": float(art["specialists"]["multimodz"]["tau"]),
        }
        spec_status = art["specialists"]["multimodz"]["status"]
        if spec_status not in SPEC_STATUSES:
            raise KeyError("multimodz specialist status must be one of "
                           f"{SPEC_STATUSES}, got {spec_status!r}")
        rrcf = art["specialists"]["rrcf_native"]
        if rrcf.get("status") != "disabled":
            raise KeyError("rrcf_native must be disabled in V1.9")
    except (KeyError, TypeError, ValueError) as e:
        raise ArtifactError(f"ERROR: malformed fusion artifact {p}: {e}")
    WEIGHTS = {k: float(weights[k]) for k in CORE_ORDER}
    TAU = tau
    SPEC_ENABLED = {"multimodz": spec_status == "pinned"}
    return art


def fuse(core_pcts):
    """D28 weighted mean; accumulation order fixed to the validated preview
    order (lof, gmm_5, gmm_50, gmm_10)."""
    fused = None
    for name in CORE_ORDER:
        term = core_pcts[name] * WEIGHTS[name]
        fused = term if fused is None else fused + term
    return fused
