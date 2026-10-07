"""V1.9 explainable detections (XAI) — shared adapter, pinned families,
live-lite explainer home.

Provenance
# origin:   new — V1.9 explainable detections (XAI), spec §5/§6
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-10-07, spec
#           docs/superpowers/specs/2026-10-07-xai-design.md §6.0/§6.1).
#           Task 1 scope: the ONE training-data adapter training_rows()
#           (§6.0) over D28Scorer.fit_Xs — the detector's own scaled fit
#           matrix, never a substitute dataset; every failed check raises
#           XaiDataError (exit 2 at the CLI) naming the check, never a
#           silent fallback — and the pinned 7-feature-family table
#           FAMILIES + family_index() (§6.1: every one of the 59 scorer
#           features belongs to exactly ONE family, 16/5/4/16/9/3/6 =
#           59; any change to the table is a spec change, owner
#           decision 3). Later tasks add the live per-decision
#           explainer (§5.2) and the incident roll-up helper (§5.3)
#           here. Strictly post-detection and additive: nothing in this
#           module may change a score, a percentile, a verdict, a route
#           or a threshold. No scikit-learn private attribute is ever
#           read (§9 criterion 7); imports limited to stdlib/numpy/nids.
"""
from pathlib import Path

import numpy as np


class XaiDataError(ValueError):
    """A refusal: XAI input data fails a pinned check. Raised (never a
    silent fallback) by the adapter and the family index; exit 2 at the
    CLI."""


# --- §6.1 feature families (pinned; order is the output order) --------

FAMILIES = {
    "timing": (
        "flow_duration",
        "flow_iat_mean", "flow_iat_max", "flow_iat_min", "flow_iat_std",
        "fwd_iat_tot", "fwd_iat_max", "fwd_iat_min", "fwd_iat_mean",
        "fwd_iat_std",
        "bwd_iat_tot", "bwd_iat_max", "bwd_iat_min", "bwd_iat_mean",
        "bwd_iat_std",
        "active_mean",
    ),
    "rates": (
        "flow_byts_s", "flow_pkts_s", "fwd_pkts_s", "bwd_pkts_s",
        "down_up_ratio",
    ),
    "volume": (
        "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts",
        "totlen_bwd_pkts",
    ),
    "pkt_size": (
        "fwd_pkt_len_max", "fwd_pkt_len_min", "fwd_pkt_len_mean",
        "fwd_pkt_len_std",
        "bwd_pkt_len_max", "bwd_pkt_len_min", "bwd_pkt_len_mean",
        "bwd_pkt_len_std",
        "pkt_len_max", "pkt_len_min", "pkt_len_mean", "pkt_len_std",
        "pkt_len_var",
        "pkt_size_avg", "fwd_header_len", "bwd_header_len",
    ),
    "tcp_flags": (
        "fwd_psh_flags", "bwd_psh_flags", "fwd_urg_flags",
        "fin_flag_cnt", "syn_flag_cnt", "rst_flag_cnt", "psh_flag_cnt",
        "ack_flag_cnt", "urg_flag_cnt",
    ),
    "tcp_window": (
        "init_fwd_win_byts", "init_bwd_win_byts", "fwd_act_data_pkts",
    ),
    "bulk": (
        "fwd_byts_b_avg", "fwd_pkts_b_avg", "bwd_byts_b_avg",
        "bwd_pkts_b_avg", "fwd_blk_rate_avg", "bwd_blk_rate_avg",
    ),
}

_MEMBER_OF = {name: fam for fam, members in FAMILIES.items()
              for name in members}


def family_index(features):
    """Map every family to its int indices into `features`.

    Raises XaiDataError unless every feature is a family member in
    exactly one family (no unknown, no duplicate) and every family
    member is present — i.e. `features` is exactly the 59-feature
    contract list the families partition.
    """
    pos = {}
    for i, name in enumerate(features):
        if name not in _MEMBER_OF:
            raise XaiDataError(
                f"family_index: check 'every feature is a family member' "
                f"failed — unknown feature {name!r} at index {i}")
        if name in pos:
            raise XaiDataError(
                f"family_index: check 'exactly one family per feature' "
                f"failed — duplicate feature {name!r} at indices "
                f"{pos[name]} and {i}")
        pos[name] = i
    missing = sorted(name for name in _MEMBER_OF if name not in pos)
    if missing:
        raise XaiDataError(
            f"family_index: check 'every family member is present' failed "
            f"— missing feature(s) {missing}")
    return {fam: np.asarray([pos[name] for name in members], dtype=np.intp)
            for fam, members in FAMILIES.items()}


def _contract_features(scorer):
    """The feature-contract order (models/feature_contract.json beside
    the scorer's models_dir) — the order the scaler and every detector
    were validated against. XaiDataError when unreadable."""
    models_dir = getattr(scorer, "models_dir", None)
    if models_dir is None:
        raise XaiDataError(
            "training_rows: check 'feature contract readable' failed — "
            "scorer has no models_dir")
    path = Path(models_dir) / "feature_contract.json"
    from .features import FeatureContractMismatch, load_feature_contract
    try:
        return list(load_feature_contract(path)["features"])
    # FeatureContractMismatch is a SystemExit (detection must not start),
    # so it is named explicitly; missing/garbled file: refuse, never guess
    except (FeatureContractMismatch, OSError, ValueError, KeyError,
            TypeError) as e:
        raise XaiDataError(
            f"training_rows: check 'feature contract readable' failed — "
            f"{path}: {e}") from None


def training_rows(scorer):
    """§6.0 adapter: the detector's OWN scaled training matrix.

    Returns scorer.fit_Xs unchanged after all checks hold; raises
    XaiDataError naming the failed check otherwise. Checks, in order:
    fit_Xs present → 2-D → shape (n_fit, len(features)) → all finite →
    all in [0, 1] (the clip_scale range) → features partition the
    pinned families → scorer.features equals the feature-contract order
    exactly (a permuted order would silently misattribute every family;
    review fix 2026-10-07, spec §6.0).
    """
    fit_Xs = getattr(scorer, "fit_Xs", None)
    if fit_Xs is None:
        raise XaiDataError(
            "training_rows: check 'fit_Xs present' failed — scorer has "
            "no fit_Xs attribute")
    X = np.asarray(fit_Xs)
    if X.ndim != 2:
        raise XaiDataError(
            f"training_rows: check 'fit_Xs 2-D' failed — ndim={X.ndim}")
    features = list(getattr(scorer, "features", None) or [])
    n_fit = getattr(scorer, "n_fit", None)
    if X.shape != (n_fit, len(features)):
        raise XaiDataError(
            f"training_rows: check 'fit_Xs shape' failed — {X.shape} != "
            f"(n_fit={n_fit}, len(features)={len(features)})")
    if not np.isfinite(X).all():
        raise XaiDataError(
            "training_rows: check 'fit_Xs finite' failed — non-finite "
            "value(s) present")
    if X.size and (X.min() < 0.0 or X.max() > 1.0):
        raise XaiDataError(
            "training_rows: check 'fit_Xs range' failed — value(s) "
            "outside the clip_scale range [0, 1]")
    try:
        family_index(features)
    except XaiDataError as e:
        raise XaiDataError(
            "training_rows: check 'feature families' failed — features "
            f"do not partition the pinned families: {e}") from None
    if features != _contract_features(scorer):
        raise XaiDataError(
            "training_rows: check 'contract order' failed — "
            "scorer.features differs from the feature-contract order")
    return fit_Xs
