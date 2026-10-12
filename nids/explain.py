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
#           explainer (§5.2) and the incident roll-up helper (§5.3)
#           here. Strictly post-detection and additive: nothing in this
#           module may change a score, a percentile, a verdict, a route
#           or a threshold. No scikit-learn private attribute is ever
#           read (§9 criterion 7); imports limited to stdlib/numpy/nids.
#
#           Task 2 scope (2026-10-07, spec §5.1/§5.2/§5.5): the
#           live-lite per-decision explainer LiveExplainer — the exact
#           multimodz/detector/OOD facts of the frozen scorer, computed
#           after score_row from the same x and score dict, never
#           changing one (§2). fusion.WEIGHTS is read at call time via
#           the nids.fusion module (artifact-loaded, never a literal).
#           Every emitted JSON number passes through finite_or_none
#           (non-finite -> null; §9 review focus 1).
#
#           Task 3 scope (2026-10-07, spec §5.3): the incident roll-up
#           helper IncidentRollup — bounded per-incident state (counters
#           capped at INC_MAX_NAMES distinct names, overflow "_other"),
#           the deterministic summary template, and the 600-byte HARD
#           cap on the serialized block (the syslog sink forwards the
#           whole incident record): truncation in the pinned order
#           ood_top tail -> multimodz_top tail -> summary bytes (whole
#           characters only, trailing "…"), "truncated": true iff any
#           step ran. Strictly additive: the roll-up consumes emitted
#           explanation blocks and never touches a decision.
#           2026-10-11 (application logging): LiveExplainer logs
#           explain.loaded at DEBUG once built; explanations unchanged.
"""
import json
import logging
import math
from pathlib import Path

import numpy as np

from . import fusion, logsetup
from .features import clip_scale

log = logging.getLogger(__name__)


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


# --- §5.2 live-lite explainer — pinned constants -----------------------

TOP_K = 3              # multimodz "top" features kept
MAD_CONST_EPS = 1e-6   # cluster_constant iff mad[c][j] <= this
OOD_MAX = 5            # ood_features: first 5 by feature index


def finite_or_none(v):
    """The one JSON-number law of every XAI emitter (§9 review focus 1):
    float(v) when finite, else None (serializes as null, never Infinity —
    invalid JSON for SIEM parsers)."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


class LiveExplainer:
    """§5.2 live-lite per-decision explainer — exact, pure, O(features).

    Built once per pipeline from the frozen scorer's state; explain()
    runs only AFTER score_row, on the same x_raw and score dict, and
    cannot change a score (strictly post-detection, additive). Reads
    only public scorer attributes; no scikit-learn private attribute is
    touched (§9 criterion 7). fusion.WEIGHTS is read at call time via
    the nids.fusion module — the promoted artifact's values, never a
    literal here.
    """

    def __init__(self, scorer):
        self.features = list(scorer.features)
        self.mn = np.asarray(scorer.mn, dtype=np.float64)
        self.span = np.asarray(scorer.span, dtype=np.float64)
        self.mm = scorer.states["multimodz"]      # gm / med / mad
        log.debug("live explainer built", extra=logsetup.ev(
            "explain.loaded", features=len(self.features)))

    def explain(self, x_raw, s):
        """The §5.2 block for one attack decision.

        `x_raw` is the RAW feature vector, `s` the score_row dict
        (pcts / fused / core_alert / spec_alarms). All facts are exact:
        the multimodz top-K IS the arg-max of |z| that produced the
        multimodz score; fused_terms sum to fused; ood_features apply
        the same test as ood_frac.
        """
        x_raw = np.asarray(x_raw, dtype=np.float64)
        xs = clip_scale(x_raw, self.mn, self.span)
        c = int(self.mm["gm"].predict(xs[None, :])[0])
        med_c = np.asarray(self.mm["med"], dtype=np.float64)[c]
        mad_c = np.asarray(self.mm["mad"], dtype=np.float64)[c]
        z = (xs - med_c) / mad_c
        # |z| descending; stable sort keeps lower feature index on ties
        top_idx = np.argsort(-np.abs(z), kind="stable")[:TOP_K]
        top_raw = [(int(j), float(x_raw[j]),
                    float(self.mn[j] + med_c[j] * self.span[j]),
                    bool(mad_c[j] <= MAD_CONST_EPS))
                   for j in top_idx]
        top = [{"feature": self.features[j],
                "value": finite_or_none(val),
                "normal": finite_or_none(normal),
                "cluster_constant": const}
               for j, val, normal, const in top_raw]
        pcts = s["pcts"]
        drivers = {n: finite_or_none(round(float(p), 4))
                   for n, p in pcts.items()}
        weights = fusion.WEIGHTS
        terms = [(n, float(pcts[n]) * float(weights[n]))
                 for n in fusion.CORE_ORDER]
        fused_terms = {n: finite_or_none(round(term, 4))
                       for n, term in terms}
        ood = np.flatnonzero(
            (x_raw < self.mn) | (x_raw > self.mn + self.span))[:OOD_MAX]
        mm_alarm = bool(s["spec_alarms"]["multimodz"])
        core_alert = bool(s["core_alert"])
        summary = self._summary(top_raw, terms, pcts, mm_alarm,
                                core_alert, float(s["fused"]))
        return {
            "method": "native-v1",
            "drivers": drivers,
            "fused_terms": fused_terms,
            "multimodz": {"alarm": mm_alarm, "cluster": c, "top": top},
            "ood_features": [self.features[int(j)] for j in ood],
            "feature_attribution": "offline",
            "summary": summary,
        }

    def _summary(self, top_raw, terms, pcts, mm_alarm, core_alert, fused):
        """§5.2 deterministic template; numbers via %.6g over the RAW
        floats (a non-finite value may print as 'inf' — it is a string,
        that is fine)."""
        if mm_alarm:
            j, val, normal, const = top_raw[0]
            sent = ("multimodz: %s=%s (normally %s%s in this traffic "
                    "cluster)"
                    % (self.features[j], _fmt(val),
                       "constant " if const else "", _fmt(normal)))
            if core_alert:
                sent += "; core fused %s" % _fmt(fused)
            return sent
        two = sorted(terms, key=lambda kv: -kv[1])[:2]
        return ("core detectors: %s %s, %s %s — feature attribution: "
                "nids.cli explain"
                % (two[0][0], _fmt(pcts[two[0][0]]),
                   two[1][0], _fmt(pcts[two[1][0]])))


def _fmt(v):
    return "%.6g" % v


# --- §5.3 incident roll-up — pinned constants ---------------------------

INC_MAX_NAMES = 16    # distinct names kept per counter; overflow "_other"
INC_TOP = 3           # entries kept in multimodz_top / ood_top
INC_CAP_BYTES = 600   # HARD cap: len(json.dumps(block).encode()) <= this

_DETECTOR_ORDER = ("lof", "gmm_5", "gmm_10", "gmm_50", "multimodz")
_CORE_ORDER = ("lof", "gmm_5", "gmm_10", "gmm_50")
_OTHER = "_other"


class _CappedCounter:
    """Name tally keeping at most INC_MAX_NAMES distinct names; further
    NEW names are counted under "_other" (spec §5.3)."""

    __slots__ = ("counts",)

    def __init__(self):
        self.counts = {}

    def add(self, name):
        c = self.counts
        if name in c or len(c) < INC_MAX_NAMES:
            c[name] = c.get(name, 0) + 1
        else:
            c[_OTHER] = c.get(_OTHER, 0) + 1

    def top(self, k):
        """Up to k [name, count] pairs, most common first, ties by name
        ascending ("_other" competes like any name)."""
        return sorted(self.counts.items(),
                      key=lambda kv: (-kv[1], kv[0]))[:k]


class IncidentRollup:
    """§5.3 per-incident explanation roll-up (bounded state).

    The aggregator folds every decision `explanation` block (error
    blocks excluded — never rolled up) into counters capped at
    INC_MAX_NAMES distinct names each, the per-detector max percentile,
    and the first-seen normal/cluster_constant of every multimodz top-1
    name (what the summary quotes). to_dict() builds the incident
    "explanation" block and enforces the 600-byte HARD cap in the pinned
    order — the syslog sink forwards the whole incident record, so the
    block must ALWAYS serialize within the cap.
    """

    def __init__(self):
        self._explained = 0
        self._mm = _CappedCounter()      # multimodz top-1 feature names
        self._ood = _CappedCounter()     # ood_features names
        self._drivers = {}               # detector -> max percentile
        self._mm_first = {}              # top-1 name -> (normal, const)


    def add(self, explanation):
        """Fold ONE per-decision explanation block in. Error blocks are
        never passed here (the aggregator filters them). Shape-guarded:
        a malformed block counts as explained but contributes nothing —
        this runs inside the aggregator's submit path and must never
        raise."""
        self._explained += 1
        mm = explanation.get("multimodz")
        top = mm.get("top") if isinstance(mm, dict) else None
        if isinstance(top, (list, tuple)) and top:
            t0 = top[0]
            name = t0.get("feature") if isinstance(t0, dict) else None
            if isinstance(name, str) and name:
                self._mm.add(name)       # counted, alarm or not
                if name not in self._mm_first:
                    self._mm_first[name] = (
                        finite_or_none(t0.get("normal")),
                        bool(t0.get("cluster_constant")))
        ood = explanation.get("ood_features")
        if isinstance(ood, (list, tuple)):
            for name in ood:
                if isinstance(name, str) and name:
                    self._ood.add(name)
        drivers = explanation.get("drivers")
        if isinstance(drivers, dict):
            for name, pct in drivers.items():
                v = finite_or_none(pct)  # None (non-finite) skipped
                if v is None:
                    continue
                cur = self._drivers.get(name)
                if cur is None or v > cur:
                    self._drivers[name] = v

    # -- output --------------------------------------------------------
    def to_dict(self):
        """The §5.3 block, ALWAYS within INC_CAP_BYTES when serialized
        (default json.dumps); None when nothing was explained. Truncation
        order, stop as soon as it fits: pop ood_top tail -> pop
        multimodz_top tail -> shorten summary (whole characters, trailing
        "…") -> pop drivers_max tail; "truncated": true (last key, its
        own bytes count toward the cap) iff any step ran. Adversarial
        names can embed INTO the summary (the template quotes the top-1
        feature name), so when the sequence above still does not fit,
        the summary is cut again — with lists and drivers minimal that
        always achieves the cap (§5.3: the result is always valid JSON
        and never exceeds the cap)."""
        if not self._explained:
            return None
        best = None
        for name in _CORE_ORDER:
            v = self._drivers.get(name)
            if v is not None and (best is None or v > self._drivers[best]):
                best = name
        d = {
            "method": "native-v1",
            "explained": self._explained,
            "multimodz_top": [[n, c] for n, c in self._mm.top(INC_TOP)],
            "ood_top": [[n, c] for n, c in self._ood.top(INC_TOP)],
            "drivers_max": self._drivers_out(),
            "summary": self._summary(best),
        }

        def over():
            return len(json.dumps(d).encode("utf-8")) > INC_CAP_BYTES

        if over():
            d["truncated"] = True        # its own bytes count toward the cap
            while d["ood_top"] and over():
                d["ood_top"].pop()
            if over():
                while d["multimodz_top"] and over():
                    d["multimodz_top"].pop()
            if over():
                self._shorten_summary(d, over)
            if over():
                while d["drivers_max"] and over():
                    del d["drivers_max"][next(reversed(d["drivers_max"]))]
            if over():                   # adversarial-names case: the
                self._shorten_summary(d, over)   # pops above freed room
        return d

    def _drivers_out(self):
        """Pinned detector order lof, gmm_5, gmm_10, gmm_50, multimodz —
        only those seen — values rounded to 4 dp."""
        out = {n: round(self._drivers[n], 4)
               for n in _DETECTOR_ORDER if n in self._drivers}
        for n in self._drivers:          # defensive: never seen in practice
            if n not in out:
                out[n] = round(self._drivers[n], 4)
        return out

    def _summary(self, best):
        """§5.3 deterministic template; numbers via %.6g. The normal /
        cluster_constant quoted are those of the top-1 name's FIRST
        occurrence; a None normal prints as "unknown"."""
        parts = ["%s flows" % _fmt(self._explained)]
        top = self._mm.top(1)
        if top:
            name, count = top[0]
            normal, const = self._mm_first.get(name, (None, False))
            normal = "unknown" if normal is None else _fmt(normal)
            parts.append("multimodz mostly %s (%s/%s, normally %s%s)"
                         % (name, _fmt(count), _fmt(self._explained),
                            "constant " if const else "", normal))
        if best is not None:
            parts.append("core %s up to %s"
                         % (best, _fmt(round(self._drivers[best], 4))))
        return "; ".join(parts)

    @staticmethod
    def _shorten_summary(d, over):
        """Longest byte prefix of summary that fits (decode with
        errors="ignore" — never splits a character), plus "…". Keeps the
        original summary when even the bare ellipsis would not fit (the
        bloat is elsewhere — the next truncation step handles it)."""
        raw = d["summary"].encode("utf-8")

        def fits(n):
            probe = dict(d)
            probe["summary"] = raw[:n].decode("utf-8", "ignore") + "…"
            return len(json.dumps(probe).encode("utf-8")) <= INC_CAP_BYTES

        if not fits(0):
            return
        lo, hi = 0, len(raw)             # invariant: fits(lo), not fits(hi+1)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if fits(mid):
                lo = mid
            else:
                hi = mid - 1
        d["summary"] = raw[:lo].decode("utf-8", "ignore") + "…"
