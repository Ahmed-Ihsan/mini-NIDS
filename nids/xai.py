"""V1.9 explainable detections (XAI) — offline grouped-Shapley engine.

Provenance
# origin:   new — V1.9 explainable detections (XAI), spec §6
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-10-07, spec
#           docs/superpowers/specs/2026-10-07-xai-design.md §6.2, on
#           the reference set of §6.0 and the families of §6.1).
#           Grouped permutation Shapley over the pinned 7 feature
#           families: the attribution function f is the D28 fused
#           score (or one detector's percentile with --per-detector)
#           computed with the BATCHED score_matrix — never score_row —
#           over rows built as mn + Xs*span from the scaled space (§6.0
#           adapter rows). ALL coalition rows of an explanation, plus
#           the explained row xs itself as the last row, are evaluated
#           in EXACTLY ONE f call (the performance law); a family
#           "joins" by setting ALL its member features to xs at once
#           (interventional). Seeds pinned -> identical output for
#           identical inputs. Every output float passes through
#           finite_or_none where it is serialized. Strictly offline
#           and read-only: nothing here may change a score, a
#           percentile, a verdict, a route or a threshold, and no
#           scikit-learn private attribute is ever read (§9 criterion
#           7). Task 6 scope (2026-10-07, spec §6.2-§6.4): the CLI
#           layer over the engine — find_decisions (streams
#           decisions.jsonl[.gz] via nids.queue._open_stream, first
#           emission per key wins, early stop), nearest_normal (§6.3
#           description inside the top family, the NN nearest
#           training rows of the §6.0 reference set — descriptive,
#           never feeds attribution), faithfulness (§6.4 sanity check
#           ONLY — never changes a verdict, score, exit path or the
#           attribution), and explain_decision (the per-decision
#           report: recorded fused vs batch fx and their difference,
#           grouped phi ± CI per family, additivity, description,
#           faithfulness, optional per-detector views, the §6.2
#           "what the numbers mean" note). Same seeds + input ->
#           identical output; no timestamps, no unordered sets.
#           Task 7 (2026-10-07, spec §6.5): global_report — the
#           `explain --global` report over an ALREADY-RESOLVED run-dir
#           list (the CLI computes the corr-sim universe; this module
#           must not import the CLI): reservoir sampling (Algorithm R,
#           random.Random(SEED_GLOBAL), constant memory) over the
#           eligible stream (attack verdict, x_raw a 59-feature list;
#           per run the FIRST emission per key wins — spec A1), the
#           reservoir explained in STREAM order with explain_decision
#           plus the exact LiveExplainer multimodz top-1 (built once),
#           grouped per service (dst_ip:dst_port/proto, missing parts
#           '?') or reason, families pooled by pooled_families (mean
#           phi, se = sqrt(Σse²)/n — the same law the CLI incident
#           mode uses, now living here so both share ONE
#           implementation), top groups by count (ties by name).
#           Same seeds + input -> identical output. Imports limited to
#           stdlib/numpy/nids.
"""
import json
import math
import random
from pathlib import Path

import numpy as np

from .explain import (FAMILIES, LiveExplainer, XaiDataError, family_index,
                      finite_or_none, training_rows)
from .features import clip_scale
from .queue import _open_stream

# --- pinned constants (spec §6.2, §6.3, §6.5; owner-pinned seeds) -------

N_BG = 16               # background rows drawn per explanation
N_PERM = 256            # family permutations per explanation
SEED_BG = 1007          # background draw
SEED_PERM = 2007        # permutation draws
SEED_RAND_FAM = 3007    # faithfulness random-family draw (later task)
SEED_GLOBAL = 4007      # --global reservoir sampling (Task 7)
NN = 5                  # nearest training rows for the description
INC_MAX = 20            # incident mode: decisions explained
GLOBAL_SAMPLE = 200     # --global default sample size
GLOBAL_TOP_GROUPS = 15  # --global groups kept
CI_Z = 1.96             # normal-approximation 95% CI multiplier
ADDITIVITY_TOL = 1e-9   # |Σphi − (f(x) − baseline)| must stay below

_CORE_DETECTORS = ("lof", "gmm_5", "gmm_10", "gmm_50")


def fused_value_function(scorer):
    """The §6.2 attribution function: the D28 fused score of scaled
    rows.

    Takes SCALED rows (values in [0, 1], the space of
    explain.training_rows) and maps them back to raw
    (`mn + Xs * span`) for the batched `score_matrix` — the exact
    inverse of clip_scale, which score_matrix applies itself. Returns
    a float64 (n,) array. Never score_row, never a private attribute.
    """
    mn = np.asarray(scorer.mn, dtype=np.float64)
    span = np.asarray(scorer.span, dtype=np.float64)

    def f(Xs):
        X = np.asarray(Xs, dtype=np.float64)
        return np.asarray(
            scorer.score_matrix(mn + X * span)["fused"], dtype=np.float64)

    return f


def detector_value_function(scorer, name):
    """§6.2 `--per-detector` attribution function: ONE core detector's
    percentile of scaled rows (batched, as fused_value_function).

    `name` must be one of lof, gmm_5, gmm_10, gmm_50 — multimodz is
    the separate OR-gate alarm, never an attribution function
    (ValueError otherwise).
    """
    if name not in _CORE_DETECTORS:
        raise ValueError(
            "detector_value_function: unknown detector %r — expected "
            "one of %s" % (name, ", ".join(_CORE_DETECTORS)))
    mn = np.asarray(scorer.mn, dtype=np.float64)
    span = np.asarray(scorer.span, dtype=np.float64)

    def f(Xs):
        X = np.asarray(Xs, dtype=np.float64)
        return np.asarray(
            scorer.score_matrix(mn + X * span)["pcts"][name],
            dtype=np.float64)

    return f


def _eval_distinct(f, matrix, who):
    """Evaluate f ONCE over the DISTINCT rows of `matrix` and map the
    values back, so identical inputs always get identical outputs.

    Why (2026-10-08 review fix): the batched scorer is not row-position
    invariant — BLAS rounding moves identical rows' raw detector scores
    by ~1e-16 depending on their position in the batch, and an ECDF
    step boundary turns that into a ±1-step percentile flip. The full-
    coalition rows and xs are identical inputs; evaluated separately
    they could differ by ~1e-4 and break the exact telescoping
    (additivity) identity on a correct engine. Deduplicating also skips
    the n_perm*B duplicate full-coalition rows. Still exactly ONE f
    call; np.unique's sorted order makes it deterministic."""
    uniq, inverse = np.unique(matrix, axis=0, return_inverse=True)
    vals = np.asarray(f(uniq), dtype=np.float64).reshape(-1)
    if vals.size != uniq.shape[0]:
        raise XaiDataError(
            "%s: f returned %d value(s) for %d row(s)"
            % (who, vals.size, uniq.shape[0]))
    return vals[np.asarray(inverse).reshape(-1)]


def grouped_shapley(f, xs, background, groups, n_perm=N_PERM,
                    seed=SEED_PERM):
    """Grouped permutation Shapley with standard errors (§6.2).

    `f` maps an (n, d) SCALED matrix to (n,); `xs` is the explained
    scaled row; `background` the reference rows; `groups` a list of
    feature-index arrays that must partition range(d) exactly (a
    family "joins" by setting ALL its member features to xs at once).
    For each of `n_perm` permutations of the groups (drawn from one
    `default_rng(seed)`) and each background row, the chain of
    coalitions is evaluated; the per-sample contribution of a group is
    value-after-join minus value-before. ALL coalition rows, plus `xs`
    itself as the last row, are built first and evaluated in EXACTLY
    ONE `f` call.

    Returns {"phi": ndarray(G), "se": ndarray(G), "ci95": ndarray(G,2)
    = [phi - CI_Z*se, phi + CI_Z*se], "fx": float, "baseline": float,
    "additivity_error": float} — phi/se are means/standard errors over
    the n_perm * len(background) samples; baseline is the mean of f
    over the background rows (the first row of every permutation
    block, reused — no extra call); additivity_error =
    |Σphi − (fx − baseline)| (§6.2: below ADDITIVITY_TOL or exit 1).

    Refusals (never a guess): groups that do not partition
    range(len(xs)) exactly or a background that is not 2-D of the same
    width raise XaiDataError; n_perm < 1 raises ValueError.
    """
    xs = np.asarray(xs, dtype=np.float64)
    if xs.ndim != 1:
        raise XaiDataError(
            "grouped_shapley: check 'xs 1-D' failed — ndim=%d"
            % xs.ndim)
    d = int(xs.size)
    groups = [np.asarray(g, dtype=np.intp).reshape(-1) for g in groups]
    G = len(groups)
    all_idx = np.concatenate(groups) if G else np.empty(0, dtype=np.intp)
    if not np.array_equal(np.sort(all_idx), np.arange(d)):
        raise XaiDataError(
            "grouped_shapley: check 'groups partition the features' "
            "failed — groups must partition range(%d) exactly, got %s"
            % (d, sorted(all_idx.tolist())))
    background = np.asarray(background, dtype=np.float64)
    if background.ndim != 2:
        raise XaiDataError(
            "grouped_shapley: check 'background 2-D' failed — ndim=%d"
            % background.ndim)
    if background.shape[1] != d:
        raise XaiDataError(
            "grouped_shapley: check 'background width' failed — "
            "%d != len(xs)=%d" % (background.shape[1], d))
    if background.shape[0] < 1:
        raise XaiDataError(
            "grouped_shapley: check 'background rows' failed — empty "
            "background")
    if n_perm < 1:
        raise ValueError(
            "grouped_shapley: n_perm must be >= 1, got %r" % (n_perm,))

    B = int(background.shape[0])
    rng = np.random.default_rng(seed)
    perms = np.empty((n_perm, G), dtype=np.intp)
    for i in range(n_perm):
        perms[i] = rng.permutation(G)

    # Coalition rows, fully vectorised: row (i, j, k) is background row
    # j with exactly the groups perms[i, :k] joined (their features set
    # to xs). k = 0 is the untouched background row (the baseline row
    # of the block); k = G is the full coalition (== xs elementwise).
    rows_i = np.arange(n_perm)
    group_of = np.empty(d, dtype=np.intp)
    for g, idx in enumerate(groups):
        group_of[idx] = g
    joined = np.zeros((n_perm, G + 1, G), dtype=bool)
    for k in range(1, G + 1):
        joined[:, k, :] = joined[:, k - 1, :]
        joined[rows_i, k, perms[:, k - 1]] = True
    from_xs = joined[:, :, group_of]          # (n_perm, G+1, d) mask
    coalition = np.where(from_xs[:, None, :, :], xs,
                         background[None, :, None, :])
    matrix = np.empty((n_perm * B * (G + 1) + 1, d), dtype=np.float64)
    matrix[:-1] = coalition.reshape(-1, d)
    matrix[-1] = xs                           # xs itself, LAST row

    vals = _eval_distinct(f, matrix, "grouped_shapley")

    block = vals[:-1].reshape(n_perm, B, G + 1)
    fx = float(vals[-1])
    baseline = float(block[:, :, 0].mean())   # f over the background rows
    contrib = block[:, :, 1:] - block[:, :, :-1]      # (n_perm, B, G)
    # Reorder the permutation axis to group index: the contribution of
    # group g in permutation i sits at position pos[i, g].
    pos = np.empty((n_perm, G), dtype=np.intp)
    pos[rows_i[:, None], perms] = np.arange(G)
    per_group = np.take_along_axis(contrib, pos[:, None, :], axis=2)
    samples = per_group.reshape(n_perm * B, G)
    n_samples = n_perm * B
    phi = samples.mean(axis=0)
    if n_samples == 1:
        se = np.zeros(G, dtype=np.float64)
    else:
        se = samples.std(axis=0, ddof=1) / np.sqrt(n_samples)
    ci95 = np.column_stack((phi - CI_Z * se, phi + CI_Z * se))
    return {
        "phi": phi,
        "se": se,
        "ci95": ci95,
        "fx": fx,
        "baseline": baseline,
        "additivity_error": float(abs(float(phi.sum()) - (fx - baseline))),
    }


def pick_background(rows, n=N_BG, seed=SEED_BG):
    """§6.2 background: n reference rows drawn WITHOUT replacement from
    the §6.0 adapter rows with the pinned seed.

    XaiDataError when fewer than n rows exist (never a silent
    smaller draw).
    """
    rows = np.asarray(rows)
    if rows.ndim != 2:
        raise XaiDataError(
            "pick_background: check 'rows 2-D' failed — ndim=%d"
            % rows.ndim)
    if rows.shape[0] < n:
        raise XaiDataError(
            "pick_background: check 'enough rows' failed — %d rows < "
            "n=%d" % (rows.shape[0], n))
    idx = np.random.default_rng(seed).choice(rows.shape[0], n,
                                             replace=False)
    return rows[idx]


def order_unresolved(phi, ci95, names):
    """§6.2 order marking: families sorted by phi descending (ties by
    name ascending); each item lists the ADJACENT neighbours (previous
    / next in that order) whose CI overlaps its own — overlap =
    lo1 <= hi2 and lo2 <= hi1. This states only that the sampling
    cannot resolve the ORDER at 95%%, not that the contributions are
    equal. Every emitted float passes through finite_or_none (§9
    review focus 1)."""
    items = sorted(
        ((float(phi[i]), str(names[i]),
          float(ci95[i][0]), float(ci95[i][1]))
         for i in range(len(names))),
        key=lambda t: (-t[0], t[1]))
    out = []
    for k, (p, name, lo, hi) in enumerate(items):
        with_ = []
        if k > 0:
            prev = items[k - 1]
            if lo <= prev[3] and prev[2] <= hi:
                with_.append(prev[1])
        if k + 1 < len(items):
            nxt = items[k + 1]
            if lo <= nxt[3] and nxt[2] <= hi:
                with_.append(nxt[1])
        out.append({
            "family": name,
            "phi": finite_or_none(p),
            "ci95": [finite_or_none(lo), finite_or_none(hi)],
            "order_unresolved_with": with_,
        })
    return out


# --- Task 6 (spec §6.2-§6.4): the CLI layer over the engine -------------

# §6.2 header sentence — "what the numbers mean", printed first in every
# text output and carried as "note" in every JSON output.
NOTE = (
    "Each family value phi is that family's Shapley share of ONE pinned "
    "attribution function — the change in that function's output from "
    "its baseline to this flow. It describes how the frozen model's "
    "score responds to the flow's features; it does not prove the true "
    "cause of an attack, and it says nothing about features the model "
    "never sees.")


def find_decisions(run_dir, keys):
    """The recorded decisions for `keys` from ONE run's decisions.jsonl
    (.gz transparent, via nids.queue._open_stream — the same reader the
    queue uses).

    Streams the file line by line (constant memory): unparsable lines
    are skipped, the FIRST emission per key wins (older runs contain
    duplicate emissions, spec A1 — the same dedup law as the sims), and
    the scan stops early once every key is found. Returns
    {key: record} in the given key order (keys may be missing when the
    run never emitted them). Neither file form -> XaiDataError (the
    CLI refuses, never guesses).
    """
    want = list(dict.fromkeys(keys))          # dedupe, keep order
    missing = set(want)
    found = {}
    fh = _open_stream(Path(run_dir) / "decisions.jsonl")
    if fh is None:
        raise XaiDataError(
            "find_decisions: no decisions.jsonl(.gz) in run dir: %s"
            % run_dir)
    with fh:
        for line in fh:
            if not missing:
                break                          # every key found: stop early
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            k = rec.get("key")
            if k in missing:                   # first emission wins (A1)
                missing.discard(k)
                found[k] = rec
    return {k: found[k] for k in want if k in found}


def _nearest_row_index(rows, xs):
    """Index of the row of `rows` nearest to xs (Euclidean, scaled
    space); ties by row index (stable sort)."""
    d = np.sqrt(((rows - xs) ** 2).sum(axis=1))
    return int(np.argsort(d, kind="stable")[0])


def nearest_normal(xs, rows, scorer, family_idx, nn=NN, x_raw=None):
    """§6.3 description inside one family — DESCRIPTIVE, never
    attribution (it never feeds grouped_shapley or the value
    functions).

    The `nn` nearest rows of the §6.0 reference set `rows` (Euclidean,
    scaled space, ties by row index); per feature of the given family
    (index array into the feature contract): value = the flow's
    RECORDED raw value x_raw[j] when x_raw is given (review fix
    2026-10-08: mn + scaled*span would show an out-of-range feature as
    its clipped training bound), else mn + scaled*span; normal_nn = the raw value of the
    per-feature MEDIAN of those rows. Sorted by |xs − nn_median|
    (scaled) descending, ties by feature index. Every number passes
    finite_or_none (§9 review focus 1)."""
    xs = np.asarray(xs, dtype=np.float64)
    rows = np.asarray(rows, dtype=np.float64)
    order = np.argsort(((rows - xs) ** 2).sum(axis=1), kind="stable")
    near = rows[order[:nn]]
    med = np.median(near, axis=0)
    mn = np.asarray(scorer.mn, dtype=np.float64)
    span = np.asarray(scorer.span, dtype=np.float64)
    feats = list(scorer.features)
    idx = [int(j) for j in np.asarray(family_idx, dtype=np.intp).reshape(-1)]
    idx.sort(key=lambda j: (-abs(float(xs[j] - med[j])), j))
    raw = (np.asarray(x_raw, dtype=np.float64) if x_raw is not None
           else mn + xs * span)
    return [{"feature": feats[j],
             "value": finite_or_none(raw[j]),
             "normal_nn": finite_or_none(mn[j] + med[j] * span[j])}
            for j in idx]


def faithfulness(f, xs, rows, phi, groups, seed=SEED_RAND_FAM):
    """§6.4 deletion faithfulness — a SANITY CHECK only.

    The top-2 groups by phi are replaced with the single nearest
    training row's values (nearest_normal row, same metric) -> drop_top
    = f(xs) − f(x_top); 2 groups drawn with default_rng(seed).choice
    among the remaining ones -> drop_rand likewise. The two modified
    rows and xs are evaluated in ONE f call. faithful = drop_top >
    drop_rand; the flag never changes a verdict, a score, an exit code
    or the attribution — the CLI only banners it in the text output."""
    xs = np.asarray(xs, dtype=np.float64)
    rows = np.asarray(rows, dtype=np.float64)
    G = len(groups)
    if G < 4:
        raise ValueError(
            "faithfulness: need >= 4 groups (top-2 vs 2 random others),"
            " got %d" % G)
    nearest = rows[_nearest_row_index(rows, xs)]
    order = np.argsort(-np.asarray(phi, dtype=np.float64), kind="stable")
    top2 = [int(order[0]), int(order[1])]
    remaining = np.asarray([g for g in range(G) if g not in top2],
                           dtype=np.intp)
    rand2 = [int(g) for g in np.random.default_rng(seed).choice(
        remaining, 2, replace=False)]

    def _swap(row, gs):
        out = row.copy()
        for g in gs:
            idx = np.asarray(groups[g], dtype=np.intp)
            out[idx] = nearest[idx]
        return out

    matrix = np.stack([_swap(xs, top2), _swap(xs, rand2), xs])
    vals = _eval_distinct(f, matrix, "faithfulness")
    fx = float(vals[2])
    drop_top = fx - float(vals[0])
    drop_rand = fx - float(vals[1])
    return {"drop_top": finite_or_none(drop_top),
            "drop_rand": finite_or_none(drop_rand),
            # raw-float comparison: NaN never reads as faithful
            "faithful": bool(drop_top > drop_rand)}


def explain_decision(scorer, rec, per_detector=False, n_perm=None):
    """The §6.2 explanation of ONE recorded decision (a CONSUMER of the
    engine — no attribution math here).

    `rec` is the recorded decision line; its "x_raw" (the
    --record-features payload) is clipped to the scaled space, the §6.0
    adapter rows are the reference set, and the pinned 7 families the
    players. grouped_shapley runs over fused_value_function; with
    per_detector=True each core detector's percentile gets its own run
    (detector_value_function). Returns the plan's dict: the RECORDED
    live "fused", the batch attribution value "fx" and their difference
    (spec §6.2 batch-vs-live note), "baseline", per-family
    order_unresolved(phi, ci95), "additivity_error", the
    top_family_description (§6.3, with "top_family"), the faithfulness
    sanity check (§6.4), the optional "per_detector" views, and the
    §6.2 "note" header sentence. n_perm=None uses the pinned N_PERM
    (read at call time); identical inputs + pinned seeds -> an
    identical dict (no timestamps, no unordered sets)."""
    x_raw = np.asarray(rec["x_raw"], dtype=np.float64)
    xs = clip_scale(x_raw, scorer.mn, scorer.span)
    rows = training_rows(scorer)
    bg = pick_background(rows)
    groups = list(family_index(list(scorer.features)).values())
    names = list(FAMILIES)
    perm = N_PERM if n_perm is None else int(n_perm)

    f = fused_value_function(scorer)
    res = grouped_shapley(f, xs, bg, groups, n_perm=perm)
    fused = finite_or_none(rec.get("fused"))     # the RECORDED value
    fx = finite_or_none(res["fx"])               # the batch attribution value
    if fx is None or fused is None:
        fx_minus = None
    else:
        fx_minus = finite_or_none(fx - fused)

    top = int(np.argmax(res["phi"]))
    out = {
        "key": rec.get("key"),
        "fused": fused,
        "fx": fx,
        "fx_minus_recorded": fx_minus,
        "attribution_function": "d28_fused",
        "unit": "fused-score points",
        "baseline": finite_or_none(res["baseline"]),
        "families": order_unresolved(res["phi"], res["ci95"], names),
        "additivity_error": finite_or_none(res["additivity_error"]),
        "top_family_description": {
            "top_family": names[top],
            "features": nearest_normal(xs, rows, scorer, groups[top],
                                       x_raw=x_raw),
        },
        "faithfulness": faithfulness(f, xs, rows, res["phi"], groups),
    }
    if per_detector:
        per = {}
        for name in _CORE_DETECTORS:
            r = grouped_shapley(detector_value_function(scorer, name),
                                xs, bg, groups, n_perm=perm)
            per[name] = order_unresolved(r["phi"], r["ci95"], names)
        out["per_detector"] = per
    out["note"] = NOTE
    return out


# --- Task 7 (spec §6.5): the `explain --global` report -------------------

def pooled_families(fam_lists):
    """Pooled per-family aggregation over per-decision order_unresolved
    lists — the ONE shared law of incident mode and the --global
    report (spec §6.5): phi = mean, se = sqrt(Σse_i²)/n over the
    per-decision samples (independent), ci95 = phi ± CI_Z·se, then
    order_unresolved. A family with a null (non-finite) input in ANY
    decision aggregates to nulls sorted last — never raises, never
    invents a number. (Moved here from the CLI in Task 7 so nids.xai
    needs no import of nids.cli; the CLI delegates to this.)"""
    names = list(FAMILIES)
    n = len(fam_lists)
    phi = []
    se = []
    ok = []
    for nm in names:
        ps, ss, good = [], [], True
        for fams in fam_lists:
            item = next((it for it in fams if it["family"] == nm), None)
            p = (item or {}).get("phi")
            lo, hi = (item or {}).get("ci95", (None, None))
            if p is None or lo is None or hi is None:
                good = False
                break
            ps.append(p)
            ss.append(((hi - lo) / (2.0 * CI_Z)) ** 2)
        if good:
            phi.append(sum(ps) / len(ps))
            se.append(math.sqrt(sum(ss)) / n)
            ok.append(True)
        else:
            phi.append(None)
            se.append(None)
            ok.append(False)
    idx = [i for i in range(len(names)) if ok[i]]
    agg = order_unresolved([phi[i] for i in idx],
                           [[phi[i] - CI_Z * se[i], phi[i] + CI_Z * se[i]]
                            for i in idx],
                           [names[i] for i in idx]) if idx else []
    agg.extend({"family": nm, "phi": None, "ci95": [None, None],
                "order_unresolved_with": []}
               for nm in sorted(names[i] for i in range(len(names))
                                if not ok[i]))
    return agg


def _global_group_key(rec, by):
    """§6.5 group key: `service` = dst_ip:dst_port/proto (missing
    parts '?'), `reason` = the decision's reason ('?' when absent).
    `by` is validated by global_report."""
    if by == "service":
        attrs = rec.get("attrs") or {}
        return "%s:%s/%s" % (attrs.get("dst_ip") or "?",
                             attrs.get("dst_port") or "?",
                             attrs.get("protocol") or "?")
    return rec.get("reason") or "?"


def global_report(scorer, run_dirs, sample=GLOBAL_SAMPLE, by="service",
                  seed=SEED_GLOBAL, n_perm=None):
    """The §6.5 `explain --global` report over a run universe.

    `run_dirs` is the ALREADY-RESOLVED list of run directories (the
    CLI computes the corr-sim universe with its own helper — this
    module must not import the CLI); runs are streamed in the given
    order via nids.queue._open_stream (the .gz-archived form is read
    transparently).

    Eligible = decision lines with verdict "attack" whose "x_raw" is a
    list of the contract length (59); per run the FIRST emission per
    key wins (spec A1, the same dedup law as the sims); attack lines
    with a missing/None/wrong-length x_raw are counted in
    "skipped_bad_x_raw" and never eligible. A reservoir sample of
    `sample` eligible decisions is kept with Algorithm R
    (`random.Random(seed)`, one draw per eligible item once the
    reservoir is full — constant memory, only the sample is held),
    then explained in STREAM order (kept items sorted by their stream
    index) so the output is deterministic: explain_decision for the
    grouped Shapley families and the exact LiveExplainer multimodz
    top-1 feature (built once), one score_row per sampled decision.

    Per group (service = dst_ip:dst_port/proto with missing parts '?',
    or reason): count, pooled families (pooled_families — mean phi,
    se = sqrt(Σse²)/n), the multimodz top-1 tally (≤ 5 [feature,
    count] pairs, most common first, ties by name) and the group's
    faithful fraction. The top GLOBAL_TOP_GROUPS groups by count
    (ties by group name) are kept. Output floats pass through
    finite_or_none; no timestamps, no unordered iteration in the
    output. Same seeds + input -> an identical dict.

    `by` outside {service, reason} and `sample` < 1 raise ValueError
    (the CLI refuses both before any work)."""
    if by not in ("service", "reason"):
        raise ValueError(
            "global_report: unknown by %r — expected 'service' or "
            "'reason'" % (by,))
    if sample < 1:
        raise ValueError(
            "global_report: sample must be >= 1, got %r" % (sample,))
    expected_len = sum(len(m) for m in FAMILIES.values())

    # Reservoir sampling (Algorithm R) over the eligible stream.
    rng = random.Random(seed)
    reservoir = []                    # [(stream_index, rec)]
    eligible = 0
    skipped_bad = 0
    for run_dir in run_dirs:
        fh = _open_stream(Path(run_dir) / "decisions.jsonl")
        if fh is None:
            continue                  # universe law keeps this away
        with fh:
            seen = set()              # per-run dedupe (A1: first wins)
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                if rec.get("verdict") != "attack":
                    continue
                k = rec.get("key")
                if k in seen:
                    continue
                seen.add(k)
                x = rec.get("x_raw")
                if not isinstance(x, list) or len(x) != expected_len:
                    skipped_bad += 1
                    continue
                eligible += 1
                if len(reservoir) < sample:
                    reservoir.append((eligible - 1, rec))
                else:
                    j = rng.randrange(eligible)
                    if j < sample:
                        reservoir[j] = (eligible - 1, rec)
    reservoir.sort(key=lambda t: t[0])          # stream order

    # Explain the reservoir: grouped Shapley + exact multimodz top-1.
    live = LiveExplainer(scorer)
    stats = {}                        # group -> accumulators (first-seen)
    n_sampled = 0
    faithful_n = 0
    errs = []
    for _, rec in reservoir:
        er = explain_decision(scorer, rec, n_perm=n_perm)
        x = rec["x_raw"]
        top1 = live.explain(
            x, scorer.score_row(x))["multimodz"]["top"][0]["feature"]
        name = _global_group_key(rec, by)
        st = stats.get(name)
        if st is None:
            st = stats[name] = {"count": 0, "fams": [], "mm": {},
                                "faith": 0}
        st["count"] += 1
        st["fams"].append(er["families"])
        st["mm"][top1] = st["mm"].get(top1, 0) + 1
        if er["faithfulness"]["faithful"]:
            st["faith"] += 1
            faithful_n += 1
        errs.append(er["additivity_error"])
        n_sampled += 1

    groups = []
    for name in sorted(stats, key=lambda nm:
                       (-stats[nm]["count"], nm))[:GLOBAL_TOP_GROUPS]:
        st = stats[name]
        mm = sorted(st["mm"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        groups.append({
            "group": name,
            "count": st["count"],
            "families": pooled_families(st["fams"]),
            "multimodz_top1": [[f, c] for f, c in mm],
            "faithful_fraction": finite_or_none(st["faith"] / st["count"]),
        })
    additivity_max = None
    if errs and all(e is not None for e in errs):
        additivity_max = finite_or_none(max(errs))
    return {
        "by": by,
        "sampled": n_sampled,
        "eligible": eligible,
        "skipped_bad_x_raw": skipped_bad,
        "faithful_fraction": (finite_or_none(faithful_n / n_sampled)
                              if n_sampled else None),
        "additivity_max": additivity_max,
        "groups": groups,
        "note": NOTE,
    }
