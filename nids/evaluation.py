"""V1.9 evaluation — offline aggregation evaluation on D27 (S1-S3).

Provenance
# origin:   new — V1.9 audit tooling (no research equivalent)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. Scores a replay run's incidents against the
#           machine key-truth of the v19-injection-benchmark windows.
#           Pure functions plus one orchestration entry (fresh replay
#           per scenario, no cache). Never mutates detection, the
#           aggregator, or any frozen artifact. Metric definitions and
#           null rules are pinned in the spec (§7); the spec's example
#           numbers are illustrative only.
#           Spec: docs/superpowers/specs/2026-09-19-aggregation-evaluation-design.md
"""
import hashlib
import json
import statistics
from pathlib import Path

from .aggregation import group_key_for, parse_ts

DEFAULT_TOL_S = 0.05   # same tolerance as the D27 injection benchmark


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha(path, expected):
    """Recompute a fixture sha; False on any mismatch or absence."""
    p = Path(path)
    if not p.is_file():
        return False
    return sha256_of(p) == expected


def get_bidirectional_key(decision):
    """Both orientations of the decision 5-tuple, in the benchmark's
    window-key format 'src:port-dst:port-proto'."""
    a = decision.get("attrs") or {}
    fwd = "{}:{}-{}:{}-{}".format(a.get("src_ip"), a.get("src_port"),
                                  a.get("dst_ip"), a.get("dst_port"),
                                  a.get("protocol"))
    rev = "{}:{}-{}:{}-{}".format(a.get("dst_ip"), a.get("dst_port"),
                                  a.get("src_ip"), a.get("src_port"),
                                  a.get("protocol"))
    return fwd, rev


def load_windows(scenario):
    """scenario.json -> window dicts; ids 'W<i>:<class>' by index (the
    benchmark carries no explicit window ids)."""
    out = []
    for i, w in enumerate(scenario.get("shifted_windows", []), start=1):
        out.append({
            "id": "W{}:{}".format(i, w.get("class", "Unknown")),
            "start": float(w["start"]),
            "end": float(w["end"]),
            "keys": set(w.get("keys") or []),
        })
    return out


def is_decision_in_window(decision, window, tol=DEFAULT_TOL_S):
    """Key membership (either orientation) AND event-time overlap in
    [start - tol, end + tol]."""
    ts = parse_ts(decision.get("ts"))
    if ts is None:
        return False
    if not (window["start"] - tol <= ts <= window["end"] + tol):
        return False
    fwd, rev = get_bidirectional_key(decision)
    return fwd in window["keys"] or rev in window["keys"]


def is_decision_in_incident(decision, incident):
    """IFF same grouping law (aggregator's group_key) AND the decision
    ts lies within the incident's inclusive [first_seen, last_seen]."""
    ts = parse_ts(decision.get("ts"))
    if ts is None:
        return False
    if group_key_for(decision) != incident.get("group_key"):
        return False
    return incident["first_seen"] <= ts <= incident["last_seen"]


def find_incident_for(decision, incidents):
    for inc in incidents:
        if is_decision_in_incident(decision, inc):
            return inc
    return None


def _safe_div(num, den):
    return None if not den else num / den


def _r(x):
    return None if x is None else round(x, 6)


def calculate_metrics(decisions, incidents, windows, tol=DEFAULT_TOL_S,
                      run_report=None):
    """Pure scoring of one run against ground-truth windows. All
    definitions/null rules per spec §7; spec example numbers are
    illustrative only and never asserted."""
    attacks = [d for d in decisions if d.get("verdict") == "attack"]

    rows = []   # (decision, window_ids, incident_id-or-None)
    for d in attacks:
        wids = [w["id"] for w in windows
                if is_decision_in_window(d, w, tol)]
        inc = find_incident_for(d, incidents)
        rows.append((d, wids, inc["incident_id"] if inc else None))

    per_window = []
    for w in windows:
        hit = [(d, wids, iid) for d, wids, iid in rows if w["id"] in wids]
        tss = [parse_ts(d["ts"]) for d, _, _ in hit]
        iids = sorted({iid for _, _, iid in hit if iid})
        ttfa = (min(tss) - w["start"]) if tss else None
        per_window.append({
            "id": w["id"], "start": w["start"], "end": w["end"],
            "n_decisions": len(hit),
            "n_incidents": len(iids),
            "detected": bool(iids),
            "time_to_first_alert_s": _r(ttfa),   # RAW delta; never clamped
            "incident_ids": iids,
        })

    inc_windows = {inc["incident_id"]: set() for inc in incidents}
    for d, wids, iid in rows:
        if iid is not None and wids:
            inc_windows[iid].update(wids)
    matched_ids = sorted(iid for iid, ws in inc_windows.items() if ws)
    false_ids = sorted(iid for iid, ws in inc_windows.items() if len(ws) > 1)

    incidents_total = len(incidents)
    matched_incidents = len(matched_ids)
    windows_total = len(windows)
    n_attack = len(attacks)

    recall_decisions = _safe_div(
        sum(1 for w in per_window if w["n_decisions"] > 0), windows_total)
    recall_incidents = _safe_div(
        sum(1 for w in per_window if w["detected"]), windows_total)
    preservation = (None if not recall_decisions
                    else recall_incidents / recall_decisions)
    precision = _safe_div(matched_incidents, incidents_total)
    if precision is None or recall_incidents is None \
            or (precision + recall_incidents) == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall_incidents / (precision + recall_incidents)

    ttfas = [w["time_to_first_alert_s"] for w in per_window
             if w["time_to_first_alert_s"] is not None]
    false_detail = []
    for iid in false_ids:
        cnt = sum(1 for d, wids, x in rows if x == iid and wids)
        false_detail.append({
            "incident_id": iid,
            "window_ids": sorted(inc_windows[iid]),
            "decision_count": cnt,
        })
    false_detail.sort(key=lambda e: e["incident_id"])

    return {
        "windows_total": windows_total,
        "incidents_total": incidents_total,          # incl. unmatched
        "attack_verdict_decisions_total": n_attack,
        "recall_decisions": _r(recall_decisions),
        "recall_incidents": _r(recall_incidents),
        "recall_preservation": _r(preservation),
        "incident_precision": _r(precision),
        "incident_f1": _r(f1),
        "reduction_ratio": _r(None if not n_attack
                              else 1 - incidents_total / n_attack),
        "false_aggregation_count": len(false_ids),
        "false_aggregation_rate": _r(_safe_div(len(false_ids),
                                               matched_incidents)),
        "unmatched_incidents_count": incidents_total - matched_incidents,
        "matched_incidents": matched_incidents,
        "missed_windows": [w["id"] for w in per_window if not w["detected"]],
        "avg_time_to_first_alert_s": (_r(statistics.fmean(ttfas))
                                      if ttfas else None),
        "per_window": per_window,
        "false_aggregation_detail": false_detail,
    }
