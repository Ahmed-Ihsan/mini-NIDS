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
#           V1.9 Step 3: additive correlation section — the one
#           event<->window join law (decision keys, bidirectional),
#           sweep/tag metrics, pinned Step 2 regression baselines
#           (drift fails the run loudly). Missing correlation.jsonl =>
#           null section + note (backward compatible).
#           Spec: docs/superpowers/specs/2026-09-19-temporal-correlation-design.md
"""
import hashlib
import json
import statistics
from pathlib import Path

from .aggregation import group_key_for, parse_ts

DEFAULT_TOL_S = 0.05   # same tolerance as the D27 injection benchmark
SECOND_FLOOR_S = 1.0   # decision keys carry 1 s granularity (amendment)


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


def event_keys_bidirectional(event):
    """Both orientations of every event decision_key in the benchmark
    window-key format 'src:port-dst:port-proto' (Step 2 key law). Flow
    keys are the canonical SORTED 5-tuple + '|ts' (nids.runtime.flow_key
    via nids.alerts.canon, protocol as number), so the pair order is
    already normalized: emit the key as-is and reversed."""
    out = []
    for k in event.get("decision_keys") or []:
        p = str(k).rsplit("|", 1)[0].split("|")
        if len(p) != 5:
            continue
        out.append("{}:{}-{}:{}-{}".format(p[0], p[1], p[2], p[3], p[4]))
        out.append("{}:{}-{}:{}-{}".format(p[2], p[3], p[0], p[1], p[4]))
    return out


def event_triples(event):
    """Stable (src_ip, dst_ip, proto) triple of every well-formed event
    decision key, both orientations. The ephemeral source port is
    non-deterministic across replays (re-derived per run), so the
    triple is the replay-invariant part of the tuple."""
    out = []
    for k in event.get("decision_keys") or []:
        p = str(k).rsplit("|", 1)[0].split("|")
        if len(p) != 5:
            continue
        out.append((p[0], p[2], p[4]))
        out.append((p[2], p[0], p[4]))
    return out


def _window_triples(window):
    """Stable (src_ip, dst_ip, proto) triples of a window's pinned
    keys ('src:port-dst:port-proto'); malformed keys are skipped."""
    out = set()
    for k in window.get("keys") or ():
        parts = str(k).split("-")
        if len(parts) != 3:
            continue
        left, right, proto = parts
        # IP is everything before the LAST colon (port) — rsplit keeps
        # IPv6 addresses whole and never raises on an unexpected colon
        # count, so a malformed key is skipped (below) rather than
        # crashing the whole evaluation.
        ls = left.rsplit(":", 1)[0] if ":" in left else None
        rs = right.rsplit(":", 1)[0] if ":" in right else None
        if ls and rs:
            out.add((ls, rs, proto))
            out.add((rs, ls, proto))
    return out


def event_matches_window(event, window, tol=DEFAULT_TOL_S,
                         etriples=None, wtriples=None):
    """The ONE event<->window join law (correlation spec section 9, as
    amended 2026-09-24): the event span overlaps the window at SECOND
    resolution — the event span is floored to whole seconds by the
    decision-key timestamp contract, so its true extent reaches
    last_ts + 1 s (a millisecond comparison silently dropped every
    sub-second-offset window; measured sweep_recall 0.0 with 2/2
    events fired, evaluation_report.json S1) — AND some decision key
    of the event matches a window key: exact bidirectional key first,
    else the stable (src_ip, dst_ip, proto) triple (replayed sweeps
    re-randomize ephemeral source ports, so exact keys cannot
    intersect the pinned window keys)."""
    if event.get("first_ts") is None or event.get("last_ts") is None:
        return False
    if not (window["end"] + tol >= event["first_ts"]
            and event["last_ts"] + SECOND_FLOOR_S
            >= window["start"] - tol):
        return False
    wkeys = window["keys"]
    if any(k in wkeys for k in event_keys_bidirectional(event)):
        return True
    # etriples/wtriples let a nested events x windows loop precompute
    # each side's triple set once instead of O(E*W) times (default None
    # = compute here, so every other caller is unchanged).
    et = etriples if etriples is not None else set(event_triples(event))
    if not et:
        return False
    wt = wtriples if wtriples is not None else _window_triples(window)
    return bool(et & wt)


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
        "matched_incident_ids": matched_ids,   # Step 3: id list for the
                                               # correlation tagged split
        "missed_windows": [w["id"] for w in per_window if not w["detected"]],
        "avg_time_to_first_alert_s": (_r(statistics.fmean(ttfas))
                                      if ttfas else None),
        "per_window": per_window,
        "false_aggregation_detail": false_detail,
    }


def calculate_correlation_metrics(events, incidents, windows,
                                  matched_incident_ids,
                                  tol=DEFAULT_TOL_S):
    """Correlation section metrics (correlation spec section 9),
    additive to the Step 2 schema. Sweep-class windows are PortScan
    only — WebScan is deliberately excluded (single-port rate scan
    already covered at decision level; counting it would demand a
    volumetric detector this channel refuses to be)."""
    sweep = [e for e in events if e.get("type") == "sweep_event"]
    sweep_windows = [w for w in windows
                     if w["id"].split(":", 1)[-1] == "PortScan"]
    # precompute each side's triple set once — the two nested loops below
    # would otherwise rebuild them O(E*W) times
    etr = {id(e): set(event_triples(e)) for e in sweep}
    wtr = {id(w): _window_triples(w) for w in sweep_windows}
    class_hits = [e for e in sweep
                  if any(event_matches_window(e, w, tol,
                                              etriples=etr[id(e)],
                                              wtriples=wtr[id(w)])
                         for w in sweep_windows)]
    recall_hits = sum(1 for w in sweep_windows
                      if any(event_matches_window(e, w, tol,
                                                  etriples=etr[id(e)],
                                                  wtriples=wtr[id(w)])
                             for e in sweep))
    tagged = [i for i in incidents
              if (i.get("correlation") or {}).get("background_suspect")]
    mid = set(matched_incident_ids)
    tagged_matched = sum(1 for i in tagged if i["incident_id"] in mid)
    return {
        "sweep_class_windows": len(sweep_windows),
        "sweep_events": len(sweep),
        "sweep_recall": _r(_safe_div(recall_hits, len(sweep_windows))),
        "sweep_event_precision": _r(_safe_div(len(class_hits),
                                              len(sweep))),
        "tagged_incidents": len(tagged),
        "tagged_matched": tagged_matched,
        "tagged_unmatched": len(tagged) - tagged_matched,
        "tag_precision": _r(_safe_div(len(tagged) - tagged_matched,
                                      len(tagged))),
    }


# Step 2 scalar metric names; every one must stay present and equal its
# pinned Step 2 value on the sha-pinned fixtures (zero-regression law).
STEP2_SCALARS = (
    "windows_total", "incidents_total", "attack_verdict_decisions_total",
    "recall_decisions", "recall_incidents", "recall_preservation",
    "incident_precision", "incident_f1", "reduction_ratio",
    "false_aggregation_count", "false_aggregation_rate",
    "unmatched_incidents_count", "matched_incidents",
    "avg_time_to_first_alert_s",
)


def check_regression(metrics, baselines):
    """Every Step 2 scalar must be present and equal its pinned Step 2
    value (correlation spec section 9 regression law). Returns the drift
    dict — empty is clean; any entry fails the run loudly."""
    drift = {}
    for k in STEP2_SCALARS:
        got = metrics.get(k, "<absent>")
        if got != baselines.get(k):
            drift[k] = {"pinned": baselines.get(k), "got": got}
    return drift


# Step 2 scalar baselines, read from out/eval/evaluation_report.json
# (Step 2 run on the sha-pinned fixtures, recorded 2026-09-19). Drift
# aborts the scenario loudly; never re-pinned silently (parity-gate
# philosophy, same as PINNED_FIXTURES above).
PINNED_STEP2_BASELINES = {
    "S1": {
        "windows_total": 12,
        "incidents_total": 6637,
        "attack_verdict_decisions_total": 13887,
        "recall_decisions": 0.75,
        "recall_incidents": 0.75,
        "recall_preservation": 1.0,
        "incident_precision": 0.002109,
        "incident_f1": 0.004207,
        "reduction_ratio": 0.522071,
        "false_aggregation_count": 0,
        "false_aggregation_rate": 0.0,
        "unmatched_incidents_count": 6623,
        "matched_incidents": 14,
        "avg_time_to_first_alert_s": 1.006663,
    },
    "S2": {
        "windows_total": 4,
        "incidents_total": 50,
        "attack_verdict_decisions_total": 261,
        "recall_decisions": 1.0,
        "recall_incidents": 1.0,
        "recall_preservation": 1.0,
        "incident_precision": 0.08,
        "incident_f1": 0.148148,
        "reduction_ratio": 0.808429,
        "false_aggregation_count": 0,
        "false_aggregation_rate": 0.0,
        "unmatched_incidents_count": 46,
        "matched_incidents": 4,
        "avg_time_to_first_alert_s": 1.927571,
    },
    "S3": {
        "windows_total": 1,
        "incidents_total": 46,
        "attack_verdict_decisions_total": 57,
        "recall_decisions": 1.0,
        "recall_incidents": 1.0,
        "recall_preservation": 1.0,
        "incident_precision": 0.021739,
        "incident_f1": 0.042553,
        "reduction_ratio": 0.192982,
        "false_aggregation_count": 0,
        "false_aggregation_rate": 0.0,
        "unmatched_incidents_count": 45,
        "matched_incidents": 1,
        "avg_time_to_first_alert_s": 4.719538,
    },
}


# Pinned read-only research evidence (v19-injection-benchmark/out),
# recorded 2026-09-19; drift aborts the scenario loudly (never re-pinned
# silently — parity-gate philosophy).
PINNED_FIXTURES = {
    "S1": {
        "mixed_pcap_sha256":
            "5e4e8d37a377e84453085cc70f5ad4d93684592fc06088a7eb6e2a5535be36b6",
        "scenario_json_sha256":
            "170b7fb1a0ea325f01120ef786c7f636e933d0e040475bece99c350a4b3df092",
    },
    "S2": {
        "mixed_pcap_sha256":
            "c294630ae9da0c162aa92f5e158b0ece8b1cb50e403b3e86a7ee69c4be7651e0",
        "scenario_json_sha256":
            "154e61488fd1a753e02a71616e5580db9ddb477f7d0adfddd0f488f15d8e1541",
    },
    "S3": {
        "mixed_pcap_sha256":
            "0c1e7c66548b4323c2e3ca4f5653afd92e8790ee62d096718d7973ad8fe64ca4",
        "scenario_json_sha256":
            "41e11d8e14daa399d8c722a8a0a155ec8284ca70ec2967b36cd96b81f3773d13",
    },
}

EVALUATION_NOTES = [
    "degraded teacher (replay has no teacher): every flow escalated; "
    "verdicts remain gated by fusion_pred",
    "S4 excluded (failed gate, research-only)",
    "spec example values are illustrative, never expected results",
]


def verify_scenario_fixtures(fixtures_root, scenario):
    """Both pinned SHAs, before ANY run directory is created."""
    sdir = Path(fixtures_root) / "scenarios" / scenario
    pin = PINNED_FIXTURES.get(scenario, {})
    ok_pc = verify_sha(sdir / "mixed.pcap", pin.get("mixed_pcap_sha256"))
    ok_sj = verify_sha(sdir / "scenario.json",
                       pin.get("scenario_json_sha256"))
    return (ok_pc and ok_sj), (
        f"fixture sha drift: mixed.pcap ok={ok_pc} "
        f"scenario.json ok={ok_sj}")


def _read_jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def evaluate_run(run_dir, scenario, tol=DEFAULT_TOL_S, baseline=None):
    """Score one finished replay run (decisions.jsonl + incidents.jsonl
    + correlation.jsonl + live_report.json) against the scenario's
    machine key-truth. A missing correlation.jsonl (pre-Step-3 run) is
    a null section + note, never a crash."""
    run_dir = Path(run_dir)
    decisions = _read_jsonl(run_dir / "decisions.jsonl")
    incidents = _read_jsonl(run_dir / "incidents.jsonl")
    events = _read_jsonl(run_dir / "correlation.jsonl")
    live = {}
    lp = run_dir / "live_report.json"
    if lp.is_file():
        live = json.loads(lp.read_text())
    windows = load_windows(scenario)
    metrics = calculate_metrics(decisions, incidents, windows, tol,
                                run_report=live)
    corr = calculate_correlation_metrics(events, incidents, windows,
                                         metrics["matched_incident_ids"],
                                         tol)
    teacher = live.get("teacher") or {}
    report = {
        "scenario": scenario.get("scenario"),
        "fixtures_verified": True,
        "run": {
            "flows": live.get("flows"),
            "route_counts": live.get("route_counts"),
            "degraded_teacher": bool(teacher.get("degraded", True)),
            "aggregation_run_report": live.get("aggregation"),
        },
    }
    report.update(metrics)
    # Regression law guards the DETECTION pipeline and applies whenever
    # a pinned baseline exists — independent of the correlation section
    # (a pre-Step-3 run must still match its Step 2 values).
    if baseline is not None:
        report["regression_drift"] = check_regression(report, baseline)
        if report["regression_drift"]:
            report["regression_failed"] = True
    if (run_dir / "correlation.jsonl").is_file():
        report["correlation"] = corr
    else:
        report["correlation"] = None
        report["notes"] = list(EVALUATION_NOTES) + [
            "correlation.jsonl absent — pre-Step-3 run; correlation "
            "section is null (backward compatible)"]
        return report
    report["notes"] = list(EVALUATION_NOTES)
    return report


def run_evaluation(fixtures_root, scenarios, out_dir, tol=DEFAULT_TOL_S,
                   scorer=None):
    """Fresh replay per scenario (no cache). Fixture verification
    happens BEFORE creating any run directory; a failed scenario is
    recorded and never blocks the others — a fixture drift AND a crash
    inside replay/scoring are both isolated to their scenario entry."""
    from .runtime import run_replay
    root = Path(fixtures_root)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    merged = {"tool": "nids.evaluation", "scenarios": {}}
    all_ok = True
    for name in scenarios:
        ok, detail = verify_scenario_fixtures(root, name)
        if not ok:
            merged["scenarios"][name] = {
                "scenario": name, "fixtures_verified": False,
                "error": detail}
            all_ok = False
            continue
        sdir = root / "scenarios" / name
        # P0-1: a fresh run-id dir per invocation — reruns never append
        # onto (or delete) a previous invocation's evidence
        from .runtime import new_run_id
        run_dir = out_dir / name / f"run-{new_run_id()}"
        try:
            run_replay([sdir / "mixed.pcap"], run_dir, scorer)
            scenario = json.loads((sdir / "scenario.json").read_text())
            rep = evaluate_run(run_dir, scenario, tol,
                               baseline=PINNED_STEP2_BASELINES.get(name))
            # Regression drift fails the SCENARIO loudly
            # (regression_failed in its report); fixture verification
            # semantics of all_ok are untouched — a drifted metric is
            # not a drifted fixture.
            (out_dir / name / "evaluation.json").write_text(
                json.dumps(rep, indent=2) + "\n")
        except Exception as e:
            # Failure isolation (the docstring's promise): a crash in
            # the replay (e.g. corrupt pcap), scenario.json parsing or
            # scoring is recorded against THIS scenario only — the
            # remaining scenarios still run and evaluation_report.json
            # is still written. Fixtures verified True: drift was not
            # the failure; scenario_errors counts these loudly.
            merged["scenarios"][name] = {
                "scenario": name, "fixtures_verified": True,
                "error": f"{type(e).__name__}: {e}"[:500],
                "run_dir": str(run_dir)}
            continue
        merged["scenarios"][name] = rep
    merged["all_fixtures_verified"] = all_ok
    # Crashed-but-verified scenarios (not fixture drift, which all_ok
    # already counts) — the CLI's exit law fails the command on these.
    merged["scenario_errors"] = sum(
        1 for r in merged["scenarios"].values()
        if "error" in r and r["fixtures_verified"])
    merged["regression_failed"] = any(
        r.get("regression_failed") for r in merged["scenarios"].values())
    (out_dir / "evaluation_report.json").write_text(
        json.dumps(merged, indent=2) + "\n")
    return merged
