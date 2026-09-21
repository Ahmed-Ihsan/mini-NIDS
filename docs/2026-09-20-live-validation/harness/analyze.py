#!/usr/bin/env python3
"""Live-validation analyzer. Consumes a phase dir (decisions.jsonl,
correlation.jsonl, incidents.jsonl, live_report.json, monitor.csv,
capture_stats.txt, ground_truth.jsonl) + optional attack_windows.json;
emits analysis.json + manifest.sha256. Read-only on run artifacts."""
import json
import math
import sys
import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

TS_KEYS = ("ts", "decision_wall_ts")


def parse_ts(ts, fallback=None):
    try:
        return float(ts)
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(ts)).timestamp()
    except (TypeError, ValueError):
        return fallback


def pct(sorted_vals, p):
    if not sorted_vals:
        return None
    return sorted_vals[max(0, math.ceil(p / 100 * len(sorted_vals)) - 1)]


def load_jsonl(p):
    path = Path(p)
    if not path.exists():
        return []
    return [json.loads(l) for l in path.open() if l.strip()]


def tumbling_windows(ts_list, span_s=60.0):
    """Group epochs into floor(ts/60)*60 tumbling windows."""
    out = defaultdict(set)
    for ts, val in ts_list:
        w = math.floor(ts / span_s) * span_s
        out[w].add(val)
    return out


def lin_slope(ts, vals):
    if len(ts) < 3:
        return None
    x = np.asarray(ts, float)
    y = np.asarray(vals, float)
    if x.std() == 0:
        return None
    return float(np.polyfit(x, y, 1)[0])  # units/sec


def analyze(phase_dir: Path):
    nids = phase_dir / "nids"
    report = {}
    rp = nids / "live_report.json"
    if rp.exists():
        report = json.loads(rp.read_text())
    decisions = load_jsonl(nids / "decisions.jsonl")
    corr = load_jsonl(nids / "correlation.jsonl")
    incidents = load_jsonl(nids / "incidents.jsonl")
    gt = load_jsonl(phase_dir / "ground_truth.jsonl")

    windows = []
    aw = phase_dir / "attack_windows.json"
    if aw.exists():
        windows = json.loads(aw.read_text())
    for w in windows:
        w["start"] = parse_ts(w["start"])
        w["end"] = parse_ts(w["end"])

    # ---------- decision-level ----------
    n_dec = len(decisions)
    verdict_attack = sum(1 for d in decisions if d.get("verdict") == "attack")
    route_counts = defaultdict(int)
    reason_counts = defaultdict(int)
    for d in decisions:
        route_counts[d.get("route")] += 1
        reason_counts[d.get("reason")] += 1

    TS_TRUNC_TOL = 1.05  # live flow ts is second-truncated (measured 3B)

    def in_window(d):
        ts = parse_ts(d.get("ts"), d.get("decision_wall_ts"))
        a = d.get("attrs") or {}
        for w in windows:
            # ts = truncated flow START: true start in [ts, ts+1)
            if (ts is not None and
                    ts <= w["end"] + TS_TRUNC_TOL and
                    ts + TS_TRUNC_TOL >= w["start"] and
                    a.get("src_ip") == w.get("src_ip") and
                    (w.get("dst_ip") in (None, a.get("dst_ip")) or
                     a.get("dst_ip") in (w.get("dst_ips") or []))):
                return w["name"]
        return None

    def in_window_named(d, name):
        ts = parse_ts(d.get("ts"), d.get("decision_wall_ts"))
        a = d.get("attrs") or {}
        for w in windows:
            if w["name"] != name:
                continue
            if (ts is not None and
                    ts <= w["end"] + TS_TRUNC_TOL and
                    ts + TS_TRUNC_TOL >= w["start"] and
                    a.get("src_ip") == w.get("src_ip") and
                    (w.get("dst_ip") in (None, a.get("dst_ip")) or
                     a.get("dst_ip") in (w.get("dst_ips") or []))):
                return True
        return False

    tp = fp = fn = tn = 0
    for d in decisions:
        wname = in_window(d)
        pred_attack = d.get("verdict") == "attack"
        if wname:
            if pred_attack:
                tp += 1
            else:
                fn += 1
        else:
            if pred_attack:
                fp += 1
            else:
                tn += 1

    def _div(a, b):
        return round(a / b, 6) if b else None

    recall_dec = _div(tp, tp + fn)
    prec_dec = _div(tp, tp + fp)
    f1_dec = _div(2 * prec_dec * recall_dec, prec_dec + recall_dec) \
        if prec_dec is not None and recall_dec is not None else None
    fpr_dec = _div(fp, fp + tn)

    # ---------- arrival / latency ----------
    lat = sorted(d["scoring_latency_ms"] for d in decisions
                 if d.get("scoring_latency_ms") is not None)
    lags = []
    for d in decisions:
        ts = parse_ts(d.get("ts"))
        if ts is not None and d.get("decision_wall_ts"):
            lags.append(d["decision_wall_ts"] - ts)
    lags.sort()
    # event-time order anomalies (backward ts jumps between consecutive
    # decision arrivals)
    jumps = []
    prev = None
    for d in decisions:
        ts = parse_ts(d.get("ts"))
        if ts is None:
            continue
        if prev is not None and ts < prev:
            jumps.append(round(prev - ts, 3))
        prev = ts if prev is None else max(prev, ts)

    # ---------- background distribution (normal-only decisions) ----------
    bg = [d for d in decisions if not in_window(d)]
    vert = defaultdict(lambda: defaultdict(set))
    horiz = defaultdict(lambda: defaultdict(set))
    for d in bg:
        ts = parse_ts(d.get("ts"))
        if ts is None:
            continue
        a = d.get("attrs") or {}
        w = math.floor(ts / 60.0) * 60.0
        vert[w][(a.get("src_ip"), a.get("dst_ip"), a.get("protocol"))].add(
            a.get("dst_port"))
        horiz[w][a.get("src_ip")].add(a.get("dst_ip"))
    vert_max = max((len(v) for m in vert.values() for v in m.values()),
                   default=0)
    horiz_max = max((len(v) for m in horiz.values() for v in m.values()),
                    default=0)
    peers_per_win = {w: {k: len(v) for k, v in m.items()}
                     for w, m in sorted(horiz.items())}
    peers_hist = defaultdict(int)
    for m in horiz.values():
        for v in m.values():
            peers_hist[len(v)] += 1

    # ---------- incident-level ----------
    inc_rows = []
    tp_i = fn_i = fp_i = 0
    for i in incidents:
        c = i.get("correlation") or {}
        wname = None
        for w in windows:
            if (i.get("first_seen", 1e18) <= w["end"] + TS_TRUNC_TOL and
                    i.get("last_seen", 0) + TS_TRUNC_TOL >= w["start"] and
                    i.get("src_ip") == w.get("src_ip") and
                    (w.get("dst_ip") in (None, i.get("dst_ip")) or
                     i.get("dst_ip") in (w.get("dst_ips") or []))):
                wname = w["name"]
                break
        if wname:
            tp_i += 1
        else:
            fp_i += 1
        inc_rows.append({
            "incident_id": i.get("incident_id"), "window": wname,
            "src_ip": i.get("src_ip"), "dst_ip": i.get("dst_ip"),
            "signature": i.get("signature"), "n_decisions": i.get("n_decisions"),
            "n_flows_unique": i.get("n_flows_unique"),
            "n_ports": len(i.get("dst_ports_seen") or []),
            "ports_truncated": i.get("ports_truncated"),
            "first_seen": i.get("first_seen"), "last_seen": i.get("last_seen"),
            "duration_s": i.get("duration_s"),
            "close_reason": i.get("close_reason"),
            "background_suspect": c.get("background_suspect"),
            "bg_rule": c.get("rule"),
            "sweep_event_ids": c.get("sweep_event_ids"),
        })
    # attack decisions whose flows never joined any incident (lost?) — all
    # attack verdicts enter the aggregator, so expected 0; verify:
    inc_dec_keys = set()
    for i in incidents:
        inc_dec_keys.update(i.get("decision_keys") or [])
    recall_inc = _div(tp_i, tp_i + fn_i) if windows else None
    prec_inc = _div(tp_i, tp_i + fp_i)
    f1_inc = _div(2 * prec_inc * recall_inc, prec_inc + recall_inc) \
        if recall_inc is not None and prec_inc is not None else None

    # attack flows never aggregated (evidence completeness check)
    attack_not_inc = sum(
        1 for d in decisions
        if d.get("verdict") == "attack" and d.get("key") not in inc_dec_keys)

    # ---------- sweep events ----------
    sweeps = [e for e in corr if e.get("type") == "sweep_event"]
    tags = [t for t in corr if t.get("type") == "background_tag"]
    sw_rows = []
    for e in sweeps:
        wname = None
        for w in windows:
            # event first_ts/last_ts are second-truncated flow starts
            if (e.get("first_ts", 1e18) <= w["end"] + TS_TRUNC_TOL and
                    e.get("last_ts", 0) + TS_TRUNC_TOL >= w["start"]):
                wname = w["name"]
                break
        sw_rows.append({
            "event_id": e.get("event_id"), "kind": e.get("kind"),
            "src_ip": e.get("src_ip"), "dst_ip": e.get("dst_ip"),
            "n_distinct_ports": e.get("n_distinct_ports"),
            "n_distinct_ips": e.get("n_distinct_ips"),
            "n_decisions": e.get("n_decisions"),
            "verdict_mix": e.get("verdict_mix"),
            "first_ts": e.get("first_ts"), "last_ts": e.get("last_ts"),
            "window": wname,
            "n_decision_keys": len(e.get("decision_keys") or []),
            "keys_truncated": e.get("keys_truncated"),
        })
    sw_true = [e for e in sw_rows if e["window"]]
    sw_false = [e for e in sw_rows if not e["window"]]
    # drain-emission inference: an event is drain-emitted iff no decision
    # ever arrived > QUIET_S after its last_ts (nothing could trigger
    # quiescence/period emission; only stop_flush drain could emit it).
    last_dec_ts = max((parse_ts(d.get("ts")) for d in decisions),
                      default=None)
    for e in sw_rows:
        e["drain_emission_inferred"] = bool(
            last_dec_ts is not None and e["last_ts"] is not None and
            last_dec_ts <= e["last_ts"] + 5.0)
    sweep_recall = _div(len(sw_true), len({w["name"] for w in windows
                                           if w.get("expect_sweep", True)})) \
        if windows else None
    sweep_prec = _div(len(sw_true), len(sw_rows))

    tagged = [i for i in inc_rows if i["background_suspect"]]
    tagged_matched = sum(1 for i in tagged if i["window"])

    # sweep->incident join completeness for attack windows
    joined = sum(1 for i in inc_rows if i["window"] and i["sweep_event_ids"])

    # detection latency (event-time) per window
    last_dec_ts = max((parse_ts(d.get("ts")) for d in decisions), default=None)
    lat_rows = []
    for w in windows:
        first_dec = min((parse_ts(d["ts"]) for d in decisions
                         if in_window_named(d, w["name"])), default=None)
        first_dec_attack = min(
            (parse_ts(d["ts"]) for d in decisions
             if in_window_named(d, w["name"]) and
             d.get("verdict") == "attack"), default=None)
        first_sweep = min((e["first_ts"] for e in sw_rows
                           if e["window"] == w["name"]), default=None)
        lat_rows.append({
            "window": w["name"], "start": w["start"], "end": w["end"],
            "first_decision_offset_s": (round(first_dec - w["start"], 3)
                                        if first_dec is not None else None),
            "first_attack_verdict_offset_s": (
                round(first_dec_attack - w["start"], 3)
                if first_dec_attack is not None else None),
            "first_sweep_event_first_ts_offset_s": (
                round(first_sweep - w["start"], 3)
                if first_sweep is not None else None),
        })

    # ---------- resources ----------
    mon = []
    mp = phase_dir / "monitor.csv"
    if mp.exists():
        rows = [l.strip() for l in mp.open().readlines()[1:] if l.strip()]
        mon = []
        for r in rows:
            ts_s, _, rest = r.partition(",")
            fld = rest.split()
            if len(fld) >= 3:
                mon.append((float(ts_s), float(fld[1]), float(fld[2])))
    rss = [m[2] for m in mon]
    cpu = [m[1] for m in mon]
    ts_mon = [m[0] for m in mon]

    # capture stats
    cap = {}
    csp = phase_dir / "capture_stats.txt"
    if csp.exists():
        for line in csp.read_text().splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                cap[k.strip()] = v.strip()

    out = {
        "phase": phase_dir.name,
        "runtime_command": next((g["detail"] for g in gt
                                 if g["event"] == "runtime_command"), None),
        "phase_start": next((g["ts_epoch"] for g in gt
                             if g["event"] == "phase_start"), None),
        "phase_end": next((g["ts_epoch"] for g in gt
                           if g["event"] == "phase_end"), None),
        "clean_exit": next((g["detail"] for g in gt
                            if g["event"] == "nids_exited"), None),
        "stop_behavior": {
            "sigterm_no_exit_10s": any(g["event"] == "quiet_interface_no_exit_after_10s"
                                       for g in gt),
        },
        "capture": cap,
        "decisions_total": n_dec,
        "attack_verdict_decisions": verdict_attack,
        "route_counts": dict(route_counts),
        "reason_counts": dict(reason_counts),
        "confusion_decisions": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "decision_metrics": {
            "recall": recall_dec, "precision": prec_dec, "f1": f1_dec,
            "fpr": fpr_dec,
            "tnr": _div(tn, tn + fp),
        },
        "scoring_latency_ms": {
            "p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99),
            "max": lat[-1] if lat else None,
        },
        "arrival_lag_s": {
            "p50": pct(lags, 50), "p95": pct(lags, 95), "p99": pct(lags, 99),
            "max": lags[-1] if lags else None,
            "note": "decision_wall_ts - flow event ts (live GC/30s idle path)",
        },
        "event_time_backward_jumps": {
            "count": len(jumps), "max_jump_s": max(jumps) if jumps else 0,
        },
        "background_distribution": {
            "bg_decisions": len(bg),
            "max_distinct_dst_ports_per_(src,dst,proto)_per_60s": vert_max,
            "max_distinct_dst_ips_per_src_per_60s": horiz_max,
            "peers_per_src_per_60s_hist": dict(sorted(peers_hist.items())),
        },
        "incidents_total": len(incidents),
        "confusion_incidents": {"tp": tp_i, "fp": fp_i, "fn": fn_i},
        "incident_metrics": {
            "recall": recall_inc, "precision": prec_inc, "f1": f1_inc,
        },
        "attack_decisions_missing_from_incidents": attack_not_inc,
        "sweep_events_total": len(sweeps),
        "sweep_events_true": len(sw_true),
        "sweep_events_background_false": len(sw_false),
        "sweep_event_precision": sweep_prec,
        "sweep_recall_vs_expected_windows": sweep_recall,
        "sweep_events_detail": sw_rows,
        "K_V_activations": sum(1 for e in sweeps
                               if e.get("kind") == "sweep_vertical"),
        "K_H_activations": sum(1 for e in sweeps
                               if e.get("kind") == "sweep_horizontal"),
        "background_tags_total": len(tags),
        "tagged_incidents": len(tagged),
        "tagged_matched": tagged_matched,
        "tagged_unmatched": len(tagged) - tagged_matched,
        "incidents_joined_to_sweep_evidence": joined,
        "sweep_events_referenced_by_incidents": len(
            {sid for i in inc_rows for sid in (i["sweep_event_ids"] or [])}),
        "drain_emission_sweep_events": sum(
            1 for e in sw_rows if e["drain_emission_inferred"]),
        "incidents_detail": inc_rows,
        "detection_latency": lat_rows,
        "resources": {
            "cpu_pct_mean": round(float(np.mean(cpu)), 1) if cpu else None,
            "cpu_pct_max": max(cpu) if cpu else None,
            "cpu_pct_last": cpu[-1] if cpu else None,
            "rss_kb_start": rss[0] if rss else None,
            "rss_kb_end": rss[-1] if rss else None,
            "rss_growth_kb_per_s": (round(lin_slope(ts_mon, rss), 2)
                                    if rss else None),
            "samples": len(mon),
        },
        "live_report_aggregation": report.get("aggregation"),
        "live_report_correlation": report.get("correlation"),
        "live_report_budgets": report.get("budgets"),
        "live_report_teacher": report.get("teacher"),
    }
    outp = phase_dir / "analysis.json"
    outp.write_text(json.dumps(out, indent=2))

    # SHA256 manifest of evidence artifacts
    man = phase_dir / "manifest.sha256"
    with man.open("w") as f:
        for p in sorted(phase_dir.rglob("*")):
            if p.is_file() and p.name not in ("manifest.sha256",):
                h = hashlib.sha256(p.read_bytes()).hexdigest()
                f.write(f"{h}  {p.relative_to(phase_dir)}\n")
    return out


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        res = analyze(Path(arg))
        keep = ("phase", "decisions_total", "attack_verdict_decisions",
                "confusion_decisions", "decision_metrics",
                "incidents_total", "incident_metrics",
                "sweep_events_total", "K_V_activations", "K_H_activations",
                "sweep_event_precision", "sweep_recall_vs_expected_windows",
                "background_tags_total", "tagged_incidents",
                "tagged_matched", "incidents_joined_to_sweep_evidence",
                "scoring_latency_ms", "arrival_lag_s", "resources",
                "clean_exit", "stop_behavior", "event_time_backward_jumps",
                "background_distribution",
                "attack_decisions_missing_from_incidents")
        print(json.dumps({k: res[k] for k in keep}, indent=1))
