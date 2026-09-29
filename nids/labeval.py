"""V1.9 lab-eval — offline lab attack-matrix evaluation harness.

Provenance
# origin:   new — V1.9 audit tooling (no research equivalent)
# baseline: 151e0ff5df6b4c25a8dda6b723d50739afdc1ef0
# delta:    new module (2026-09-30). Scores a USER-captured lab attack
#           matrix — one fresh replay per labeled pcap (attacker IP +
#           event-time window) plus optional clean baselines — into
#           per-attack detection / time-to-detect rows and per-
#           baseline false-positive rows. Pure functions plus ONE
#           orchestration entry (the run_evaluation pattern: fresh
#           deterministic replay per entry, no cache, crashed entries
#           isolated to their row). NEVER mutates detection, a verdict,
#           a route, any run's decision/incident logs, or any frozen
#           artifact: it READS run outputs and writes only its own
#           report under out_root. The pcaps and the labels file are
#           produced by the user with their own tools; this module
#           never captures, replays attacks, or runs external tools.
#           Spec: docs/superpowers/specs/2026-09-30-lab-attack-evaluation-design.md
"""
import json
from pathlib import Path

from .aggregation import parse_ts

DEFAULT_TOL_S = 2.0


def _r(x):
    return None if x is None else round(x, 6)


def decision_involves_ip(decision, ip):
    """True iff the decision's attrs carry the IP as src OR dst (the
    attacker may be either endpoint: requests go out, responses back)."""
    a = decision.get("attrs") or {}
    return a.get("src_ip") == ip or a.get("dst_ip") == ip


def decision_in_window(decision, start, end, tol=DEFAULT_TOL_S):
    """Event-time membership: parse_ts(ts) within [start - tol,
    end + tol] (tol absorbs the 1 s decision-ts granularity and pcap
    wall-clock skew). Unparseable ts -> False (never crashes)."""
    ts = parse_ts(decision.get("ts"))
    if ts is None:
        return False
    return start - tol <= ts <= end + tol


def incident_matches_attack(incident, attacker_ip, start, end,
                            tol=DEFAULT_TOL_S):
    """IP involvement (src OR dst) AND the incident's inclusive
    [first_seen, last_seen] span overlaps [start - tol, end + tol]."""
    if (incident.get("src_ip") != attacker_ip
            and incident.get("dst_ip") != attacker_ip):
        return False
    first, last = incident.get("first_seen"), incident.get("last_seen")
    if first is None or last is None:
        return False
    return first <= end + tol and last >= start - tol


def score_attack(decisions, incidents, entry, tol=DEFAULT_TOL_S):
    """Pure metrics for ONE labeled attack row. in-window = decisions
    involving attacker_ip with a parseable ts in [start - tol,
    end + tol] (ANY verdict); error verdicts are surfaced separately,
    never hidden. time_to_detect_s = first attack-verdict ts minus the
    window start, clamped to >= 0 (a within-tol early decision is not
    a negative detection). max_fused spans the in-window decisions
    with a non-null fused (error decisions carry fused: null)."""
    ws = parse_ts(entry.get("start"))
    we = parse_ts(entry.get("end"))
    if ws is None or we is None:
        raise ValueError("attack %r: unparseable start/end"
                         % entry.get("name"))
    ip = entry.get("attacker_ip")
    in_win = [d for d in decisions
              if decision_involves_ip(d, ip)
              and decision_in_window(d, ws, we, tol)]
    attack_decs = [d for d in in_win if d.get("verdict") == "attack"]
    n_error = sum(1 for d in in_win if d.get("verdict") == "error")
    fused = [d.get("fused") for d in in_win
             if d.get("fused") is not None]
    ttd = None
    if attack_decs:
        first = min(parse_ts(d.get("ts")) for d in attack_decs)
        ttd = max(0.0, first - ws)
    matched = [i for i in incidents
               if incident_matches_attack(i, ip, ws, we, tol)]
    return {
        "name": entry.get("name"),
        "attack_type": entry.get("attack_type"),
        "attacker_ip": ip,
        "mitre": entry.get("mitre"),
        "window_start": _r(ws),
        "window_end": _r(we),
        "detected": bool(attack_decs),
        "n_decisions_in_window": len(in_win),
        "n_attack_decisions": len(attack_decs),
        "n_error_decisions": n_error,
        "max_fused": _r(max(fused)) if fused else None,
        "time_to_detect_s": _r(ttd),
        "n_incidents_matched": len(matched),
        "incident_ids": sorted(i.get("incident_id") for i in matched),
    }


def score_baseline(decisions, entry):
    """Pure metrics for ONE clean capture. The span is last_ts -
    first_ts over all parseable decision ts; every attack verdict on a
    clean capture IS a false positive. fp_per_hour is None when the
    span is zero or unknown (a rate over no time is not a rate)."""
    tss = [t for t in (parse_ts(d.get("ts")) for d in decisions)
           if t is not None]
    span = (max(tss) - min(tss)) if tss else None
    n_false = sum(1 for d in decisions if d.get("verdict") == "attack")
    fph = None if not span else n_false / (span / 3600.0)
    return {
        "name": entry.get("name"),
        "detected_span_s": _r(span),
        "n_decisions": len(decisions),
        "n_false_attack": n_false,
        "fp_per_hour": _r(fph),
    }


def _require(cond, msg):
    if not cond:
        raise ValueError(msg)


def _check_entry(idx, entry, kind, names):
    """Shared name/pcap validation for one labels row; raises
    ValueError naming the offending row (or its index when nameless)."""
    where = "labels %s[%d]" % (kind, idx)
    _require(isinstance(entry, dict), where + ": entry must be an object")
    name = entry.get("name")
    _require(isinstance(name, str) and name.strip(),
             where + ": missing/empty 'name'")
    where = "labels %s %r" % (kind, name)
    _require(name not in names and "/" not in name and "\\" not in name
             and name not in (".", ".."),
             where + ": duplicate or path-unsafe name "
             "(used as out_root/lab-<name>/)")
    names.add(name)
    pcap = entry.get("pcap")
    _require(isinstance(pcap, str) and pcap.strip(),
             where + ": missing/empty 'pcap'")
    _require(Path(pcap).is_file(),
             where + ": pcap not found: %s" % pcap)


def load_labels(labels_path):
    """Load + validate the labels JSON; returns the parsed dict. Every
    row is validated BEFORE anything runs (the refusal law of the CLI
    validators): a malformed file raises ValueError naming the
    offending row — the CLI turns that into a clean exit 2."""
    path = Path(labels_path)
    try:
        text = path.read_text()
    except OSError as e:
        raise ValueError("labels file %s: cannot read: %s" % (path, e))
    try:
        labels = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError("labels file %s: invalid JSON: %s" % (path, e))
    _require(isinstance(labels, dict),
             "labels file %s: top level must be a JSON object" % path)
    attacks = labels.get("attacks")
    _require(isinstance(attacks, list),
             "labels file %s: missing/invalid 'attacks' list" % path)
    baselines = labels.get("baselines") or []
    _require(isinstance(baselines, list),
             "labels file %s: 'baselines' must be a list" % path)
    tol_s = labels.get("tol_s", DEFAULT_TOL_S)
    _require(isinstance(tol_s, (int, float))
             and not isinstance(tol_s, bool) and tol_s >= 0,
             "labels file %s: 'tol_s' must be a number >= 0" % path)
    names = set()
    for i, e in enumerate(attacks):
        _check_entry(i, e, "attack", names)
        name = e["name"]
        _require(isinstance(e.get("attacker_ip"), str)
                 and e["attacker_ip"].strip(),
                 "labels attack %r: missing/empty 'attacker_ip'" % name)
        for k in ("start", "end"):
            _require(k in e and parse_ts(e.get(k)) is not None,
                     "labels attack %r: missing/unparseable %r "
                     "(epoch float or 'YYYY-MM-DD HH:MM:SS')"
                     % (name, k))
        e.setdefault("attack_type", "unlabeled")
    for i, e in enumerate(baselines):
        _check_entry(i, e, "baseline", names)
    return labels


def resolve_tol(labels, tol=None):
    """tol precedence: explicit arg > labels tol_s > DEFAULT_TOL_S."""
    if tol is not None:
        return float(tol)
    return float(labels.get("tol_s", DEFAULT_TOL_S))


def _read_jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def run_lab_eval(labels_path, out_root, scorer, tol=None):
    """ONE orchestration entry: validate the labels file, then a FRESH
    deterministic replay per labeled entry into out_root/lab-<name>/
    run-<id> (P0-1: reruns never append onto a previous invocation's
    evidence; same run_replay mechanism as run_evaluation — no teacher,
    no known_resolvers, no triage), then pure scoring of that run's
    decisions.jsonl + incidents.jsonl (absent -> []). A crashed entry
    is recorded as {"name", "error", "run_dir"} and never blocks the
    others (failure isolation). Raises ValueError on a malformed
    labels file BEFORE any replay or run dir is created. Writes
    out_root/lab_eval_report.json and returns the result dict."""
    from .runtime import new_run_id, run_replay
    labels = load_labels(labels_path)
    tol = resolve_tol(labels, tol)
    root = Path(out_root)
    root.mkdir(parents=True, exist_ok=True)

    def _replay_entry(entry):
        name = entry["name"]
        run_dir = root / ("lab-" + name) / ("run-" + new_run_id())
        try:
            run_replay([Path(entry["pcap"])], run_dir, scorer)
            decisions = _read_jsonl(run_dir / "decisions.jsonl")
            incidents = _read_jsonl(run_dir / "incidents.jsonl")
        except Exception as e:
            # Failure isolation (the run_evaluation pattern): a crash
            # in the replay (e.g. corrupt pcap) is recorded against
            # THIS entry only; the remaining entries still run and
            # lab_eval_report.json is still written. The CLI fails
            # the command (exit 1) on any recorded error.
            return {"name": name,
                    "error": ("%s: %s" % (type(e).__name__, e))[:500],
                    "run_dir": str(run_dir)}
        return {"run_dir": run_dir, "decisions": decisions,
                "incidents": incidents}

    attack_rows = []
    for e in labels.get("attacks") or []:
        r = _replay_entry(e)
        if "error" in r:
            attack_rows.append(r)
            continue
        attack_rows.append(score_attack(r["decisions"], r["incidents"],
                                        e, tol))
    baseline_rows = []
    for e in labels.get("baselines") or []:
        r = _replay_entry(e)
        if "error" in r:
            baseline_rows.append(r)
            continue
        baseline_rows.append(score_baseline(r["decisions"], e))

    ok_attacks = [a for a in attack_rows if "error" not in a]
    result = {
        "labels": str(labels_path),
        "tol_s": tol,
        "attacks": attack_rows,
        "baselines": baseline_rows,
        "summary": {
            "attacks_total": len(ok_attacks),
            "attacks_detected": sum(1 for a in ok_attacks
                                    if a["detected"]),
            "false_attack_total": sum(b["n_false_attack"]
                                      for b in baseline_rows
                                      if "error" not in b),
        },
    }
    (root / "lab_eval_report.json").write_text(
        json.dumps(result, indent=2) + "\n")
    return result


def _table(header, rows):
    """Aligned text table; '-' separators; cells are str()'d."""
    widths = [len(h) for h in header]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(str(cell)))
    fmt = "  ".join("%%-%ds" % w for w in widths)
    out = [fmt % tuple(header),
           "  ".join("-" * w for w in widths)]
    out.extend(fmt % tuple(str(c) for c in r) for r in rows)
    return out


def format_report(result):
    """Compact aligned text report: ATTACKS table, BASELINES table,
    one summary line — exactly the three sections the CLI prints.
    Errored entries render as ERR rows plus explicit error lines
    (the JSON report carries the run_dir). Display rounding only;
    the JSON result keeps full precision."""
    attacks = result.get("attacks") or []
    baselines = result.get("baselines") or []
    lines = ["=== lab-eval report (tol_s=%s) ===" % result.get("tol_s"),
             "", "ATTACKS"]
    rows = []
    for a in attacks:
        if "error" in a:
            rows.append([a["name"], "-", "ERR", "-", "-", "-", "-"])
            continue
        rows.append([
            a.get("name"), a.get("attack_type") or "-",
            "yes" if a.get("detected") else "no",
            "-" if a.get("time_to_detect_s") is None
            else "%.1f" % a["time_to_detect_s"],
            a.get("n_attack_decisions", 0),
            "-" if a.get("max_fused") is None else "%.3f" % a["max_fused"],
            a.get("n_incidents_matched", 0),
        ])
    lines.extend(_table(["name", "attack_type", "detected", "ttd_s",
                         "attack_decs", "max_fused", "incidents"], rows))
    for a in attacks:
        if "error" in a:
            lines.append("error %s: %s" % (a.get("name"), a["error"]))
    lines += ["", "BASELINES"]
    rows = []
    for b in baselines:
        if "error" in b:
            rows.append([b["name"], "-", "-", "-"])
            continue
        rows.append([
            b.get("name"), b.get("n_decisions", 0),
            b.get("n_false_attack", 0),
            "-" if b.get("fp_per_hour") is None
            else "%.2f" % b["fp_per_hour"],
        ])
    lines.extend(_table(["name", "decisions", "false_attack",
                         "fp_per_hour"], rows))
    for b in baselines:
        if "error" in b:
            lines.append("error %s: %s" % (b.get("name"), b["error"]))
    s = result.get("summary") or {}
    lines += ["",
              "detected %d/%d attacks; total false-positive decisions=%d"
              % (s.get("attacks_detected", 0), s.get("attacks_total", 0),
                 s.get("false_attack_total", 0))]
    return "\n".join(lines)
