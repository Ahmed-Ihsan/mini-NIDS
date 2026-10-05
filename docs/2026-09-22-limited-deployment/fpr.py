#!/usr/bin/env python3
"""V1.9 monitoring — FPR measurement tool (read-only, evidence-grade).

Methods (PRODUCT docs: docs/2026-09-22-limited-deployment/MONITORING.md):

  Level 1  reference-window estimate  : flag rate over a window the owner
          declares attack-free (assumed-benign).
  Level 2  incident adjudication      : y/n per incident -> FPR with a
          Wilson 95% confidence interval.
  Level 3  replay a recorded pcap     : deterministic counting (use
          `nids.cli replay` on a recorded capture; outside this tool).

Units are reported SEPARATELY and never mixed:
  - per-flow    (decision-level)
  - per-incident(sessionized; the operational unit)
  - escalation rate (route == uncertain) is NOT an FP rate — it is the
    audit-escalation cost, reported separately.
`verdict == "error"` lines (P0-2) are excluded from both sides.

Usage:
  python3 fpr.py                       # current live run, summary
  python3 fpr.py --window "02:00" "03:00"   # wall-clock hh:mm filter
  python3 fpr.py --window "23:00" "01:00"   # windows may wrap midnight
  python3 fpr.py --adjudicate          # interactive y/n per incident
  python3 fpr.py --all [--root DIR]    # aggregate every run-* under a
                                       # runs root into one report
  python3 fpr.py --exclude-ip IP [--exclude-ip IP2 ...]
  python3 fpr.py --exclude-span IP "YYYY-MM-DD HH:MM[:SS]" "END"
  python3 fpr.py --breakdown [--top N] # which services drive each flag
                                       # reason (single run or --all)

Decisions are streamed line by line; only bounded aggregates are kept
(breakdown samples capped per group). Incidents are streamed too and
fully loaded only for --adjudicate. All filters (--window, --exclude-*)
compose.
"""
import argparse
import json
import math
import statistics
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

BASE = Path.home() / "Documents/myProject/product/v1.9/out/live_runs/service"

_SAMPLE_CAP = 5000  # max samples kept per breakdown group (for medians)
_CORE_KEYS = ("lof", "gmm_5", "gmm_10", "gmm_50")


def wilson_ci(p, n, z=1.96):
    """Wilson score interval (95%): honest CI for small samples."""
    if n == 0:
        return (0.0, 0.0)
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, center - spread), min(1.0, center + spread))


def iter_jsonl(path):
    """Yield parsed lines lazily; missing file -> empty stream."""
    if not path.is_file():
        return
    with path.open() as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def iter_decisions(run_dir):
    return iter_jsonl(Path(run_dir) / "decisions.jsonl")


def iter_incidents(run_dir):
    return iter_jsonl(Path(run_dir) / "incidents.jsonl")


def _rec_dt(rec):
    """Local naive datetime of a record, or None if nothing parses.

    Decisions carry `ts` (ISO-8601 string or epoch number/numeric
    string); incidents carry `first_seen` (epoch float).
    """
    for key in ("ts", "first_seen"):
        v = rec.get(key)
        if v is None:
            continue
        if isinstance(v, str):
            try:
                return datetime.fromisoformat(v)
            except ValueError:
                pass
        try:
            return datetime.fromtimestamp(float(v))
        except (TypeError, ValueError, OSError, OverflowError):
            continue
    return None


def in_window(rec, lo, hi):
    if lo is None and hi is None:
        return True
    dt = _rec_dt(rec)
    if dt is None:
        return False
    hm = dt.strftime("%H:%M")
    if lo is not None and hi is not None and lo > hi:
        return hm >= lo or hm <= hi  # window wraps midnight
    if lo is not None and hm < lo:
        return False
    if hi is not None and hm > hi:
        return False
    return True


def _new_agg():
    return {"n": 0, "unc": 0, "flags": 0, "targets": Counter(),
            "reasons": {}}


def _new_group():
    return {"count": 0, "src_ips": set(), "fused": [], "mm": [], "core": [],
            "pkts": [], "bytes": [], "dur": []}


def _sample(key, val, g):
    if val is None or len(g[key]) >= _SAMPLE_CAP:
        return
    try:
        g[key].append(float(val))
    except (TypeError, ValueError):
        pass


def _feed_decision(agg, r):
    agg["n"] += 1
    if r.get("route") == "uncertain":
        agg["unc"] += 1
    if r.get("verdict") != "attack":
        return
    agg["flags"] += 1
    attrs = r["attrs"]
    agg["targets"][(attrs["dst_ip"], attrs["dst_port"])] += 1
    ragg = agg["reasons"].setdefault(
        r.get("reason") or "(no reason)", {"count": 0, "groups": {}})
    ragg["count"] += 1
    svc = (attrs["dst_ip"], attrs["dst_port"], str(attrs.get("protocol")))
    g = ragg["groups"].setdefault(svc, _new_group())
    g["count"] += 1
    if len(g["src_ips"]) < _SAMPLE_CAP:
        g["src_ips"].add(attrs.get("src_ip"))
    dc = r.get("detector_context") or {}
    flow = r.get("flow") or {}
    _sample("fused", r.get("fused"), g)
    _sample("mm", dc.get("multimodz"), g)
    core = [float(dc[k]) for k in _CORE_KEYS if dc.get(k) is not None]
    if core:
        _sample("core", sum(core) / len(core), g)
    _sample("pkts", flow.get("pkts"), g)
    _sample("bytes", flow.get("bytes"), g)
    _sample("dur", flow.get("dur_s"), g)


def _make_filters(args, stats):
    """Build keep_dec/keep_inc predicates; exclusion order:
    --exclude-ip, then --exclude-span, then --window."""
    excl_ips = set(args.exclude_ip)
    spans = [(ip, datetime.fromisoformat(start), datetime.fromisoformat(end))
             for ip, start, end in args.exclude_span]
    lo, hi = (args.window if args.window else (None, None))

    def keep_dec(r):
        attrs = r.get("attrs") or {}
        if excl_ips and (attrs.get("src_ip") in excl_ips
                         or attrs.get("dst_ip") in excl_ips):
            stats["excl_ip_dec"] += 1
            return False
        if spans:
            dt = _rec_dt(r)
            if dt is not None:
                for ip, start, end in spans:
                    if (attrs.get("src_ip") == ip
                            or attrs.get("dst_ip") == ip) \
                            and start <= dt <= end:
                        stats["excl_span_dec"] += 1
                        return False
        if lo is not None or hi is not None:
            if _rec_dt(r) is None:
                stats["unparsed"] += 1
                return False
            if not in_window(r, lo, hi):
                return False
        return True

    def keep_inc(i):
        if excl_ips and (i.get("src_ip") in excl_ips
                         or i.get("dst_ip") in excl_ips):
            stats["excl_ip_inc"] += 1
            return False
        if spans:
            try:
                fs = datetime.fromtimestamp(float(i["first_seen"]))
                ls = datetime.fromtimestamp(float(i["last_seen"]))
            except (KeyError, TypeError, ValueError, OSError, OverflowError):
                fs = None
            if fs is not None:
                for ip, start, end in spans:
                    if (i.get("src_ip") == ip or i.get("dst_ip") == ip) \
                            and fs <= end and ls >= start:
                        stats["excl_span_inc"] += 1
                        return False
        if lo is not None or hi is not None:
            if _rec_dt(i) is None:
                stats["unparsed"] += 1
                return False
            if not in_window(i, lo, hi):
                return False
        return True

    return keep_dec, keep_inc


def _process_run(run_dir, keep_dec, keep_inc, agg, want_incidents,
                 per_run=None):
    """Stream one run dir into `agg`. Decisions are never fully
    materialized; incidents only when want_incidents (--adjudicate).
    Returns (incidents, n_incidents)."""
    incs = [] if want_incidents else None
    n_inc = 0
    for r in iter_decisions(run_dir):
        if r.get("verdict") == "error" or not keep_dec(r):
            continue
        _feed_decision(agg, r)
        if per_run is not None:
            per_run["n"] += 1
            if r.get("verdict") == "attack":
                per_run["flags"] += 1
    for i in iter_incidents(run_dir):
        if not keep_inc(i):
            continue
        n_inc += 1
        if incs is not None:
            incs.append(i)
    if per_run is not None:
        per_run["incidents"] = n_inc
    return incs, n_inc


def _print_summary(title, agg, n_incidents, args, stats):
    print(f"=== FPR measurement — {title} ===")
    if args.window:
        print(f"window (wall-clock): {args.window[0]}..{args.window[1]}")
        print(f"unparsable timestamps excluded: {stats['unparsed']}")
    if args.exclude_ip:
        print(f"excluded by --exclude-ip: {stats['excl_ip_dec']} decision(s), "
              f"{stats['excl_ip_inc']} incident(s)")
    if args.exclude_span:
        print(f"excluded by --exclude-span: {stats['excl_span_dec']} "
              f"decision(s), {stats['excl_span_inc']} incident(s)")
    n = agg["n"]
    print(f"\nflows (non-error): {n}")
    print(f"  flagged attack : {agg['flags']}  "
          f"(raw per-flow rate {agg['flags']/n*100:.2f}%)" if n else "")
    print(f"  escalation     : {agg['unc']}  (uncertain rate "
          f"{agg['unc']/n*100:.1f}% — NOT an FP rate)" if n else "")
    print(f"incidents (sessionized): {n_incidents}")


def _print_per_run(per_run):
    print(f"\nper-run ({len(per_run)} runs):")
    print(f"  {'run':<32}{'flows':>9}{'flagged':>9}{'flag%':>8}"
          f"{'incidents':>10}")
    for pr in per_run:
        pct = pr["flags"] / pr["n"] * 100 if pr["n"] else 0.0
        print(f"  {pr['name']:<32}{pr['n']:>9}{pr['flags']:>9}{pct:>7.2f}%"
              f"{pr['incidents']:>10}")


def _med(vals):
    return statistics.median(vals) if vals else float("nan")


def _print_breakdown(agg, top):
    """Per-reason service table: what the detector reacts to, and where."""
    total = agg["flags"]
    if not total:
        return
    print(f"\nbreakdown of {total} flagged decisions by reason "
          f"(top {top} services each):")
    reasons = sorted(agg["reasons"].items(),
                     key=lambda kv: (-kv[1]["count"], kv[0]))
    for reason, ragg in reasons:
        rc = ragg["count"]
        print(f"\n  {reason}: {rc} flags ({rc/total*100:.1f}% of flagged)")
        print(f"    {'service':<26}{'count':>6}{'%rsn':>7}{'srcs':>6}"
              f"{'fused':>7}{'mm':>6}{'core':>6}{'pkts':>7}"
              f"{'bytes':>10}{'dur_s':>7}")
        groups = sorted(ragg["groups"].items(),
                        key=lambda kv: (-kv[1]["count"], kv[0]))[:top]
        for (ip, port, proto), g in groups:
            svc = f"{ip}:{port}/{proto}"
            print(f"    {svc:<26}{g['count']:>6}{g['count']/rc*100:>6.1f}%"
                  f"{len(g['src_ips']):>6}{_med(g['fused']):>7.3f}"
                  f"{_med(g['mm']):>6.2f}{_med(g['core']):>6.2f}"
                  f"{_med(g['pkts']):>7.4g}{_med(g['bytes']):>10.4g}"
                  f"{_med(g['dur']):>7.3f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None, help="run dir (default: latest)")
    ap.add_argument("--all", action="store_true",
                    help="aggregate every run-* dir under the runs root")
    ap.add_argument("--root", default=None,
                    help="runs root for --all (default: out/live_runs/service)")
    ap.add_argument("--window", nargs=2, metavar=("HH:MM", "HH:MM"),
                    default=None)
    ap.add_argument("--exclude-ip", action="append", default=[], metavar="IP",
                    help="drop decisions/incidents touching IP (repeatable)")
    ap.add_argument("--exclude-span", action="append", default=[], nargs=3,
                    metavar=("IP", "START", "END"),
                    help="drop decisions touching IP with ts in "
                         "[START, END] and incidents overlapping it "
                         "(local 'YYYY-MM-DD HH:MM[:SS]'; repeatable)")
    ap.add_argument("--breakdown", action="store_true",
                    help="per-reason service table for flagged decisions")
    ap.add_argument("--top", type=int, default=15, metavar="N",
                    help="services per reason in --breakdown (default 15)")
    ap.add_argument("--adjudicate", action="store_true",
                    help="interactive y/n per incident -> FPR + Wilson CI")
    a = ap.parse_args()

    if a.all and (a.run or a.adjudicate):
        ap.error("--all is mutually exclusive with --run and --adjudicate")
    for spec in a.exclude_span:
        try:
            datetime.fromisoformat(spec[1])
            datetime.fromisoformat(spec[2])
        except ValueError as e:
            ap.error(f"--exclude-span {' '.join(spec)}: bad timestamp ({e})")

    stats = {"unparsed": 0, "excl_ip_dec": 0, "excl_ip_inc": 0,
             "excl_span_dec": 0, "excl_span_inc": 0}
    keep_dec, keep_inc = _make_filters(a, stats)

    if a.all:
        root = Path(a.root) if a.root else BASE
        run_dirs = sorted(d for d in root.glob("run-*") if d.is_dir())
        if not run_dirs:
            ap.error(f"no run-* dirs under {root}")
        agg = _new_agg()
        per_run, n_inc = [], 0
        for rd in run_dirs:
            pr = {"name": rd.name, "n": 0, "flags": 0, "incidents": 0}
            _, n_inc_r = _process_run(rd, keep_dec, keep_inc, agg,
                                      False, per_run=pr)
            n_inc += n_inc_r
            per_run.append(pr)
        _print_summary(f"{len(run_dirs)} runs under {root}",
                       agg, n_inc, a, stats)
        _print_per_run(per_run)
        incs = None
    else:
        if a.run:
            run_dir = Path(a.run)
        else:
            run_dir = Path(json.loads(
                (BASE / "latest.json").read_text())["run_dir"])
        agg = _new_agg()
        incs, n_inc = _process_run(run_dir, keep_dec, keep_inc, agg,
                                   a.adjudicate)
        _print_summary(run_dir.name, agg, n_inc, a, stats)

    if agg["flags"]:
        print("\nflagged targets (dst:port × count) — adjudicate these:")
        for (ip, port), c in agg["targets"].most_common(12):
            print(f"  {ip}:{port}  x{c}")

    if a.breakdown:
        _print_breakdown(agg, a.top)

    if a.adjudicate:
        print("\n--- incident adjudication: benign? [y]es / [n]o / [s]kip ---")
        benign = total = 0
        labels = {}
        for i in incs:
            ids = i.get("correlation", {}).get("sweep_event_ids") or []
            linked = f" [sweep {','.join(ids)}]" if ids else ""
            ans = input(
                f"  {i['incident_id']} {i['src_ip']} -> {i['dst_ip']} "
                f"ports={i['dst_ports_seen'][:4]} benign? [y/n/s] "
                f"(i=details) ").strip().lower()
            if ans == "i":
                print(json.dumps(i, indent=2)[:1200])
                ans = input("  benign? [y/n/s] ").strip().lower()
            if ans == "s":
                continue
            labels[i["incident_id"]] = (ans == "y")
            total += 1
            benign += 1 if ans == "y" else 0
        if total:
            fpr = benign / total
            lo95, hi95 = wilson_ci(fpr, total)
            print(f"\nFPR_incident = {benign}/{total} = {fpr*100:.1f}%  "
                  f"(Wilson 95% CI: {lo95*100:.1f}%..{hi95*100:.1f}%)")
            fp = total - benign
            print(f"  -> FPs: {fp} (each: record dst/service + reason "
                  f"into the window log)")
    else:
        print("\n(level 2: re-run with --adjudicate for FPR with CI;" 
              " level 3: replay a recorded benign pcap for deterministic FPR)")


if __name__ == "__main__":
    sys.exit(main())
