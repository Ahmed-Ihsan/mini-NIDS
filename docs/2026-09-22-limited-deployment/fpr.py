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
"""
import argparse
import json
import math
import sys
from datetime import datetime
from pathlib import Path

BASE = Path.home() / "Documents/myProject/product/v1.9/out/live_runs/service"


def wilson_ci(p, n, z=1.96):
    """Wilson score interval (95%): honest CI for small samples."""
    if n == 0:
        return (0.0, 0.0)
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, center - spread), min(1.0, center + spread))


def load_run(run_dir):
    d = Path(run_dir)
    rows = [json.loads(l) for l in (d / "decisions.jsonl")
            .read_text().splitlines() if l.strip()] \
        if (d / "decisions.jsonl").is_file() else []
    incs = [json.loads(l) for l in (d / "incidents.jsonl")
            .read_text().splitlines() if l.strip()] \
        if (d / "incidents.jsonl").is_file() else []
    return rows, incs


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None, help="run dir (default: latest)")
    ap.add_argument("--window", nargs=2, metavar=("HH:MM", "HH:MM"),
                    default=None)
    ap.add_argument("--adjudicate", action="store_true",
                    help="interactive y/n per incident -> FPR + Wilson CI")
    a = ap.parse_args()

    if a.run:
        run_dir = Path(a.run)
    else:
        run_dir = Path(json.loads(
            (BASE / "latest.json").read_text())["run_dir"])
    rows, incs = load_run(run_dir)
    lo, hi = (a.window if a.window else (None, None))
    unparsed = 0

    def kept(rec):
        nonlocal unparsed
        if lo is not None or hi is not None:
            if _rec_dt(rec) is None:
                unparsed += 1
                return False
        return in_window(rec, lo, hi)

    rows = [r for r in rows if r.get("verdict") != "error" and kept(r)]
    incs = [i for i in incs if kept(i)]

    n = len(rows)
    flags = [r for r in rows if r["verdict"] == "attack"]
    unc = sum(1 for r in rows if r["route"] == "uncertain")
    print(f"=== FPR measurement — {run_dir.name} ===")
    if a.window:
        print(f"window (wall-clock): {lo}..{hi}")
        print(f"unparsable timestamps excluded: {unparsed}")
    print(f"\nflows (non-error): {n}")
    print(f"  flagged attack : {len(flags)}  "
          f"(raw per-flow rate {len(flags)/n*100:.2f}%)" if n else "")
    print(f"  escalation     : {unc}  (uncertain rate "
          f"{unc/n*100:.1f}% — NOT an FP rate)" if n else "")
    print(f"incidents (sessionized): {len(incs)}")

    from collections import Counter
    if flags:
        print("\nflagged targets (dst:port × count) — adjudicate these:")
        for (ip, port), c in Counter(
                (r["attrs"]["dst_ip"], r["attrs"]["dst_port"])
                for r in flags).most_common(12):
            print(f"  {ip}:{port}  x{c}")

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
