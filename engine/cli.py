"""ENGINE-V0.2 CLI — run / status for the ensemble engine sidecar.

Usage:
  python -m engine.cli run --run-dir DIR [--once] [--poll-s S]
                           [--report-every S] [--manifest PATH]
  python -m engine.cli run --follow RUNS_ROOT [--poll-s S]
                           [--report-every S]
  python -m engine.cli status --run-dir DIR

Provenance
# origin:   new — V1.9 ensemble engine sidecar
# delta:    --follow resolves latest.json ONCE at start (spec Review
#           Focus 5); SIGINT/SIGTERM drain + report; gate failures exit
#           non-zero via EngineArtifactError (SystemExit subclass);
#           (2026-09-28, spec 2026-09-28 §4 A3) run gains
#           --report-every S (default 300, 0 = off): periodic
#           engine_report.json snapshots while following — a periodic
#           failure never stops the tail; the final stop/--once report
#           is unchanged.
"""
import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from . import ENGINE_VERSION
from .engine import EngineArtifactError, EnsembleEngine
from .tail import RunTail


def _resolve_follow(runs_root):
    ptr = Path(runs_root) / "latest.json"
    if not ptr.is_file():
        print(f"engine: --follow: no latest.json under {runs_root}",
              file=sys.stderr)
        return None
    try:
        p = json.loads(ptr.read_text())
        rd = Path(p["run_dir"])
    except (OSError, ValueError, KeyError, TypeError):
        print(f"engine: --follow: unreadable pointer {ptr}", file=sys.stderr)
        return None
    if not rd.is_dir():
        print(f"engine: --follow: resolved run dir missing: {rd}",
              file=sys.stderr)
        return None
    print(f"engine: following {rd} (resolved once at start)")
    return rd


def cmd_run(args, _stop=None):
    if args.follow:
        run_dir = _resolve_follow(args.follow)
        if run_dir is None:
            return 2
        once = False
    else:
        run_dir = Path(args.run_dir)
        once = args.once
    eng = EnsembleEngine(manifest_path=args.manifest)
    eng.load()                              # gates: SystemExit on failure
    stop = _stop if _stop is not None else threading.Event()

    def _bye(signum, frame):
        stop.set()

    if not once:
        signal.signal(signal.SIGINT, _bye)
        signal.signal(signal.SIGTERM, _bye)
    tail = RunTail(run_dir, eng, poll_s=args.poll_s,
                   report_every_s=args.report_every)
    report = tail.run(once=once, stop_event=None if once else stop)
    print(json.dumps({k: report[k] for k in
                      ("runtime_version", "decisions_seen", "scored",
                       "duplicates", "skipped", "agreement")}))
    return 0


def cmd_status(args):
    run_dir = Path(args.run_dir)
    n = 0
    out_path = run_dir / "engine_decisions.jsonl"
    if out_path.is_file():
        with open(out_path, "rb") as f:
            n = sum(1 for _ in f)
    state = None
    sp = run_dir / "engine_state.json"
    if sp.is_file():
        try:
            state = json.loads(sp.read_text())
        except ValueError:
            state = None
    report = None
    rp = run_dir / "engine_report.json"
    if rp.is_file():
        try:
            report = json.loads(rp.read_text())
        except ValueError:
            report = None
    print(json.dumps({"run_dir": str(run_dir.resolve()),
                      "engine_decisions": n,
                      "state": state, "report": report}))
    return 0


def main(argv=None, _stop=None):
    ap = argparse.ArgumentParser(
        prog="engine.cli",
        description=f"Ensemble engine {ENGINE_VERSION}"
                    " — advisory sidecar (never alters D28)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="tail a run dir and score decisions")
    target = r.add_mutually_exclusive_group(required=True)
    target.add_argument("--run-dir")
    target.add_argument("--follow", help="runs root; resolves latest.json once")
    r.add_argument("--once", action="store_true",
                   help="consume to EOF, write report, exit")
    r.add_argument("--poll-s", type=float, default=1.0)
    r.add_argument("--report-every", type=float, default=300.0,
                   help="seconds between periodic engine_report.json "
                        "snapshots while following (0 disables)")
    r.add_argument("--manifest", default=None,
                   help="override engine manifest path (tests)")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("status", help="counters from state + report")
    s.add_argument("--run-dir", required=True)
    s.set_defaults(fn=cmd_status)

    args = ap.parse_args(argv)
    try:
        return args.fn(args, _stop) if args.cmd == "run" else args.fn(args)
    except EngineArtifactError as e:
        # gate refusal: already printed by the engine; in-process main()
        # mirrors the process entrypoint's non-zero exit (sys.exit(main()))
        print(f"engine: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
