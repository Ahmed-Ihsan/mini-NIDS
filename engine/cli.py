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
#           is unchanged;
#           (2026-10-11, application logging spec) run/status take the
#           shared log flags (--log-level/--log-debug/--log-trace/
#           --log-file-max-mb/--log-file-backups/--no-log-file; flag >
#           NIDS_LOG_* env > INFO). An unknown level refuses with
#           `engine: invalid --log-level: …`, exit 2, before anything
#           runs. `run` attaches <run_dir>/engine_app.jsonl (the 4th
#           engine-owned file, decision D1) once the run dir is known
#           and logs engine.started/engine.stopped. Logs go to stderr
#           only; stdout and every engine output file are unchanged.
#           engine/logsetup.py is a byte-identical copy of
#           nids/logsetup.py so the sidecar never imports nids.
"""
import argparse
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from . import ENGINE_VERSION, logsetup
from .engine import EngineArtifactError, EnsembleEngine
from .tail import RunTail

# explicit name: under `python -m engine.cli` __name__ is "__main__",
# which sits outside the app logger tree and would be dropped
log = logging.getLogger("engine.cli")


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
    log.info("following run dir", extra=logsetup.ev(
        "engine.follow_resolved", run_dir=str(rd)))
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
    if run_dir.is_dir():          # never create a run dir to log into
        logsetup.attach_run_dir(run_dir, run_dir.name, "engine",
                                "engine_app.jsonl")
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
    log.info("engine started", extra=logsetup.ev(
        "engine.started", run_dir=str(run_dir), once=once,
        version=ENGINE_VERSION))
    report = tail.run(once=once, stop_event=None if once else stop)
    log.info("engine stopped", extra=logsetup.ev(
        "engine.stopped", decisions_seen=report["decisions_seen"],
        scored=report["scored"]))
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


def _log_parent():
    """The shared log-flag parent for run/status; --log-level defaults
    to None so the NIDS_LOG_LEVEL env fallback can apply."""
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--log-level", default=None, metavar="LEVEL",
                   help="app log level (env NIDS_LOG_LEVEL; default INFO)")
    p.add_argument("--log-debug", default=None, metavar="A,B,C",
                   help="loggers forced to DEBUG, prefix match "
                        "(env NIDS_LOG_DEBUG)")
    p.add_argument("--log-trace", action="store_true",
                   help="enable per-flow trace records (env NIDS_LOG_TRACE=1)")
    p.add_argument("--log-file-max-mb", type=int, default=50,
                   help="engine_app.jsonl rotation size in MB (default 50)")
    p.add_argument("--log-file-backups", type=int, default=5,
                   help="rotated files kept (default 5)")
    p.add_argument("--no-log-file", action="store_true",
                   help="log to stderr only; no engine_app.jsonl")
    return p


def _configure_logging(args):
    """flag > env > default; an unknown level is a refusal (exit 2)
    before the engine loads anything. Returns 2 on refusal, else None."""
    try:
        level, debug_modules, trace = logsetup.resolve_options(
            args.log_level, args.log_debug, args.log_trace, os.environ)
        logsetup.configure("engine", level=level,
                           debug_modules=debug_modules, trace=trace,
                           file_enabled=not args.no_log_file,
                           max_mb=args.log_file_max_mb,
                           backups=args.log_file_backups)
    except ValueError as e:
        print("engine: invalid --log-level: %s" % e, file=sys.stderr)
        return 2
    return None


def main(argv=None, _stop=None):
    ap = argparse.ArgumentParser(
        prog="engine.cli",
        description=f"Ensemble engine {ENGINE_VERSION}"
                    " — advisory sidecar (never alters D28)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", parents=[_log_parent()],
                       help="tail a run dir and score decisions")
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

    s = sub.add_parser("status", parents=[_log_parent()],
                       help="counters from state + report")
    s.add_argument("--run-dir", required=True)
    s.set_defaults(fn=cmd_status)

    args = ap.parse_args(argv)
    if _configure_logging(args) == 2:
        return 2
    try:
        return args.fn(args, _stop) if args.cmd == "run" else args.fn(args)
    except EngineArtifactError as e:
        # gate refusal: already printed by the engine; in-process main()
        # mirrors the process entrypoint's non-zero exit (sys.exit(main()))
        print(f"engine: {e}", file=sys.stderr)
        return 1
    finally:
        logsetup.shutdown()


if __name__ == "__main__":
    sys.exit(main())
