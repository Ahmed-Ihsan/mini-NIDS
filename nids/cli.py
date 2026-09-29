"""V1.9 CLI — replay / live / status / doctor / verify.

Provenance
# origin:   v20-weighted-fusion/scripts/live_pipeline_d28.py (entry surface)
#           v13-live-inline/scripts/live_pipeline.py (main()/status shape)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    (1) the scorer-swap patch (lp.Scorer = D28Scorer) is GONE — the
#               product Pipeline takes the scorer by constructor injection;
#            (2) subcommand layout: replay / live / status / doctor / verify;
#            (3) teacher = nids.alerts.LiveTeacher (Suricata eve tail only;
#               Snort/replay teacher is research-only) — replay without --eve
#               runs the documented degraded mode;
#            (4) models/config/out paths default to this product tree;
#            (5) config.yaml wiring is NOT in V1.9's CLI yet (operational
#               config step) — explicit flags only;
#            (6) P0-1 hardening: live runs (and default replay) are
#               allocated a FRESH run-id directory under --out with a
#               latest.json pointer — evidence is never overwritten or
#               deleted; replay with an EXPLICIT --out stays an exact
#               directory (evaluation/gates contract);
#            (7) SIGTERM-race fix: the stop Event armed in cmd_live
#               BEFORE the scorer load is handed to run_live_mode — its
#               handlers set the SAME event, so a stop arriving in the
#               window between the post-load check and run_live_mode's
#               own handler installation is honored instead of lost;
#            (8) evaluate exit law: a scenario that crashed mid-run is
#               isolated to its report entry (error + run_dir) and
#               counted in scenario_errors — the command fails (exit 1)
#               but the remaining scenarios still run and
#               evaluation_report.json is still written;
#            (9) robustness (2026-09-28): _finish_pointer writes
#               latest.json via latest.json.tmp + atomic replace
#               (mirrors allocate_run_dir) — a crash mid-write can no
#               longer leave a truncated pointer that hides the run;
#           (10) A2 checkpoint (2026-09-28): live gains --checkpoint-s
#               (seconds, default 60, 0 = off) — run_live_mode
#               rewrites an atomic live_report.partial.json on that
#               interval so a run killed without a clean stop keeps its
#               summary (spec 2026-09-28 §4 A2; the final report is
#               unchanged);
#           (11) A4 archive (2026-09-28): new `archive` subcommand —
#               gzips the JSONL evidence of FINISHED runs older than
#               --older-than-days (finished = live_report.json present;
#               the latest.json target run is never touched); each
#               plain file is removed only after its .gz verifies
#               byte-for-byte (streaming sha256, constant memory);
#               --dry-run lists sizes and writes nothing (spec
#               2026-09-28 §4 A4);
#           (12) B3 known resolvers (2026-09-28): live/replay gain
#               --known-resolvers IP[,IP...] — the operator's list of
#               legitimate DNS resolvers; validated BEFORE the scorer
#               load and any run-dir allocation (an invalid list
#               prints the reason to stderr and exits 2, starting
#               nothing); omitted = the unexpected-DNS-server detector
#               stays DISABLED (spec 2026-09-28 §5 B3).

Usage:
  python3 -m nids.cli replay PCAP [PCAP...] [--eve PATH] [--out DIR]
                        [--known-resolvers IP[,IP...]]
  python3 -m nids.cli live -i IFACE [--pcap-stream FIFO] [--eve PATH]
                        [--out DIR] [--record-features]
                        [--checkpoint-s S]
                        [--known-resolvers IP[,IP...]]
  python3 -m nids.cli status  [--out DIR]
  python3 -m nids.cli doctor  [--out DIR] [--eve PATH]
  python3 -m nids.cli verify
  python3 -m nids.cli evaluate --fixtures ROOT [--scenarios S1 S2 S3]
                               [--out DIR] [--tol 0.05]
  python3 -m nids.cli refresh-manifest
  python3 -m nids.cli archive --out ROOT --older-than-days N [--dry-run]
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PRODUCT = Path(__file__).resolve().parent.parent
MODELS = PRODUCT / "models"
DEFAULT_OUT = PRODUCT / "out" / "live_runs"    # runs root (P0-1)


def _scorer():
    from .scoring import D28Scorer
    s = D28Scorer(models_dir=MODELS)
    info = s.load()
    print(f"scorer loaded (promoted models): {info}")
    return s


def _finish_pointer(runs_root, run_dir, report):
    """P0-1: augment latest.json with the run outcome (best effort).
    Only the run that OWNS the pointer (run_id match) annotates it —
    a newer run's pointer is never cross-stamped."""
    ptr_path = Path(runs_root) / "latest.json"
    try:
        if not ptr_path.is_file():
            return
        ptr = json.loads(ptr_path.read_text())
        if ptr.get("run_id") != Path(run_dir).name:
            return
        ptr["finished_utc"] = datetime.now(timezone.utc).isoformat(
            timespec="seconds")
        ptr["flows"] = report.get("flows")
        ptr["report"] = str(Path(run_dir) / "live_report.json")
        ptr_tmp = ptr_path.parent / "latest.json.tmp"
        ptr_tmp.write_text(json.dumps(ptr, indent=2) + "\n")
        ptr_tmp.replace(ptr_path)    # atomic: a crash cannot truncate
    except (OSError, ValueError):
        pass


def _known_resolvers_or_exit(args):
    """B3: parse/validate --known-resolvers BEFORE anything expensive
    happens (scorer load, run-dir allocation). Returns the validated
    frozenset, or None when the option was not given; on an invalid
    value prints the reason to stderr and returns 2 (the caller
    returns it unchanged)."""
    if getattr(args, "known_resolvers", None) is None:
        return None
    from .correlation import parse_known_resolvers
    try:
        return parse_known_resolvers([args.known_resolvers])
    except ValueError as e:
        print("nids: invalid --known-resolvers: %s" % e, file=sys.stderr)
        return 2


def cmd_replay(args):
    # B3 (delta 12): validation FIRST — an invalid list must refuse to
    # start (exit 2) without loading the scorer or littering a run dir
    resolvers = _known_resolvers_or_exit(args)
    if resolvers == 2:
        return 2
    from .alerts import LiveTeacher
    from .runtime import allocate_run_dir, run_replay
    teacher = LiveTeacher(args.eve) if args.eve else None
    out_dir = args.out or str(allocate_run_dir(DEFAULT_OUT, "replay"))
    run_replay(args.pcaps, out_dir, _scorer(), teacher=teacher,
               known_resolvers=resolvers)
    return 0   # report is on disk; a truthy return here would exit(1)


def cmd_live(args):
    # B3 (delta 12): validation BEFORE the scorer load / run dir, like
    # cmd_replay — and before the signal handlers, which are only
    # needed once the (30s) load begins
    resolvers = _known_resolvers_or_exit(args)
    if resolvers == 2:
        return 2
    import signal
    import threading
    from .alerts import LiveTeacher
    from .runtime import allocate_run_dir, run_live_mode
    teacher = LiveTeacher(args.eve)
    err_log = (args.capture_file + ".dumpcap.err"
               if args.capture_file else None)
    # #4 live-stop finding: SIGTERM must NOT hard-kill during the
    # (~30s) scorer load — install the handlers BEFORE loading and exit
    # cleanly (code 0, no restart loop) if a stop arrives mid-load.
    stop = threading.Event()

    def _bye(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _bye)
    signal.signal(signal.SIGINT, _bye)
    scorer = _scorer()                    # load (~30s) happens FIRST...
    if stop.is_set():
        print("live: stop requested during scorer load — clean exit")
        return 0
    # ...THEN the run dir + pointer are allocated: a refused/failed
    # load litters neither a run-<id> dir nor latest.json (P0-1)
    run_dir = allocate_run_dir(args.out, "live")
    report = run_live_mode(args.iface, args.pcap_stream, str(run_dir),
                           scorer, eve_path=args.eve, teacher=teacher,
                           record_features=args.record_features,
                           capture_file=args.capture_file,
                           capture_err_log=err_log,
                           stop_event=stop,
                           checkpoint_s=args.checkpoint_s,
                           known_resolvers=resolvers)
    _finish_pointer(args.out, run_dir, report)
    return 0


def cmd_status(args):
    from .runtime import status
    status(args.out)
    return 0


def cmd_doctor(args):
    from .health import format_health, health_report
    report = health_report(product_root=PRODUCT, out_dir=args.out,
                           eve_path=args.eve)
    print(format_health(report))
    return 0 if report["runtime_readiness"] == "ready" else 1


def cmd_verify(args):
    from .integrity import verify
    result = verify(PRODUCT)
    return 0 if result["verdict"] == "PASS" else 1


def cmd_evaluate(args):
    from .evaluation import run_evaluation
    rep = run_evaluation(args.fixtures, args.scenarios, args.out,
                         tol=args.tol, scorer=_scorer())
    summary = {}
    for name, r in rep["scenarios"].items():
        summary[name] = ({"error": r["error"]} if "error" in r else
                         {k: r.get(k) for k in
                          ("recall_decisions", "recall_incidents",
                           "recall_preservation", "incident_precision",
                           "incident_f1", "reduction_ratio",
                           "false_aggregation_count",
                           "false_aggregation_rate",
                           "unmatched_incidents_count", "missed_windows",
                           "regression_drift", "regression_failed")})
    print(json.dumps(summary, indent=2))
    # scenario_errors: scenarios that crashed mid-run with fixtures
    # verified (fixture drift is covered by all_fixtures_verified) —
    # the report was still written, but the command cannot exit 0.
    return 0 if (rep["all_fixtures_verified"]
                 and not rep.get("regression_failed")
                 and not rep.get("scenario_errors")) else 1


def cmd_refresh_manifest(args):
    from .integrity import refresh_manifest
    _, errors = refresh_manifest(PRODUCT)
    return 0 if not errors else 1


def cmd_archive(args):
    from .archive import archive_runs
    result = archive_runs(args.out, args.older_than_days,
                          dry_run=args.dry_run)
    print(json.dumps(result, indent=2))
    # a single file error fails the command, but every other file of
    # every other run was still archived (report on disk/print)
    return 0 if not result["errors"] else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="nids", description="V1.9 product CLI (D28 weighted fusion)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    rp = sub.add_parser("replay", help="deterministic replay over PCAPs")
    rp.add_argument("pcaps", nargs="+", metavar="PCAP")
    rp.add_argument("--eve", default=None,
                    help="eve.json to tail for teacher metadata (optional; "
                         "omitted = degraded mode)")
    rp.add_argument("--out", default=None,
                    help="exact output directory (default: a fresh "
                         "run-<id> dir under %s)" % DEFAULT_OUT)
    rp.add_argument("--known-resolvers", default=None,
                    help="B3: comma-separated IPs of the legitimate "
                         "DNS resolvers (operator list; validated "
                         "before start); omitted = the unexpected-"
                         "DNS-server detector is disabled")

    lv = sub.add_parser("live", help="live mode on an interface")
    lv.add_argument("-i", "--iface", required=True)
    lv.add_argument("--pcap-stream", default=None,
                    help="FIFO producer instead of dumpcap (D21)")
    lv.add_argument("--capture-file", default=None,
                    help="F3: dumpcap writes this pcap FILE and the run "
                         "tails it (no burst drops; recommended). Default: "
                         "dumpcap stdout pipe")
    lv.add_argument("--eve", required=True, help="Suricata eve.json (D20)")
    lv.add_argument("--out", default=str(DEFAULT_OUT),
                    help="runs root: each live run gets a fresh "
                         "run-<id> dir + latest.json pointer (P0-1)")
    lv.add_argument("--record-features", action="store_true")
    lv.add_argument("--checkpoint-s", type=float, default=60,
                    help="A2: seconds between atomic live_report."
                         "partial.json checkpoints (default 60; "
                         "0 disables)")
    lv.add_argument("--known-resolvers", default=None,
                    help="B3: comma-separated IPs of the legitimate "
                         "DNS resolvers (operator list; validated "
                         "before start); omitted = the unexpected-"
                         "DNS-server detector is disabled")

    st = sub.add_parser("status", help="last run summary")
    st.add_argument("--out", default=str(DEFAULT_OUT))

    dr = sub.add_parser("doctor", help="health report (CONTRACTS §2)")
    dr.add_argument("--out", default=str(DEFAULT_OUT))
    dr.add_argument("--eve", default=None)

    vf = sub.add_parser("verify", help="product integrity verification (P1-P8)")

    ev = sub.add_parser(
        "evaluate", help="score aggregation vs D27 truth (S1-S3)")
    ev.add_argument("--fixtures", required=True,
                    help="v19-injection-benchmark/out directory")
    ev.add_argument("--scenarios", nargs="+", default=["S1", "S2", "S3"])
    ev.add_argument("--out", default=str(PRODUCT / "out" / "eval"))
    ev.add_argument("--tol", type=float, default=0.05)

    rf = sub.add_parser(
        "refresh-manifest",
        help="re-pin runtime source SHAs (loud, existing entries only)")

    ar = sub.add_parser(
        "archive",
        help="gzip the JSONL evidence of finished, old runs (A4: "
             "archive, never delete unverified data)")
    ar.add_argument("--out", default=str(DEFAULT_OUT),
                    help="runs root whose run-<id> children are "
                         "considered (default: %s)" % DEFAULT_OUT)
    ar.add_argument("--older-than-days", type=float, required=True,
                    help="archive only runs whose live_report.json is "
                         "older than this many days (float)")
    ar.add_argument("--dry-run", action="store_true",
                    help="list what would be archived; write and "
                         "remove nothing")

    args = ap.parse_args(argv)
    return {"replay": cmd_replay, "live": cmd_live, "status": cmd_status,
            "doctor": cmd_doctor, "verify": cmd_verify,
            "evaluate": cmd_evaluate,
            "refresh-manifest": cmd_refresh_manifest,
            "archive": cmd_archive}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main() or 0)
