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
#               stays DISABLED (spec 2026-09-28 §5 B3);
#           (13) B4 triage (2026-09-28): live/replay gain --triage
#               FILE — the operator's allow/IOC triage rules
#               (nids.triage.load_triage), validated BEFORE the scorer
#               load and any run-dir allocation (an invalid file
#               prints the reason to stderr and exits 2, starting
#               nothing; omitted = the layer is DISABLED and every
#               output stays byte-identical). New OFFLINE subcommand
#               `triage-sim --triage FILE --runs ROOT [--json]`:
#               read-only simulation over recorded runs — deduped
#               decisions per run, per-rule converted counts and
#               totals with their % of uncertain / uncertain+normal,
#               runs whose only decisions file is .gz listed as
#               skipped; writes nothing (spec 2026-09-28 §5 B4);
#           (14) B5 analyst queue (2026-09-29): new OFFLINE READ-ONLY
#               subcommand `queue [--run DIR | --out ROOT] [--top N]
#               [--min-fused X] [--json]` — streams one run's
#               decisions.jsonl(.gz) (nids.queue.build_queue), groups
#               the route=uncertain decisions by service endpoint
#               (correlation._pair_identity), attaches the run's
#               beacon_pair / dns_unexpected_server / sweep_event and
#               triage.jsonl annotations, and prints the ranked queue
#               (beacon/DNS-annotated endpoints first, fully
#               allow-triaged groups last, marked BENIGN) — the
#               dnscat2 tunnel is the first row an analyst sees;
#               --out resolves the active run through latest.json;
#               exit 2 when the run has no decisions file; NEVER
#               writes anything (spec 2026-09-28 §5 B5).
#           (15) lab-eval (2026-09-30): new OFFLINE audit subcommand
#               `lab-eval --labels FILE [--out DIR] [--tol S] [--json]`
#               — scores a USER-captured lab attack matrix (pcaps +
#               attacker-IP/window labels, nids.labeval) into
#               detection-rate / time-to-detect / false-positive rows;
#               fresh deterministic replay per labeled entry; an
#               invalid labels file prints the reason and exits 2
#               BEFORE the scorer load or any replay; an entry whose
#               replay crashed is recorded as an error row and fails
#               the command (exit 1) without blocking the others.
#               Additive audit tooling: the frozen detector, its
#               artifacts and every product output path are untouched
#               (spec: docs/superpowers/specs/2026-09-30-lab-attack-
#               evaluation-design.md);
#           (16) B6 incident syslog sink (2026-10-03): live/replay
#               gain --syslog PATH — the local syslog socket (e.g.
#               /dev/log) that receives ONE message (JSON body) per
#               closed incident (nids.sink.IncidentSyslogSink,
#               facility LOG_USER, level WARNING); the PATH is
#               validated/constructed BEFORE the scorer load and any
#               run-dir allocation (an unusable socket prints the
#               reason to stderr and exits 2, starting nothing);
#               omitted = the sink is DISABLED and every output stays
#               byte-identical (enabled runs add an `alert_sink` block
#               to live_report.json) (spec 2026-09-28 §5 B6);
#           (17) D37/D38 incident gate (2026-10-06): live/replay gain
#               --gate-mm-floor X / --gate-mcast / --gate-mode
#               {shadow,enforce} (default shadow) — an optional
#               post-detection IncidentGate (nids.gate) that picks
#               which attack decisions become incidents; validated
#               BEFORE the scorer load and any run-dir allocation
#               (invalid values and a bare --gate-mode print the
#               reason to stderr and exit 2, starting nothing; no rule
#               flag = the gate is DISABLED, byte-identical outputs).
#               New OFFLINE READ-ONLY subcommand `gate-sim --runs ROOT
#               [--mm-floor X] [--mcast] [--json]`: streams every
#               run's deduped attack decisions, applies the gate
#               exactly as the runtime would, and replays them through
#               the REAL AlertAggregator twice (ungated vs gated-
#               withheld, in a throwaway temp dir) — reporting
#               would-drops per rule, incidents ungated -> gated with
#               the reduction % and the top would-drop services;
#               writes nothing (spec docs/superpowers/specs/
#               2026-10-06-incident-gate-proposals.md);
#           (18) V1.10 capture-interface selection (2026-10-06): live
#               gains `-i auto` — the capture interface is the one
#               carrying the IPv4 default route (nids.netiface:
#               lowest metric, ties by name, virtual/container
#               interfaces excluded), resolved AFTER the scorer load
#               (fresh choice) and BEFORE any run-dir allocation
#               (nothing resolves -> "nids: -i auto: no default-route
#               interface" on stderr and exit 2, starting nothing;
#               systemd Restart=on-failure retries). New
#               --iface-follow-s N (float, default 30 under auto,
#               refused exit 2 without -i auto, 0 disables): a daemon
#               watcher re-resolves every N s and, on a DIFFERENT
#               non-None interface on 2 consecutive checks (debounce),
#               writes ONE iface_changed loop event, stops the run
#               through the normal clean path and makes cmd_live
#               return exit 75 — the systemd restart lands on the new
#               interface. Every live run writes ONE iface_selected
#               loop event at start; -i auto runs add a `capture`
#               block to live_report.json (explicit -i keeps the
#               report byte-identical). New subcommand `iface`:
#               prints the resolved interface (exit 1 + message when
#               none). Contract: PRODUCT_CONTRACTS.md section 8.3;
#           (19) corr-sim (2026-10-06): new OFFLINE READ-ONLY
#               subcommand `corr-sim --runs ROOT [--known-resolvers
#               IP[,IP...]] [--attack-ip IP ...] [--attack-span IP
#               START END ...] [--json]` — replays every run's deduped
#               decisions through a FRESH CorrelationChannel +
#               AlertAggregator(enrich=channel.enrich_incident) in a
#               throwaway temp dir, wired exactly as the runtime
#               (attack verdicts to the aggregator, EVERY decision to
#               the channel, channel drained before the aggregator —
#               F2), reporting per run and in totals: incidents,
#               demotions by D30 rule (burst_repeat /
#               long_persistent), corroborated_exempt, correlation
#               record counts by type, and KNOWN-ATTACK incidents
#               (incident src/dst in --attack-ip, or in an
#               --attack-span IP whose [first_seen, last_seen]
#               overlaps START..END; START/END take "YYYY-MM-DD HH:MM"
#               in the machine's local time zone or epoch seconds)
#               split shown vs demoted — the corroboration amendment's
#               gate harness (zero demoted known-attack incidents).
#               Run universe: the shared sim law (_sim_run_dirs) plus
#               any other immediate child directory holding
#               decisions.jsonl — the lab-capture replays live in
#               attack-NAMED dirs (out/gate-test/<attack>/), not run-*
#               ones. Invalid arguments exit 2 before any reading;
#               nothing is ever written under --runs (spec
#               docs/superpowers/specs/2026-09-19-temporal-correlation-
#               design.md, corroboration amendment section);
#           (20) XAI --explain (2026-10-07): replay/live gain
#               --explain (store_true — nothing to validate) — passed
#               through to run_replay/run_live_mode; the runtime adds
#               an exact live explanation block to ATTACK decisions,
#               the aggregator rolls those into the incident
#               `explanation`, and live_report.json gains an `explain`
#               block, ONLY when the flag is given (omitted = every
#               output stays byte-identical; spec
#               docs/superpowers/specs/2026-10-07-xai-design.md §5);
#           (21) XAI explain (2026-10-07): new OFFLINE READ-ONLY
#               subcommand `explain --run DIR (--key KEY | --incident
#               INC-ID) [--per-detector] [--json]` — grouped-Shapley
#               family attribution (nids.xai) for ONE recorded decision
#               (x_raw via --record-features) or an incident's first 20
#               decision keys, over the detector's OWN training rows
#               (§6.0 adapter); reports the recorded fused vs the batch
#               attribution value fx and their difference, phi ± 95% CI
#               per family with order-unresolved marking, the §6.3
#               nearest-normal description, the §6.4 faithfulness
#               sanity check (never changes an exit path), and the §6.2
#               "what the numbers mean" header. Refusals (argument
#               combination; missing run dir / decisions file; unknown
#               key/incident; missing x_raw; wrong x_raw length) exit 2
#               BEFORE the scorer load; an additivity failure prints
#               the report and exits 1; nothing is ever written under
#               --run (spec §6);
#           (22) XAI explain --global (2026-10-07): `explain` gains
#               `--runs ROOT --global [--sample N] [--by
#               service|reason]` — a seeded reservoir sample
#               (Algorithm R, SEED_GLOBAL, constant memory) of the
#               corr-sim run universe's attack decisions WITH a usable
#               x_raw (59 features; per run the FIRST emission per key
#               wins), each explained by nids.xai.explain_decision and
#               the exact LiveExplainer multimodz top-1, grouped per
#               service (dst_ip:dst_port/proto) or reason: count,
#               pooled family phi ± 95% CI (xai.pooled_families — the
#               incident aggregation law, now shared from nids.xai),
#               the exact multimodz top-1 tally and the faithful
#               fraction; the top 15 groups by count (ties by name).
#               Refusals (exit 2, "nids: explain: " on stderr, BEFORE
#               the scorer load): --global requires --runs and forbids
#               --run/--key/--incident/--per-detector; --runs requires
#               --global; --sample < 1; --runs not a directory; an
#               empty READABLE universe (.gz-only runs are listed as
#               skipped and never read — the sims' law). Exit 0
#               success, 1 additivity failure (report printed first),
#               2 refusal; read-only, nothing is ever written under
#               --runs (spec §6.5);
#           (23) V1.11 application logging (2026-10-11): EVERY
#               subcommand gains the shared log flags (--log-level
#               [--log-debug/--log-trace/--log-file-max-mb/
#               --log-file-backups/--no-log-file], one argparse
#               parent); main() configures the app log (flag > env
#               NIDS_LOG_* > default INFO; an unknown level is the
#               contract refusal `nids: invalid --log-level: …`,
#               exit 2, before anything starts), logs cli.start/
#               cli.exit, and shutdown()s the log in finally;
#               replay/live attach the rotating <run_dir>/app.jsonl
#               the moment the run dir exists (refusals still start
#               NOTHING — P0-1). Logs go to stderr only; stdout of
#               every command is unchanged, and no score, verdict,
#               route or run file is affected (contract §10; spec
#               docs/superpowers/specs/2026-10-11-application-
#               logging-design.md).
#           (24) rule channel (2026-10-13, product change list items
#               2-5): replay/live gain --rules (Suricata eve alerts
#               that pass the product policy + optional Zeek notices
#               become incidents; nids.rules), --zeek-notice PATH (a
#               Zeek JSON notice.log to tail; requires --rules) and
#               --d28-role {alerting,advisory} (advisory requires
#               --rules: D28 still scores and writes decisions but
#               never opens an incident; it ranks rule incidents).
#               Refusals exit 2 before the scorer load. Without
#               --rules every output is byte-identical.

Usage:
  python3 -m nids.cli replay PCAP [PCAP...] [--eve PATH] [--out DIR]
                        [--known-resolvers IP[,IP...]] [--triage FILE]
                        [--syslog PATH] [--gate-mm-floor X]
                        [--gate-mcast] [--gate-mode {shadow,enforce}]
                        [--explain] [--rules [--zeek-notice PATH]
                        [--d28-role {alerting,advisory}]]
  python3 -m nids.cli live -i IFACE|auto [--pcap-stream FIFO]
                        [--eve PATH] [--out DIR] [--record-features]
                        [--checkpoint-s S] [--iface-follow-s S]
                        [--known-resolvers IP[,IP...]] [--triage FILE]
                        [--syslog PATH] [--gate-mm-floor X]
                        [--gate-mcast] [--gate-mode {shadow,enforce}]
                        [--explain] [--rules [--zeek-notice PATH]
                        [--d28-role {alerting,advisory}]]
  python3 -m nids.cli status  [--out DIR]
  python3 -m nids.cli doctor  [--out DIR] [--eve PATH]
  python3 -m nids.cli verify
  python3 -m nids.cli iface
  python3 -m nids.cli evaluate --fixtures ROOT [--scenarios S1 S2 S3]
                               [--out DIR] [--tol 0.05]
  python3 -m nids.cli refresh-manifest
  python3 -m nids.cli archive --out ROOT --older-than-days N [--dry-run]
  python3 -m nids.cli triage-sim --triage FILE --runs ROOT [--json]
  python3 -m nids.cli gate-sim --runs ROOT [--mm-floor X] [--mcast]
                        [--triage FILE] [--json]
  python3 -m nids.cli corr-sim --runs ROOT [--known-resolvers IP[,IP...]]
                        [--attack-ip IP ...] [--attack-span IP START END
                        ...] [--json]
  python3 -m nids.cli queue [--run DIR | --out ROOT] [--top N]
                        [--min-fused X] [--json]
  python3 -m nids.cli lab-eval --labels FILE [--out DIR] [--tol S]
                        [--json]
  python3 -m nids.cli explain --run DIR (--key KEY | --incident INC-ID)
                        [--per-detector] [--json]
  python3 -m nids.cli explain --runs ROOT --global [--sample N]
                        [--by service|reason] [--json]
"""
import argparse
import contextlib
import ipaddress
import json
import logging
import math
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PRODUCT = Path(__file__).resolve().parent.parent
MODELS = PRODUCT / "models"
DEFAULT_OUT = PRODUCT / "out" / "live_runs"    # runs root (P0-1)

# explicit name: under `python -m nids.cli` __name__ is "__main__",
# which sits outside the app logger tree and would be dropped
log = logging.getLogger("nids.cli")

# V1.11: subcommands that START A RUN — the only ones whose lifecycle
# (cli.start/cli.exit) narrates at INFO. Every other subcommand is an
# interactive operator call: its lifecycle records exist for DEBUG
# sessions, never on the default terminal.
RUN_COMMANDS = ("live", "replay")


def _lifecycle_level(cmd):
    """INFO for the run commands, DEBUG for every other subcommand —
    `nids status`/`verify`/the sims must not print log lines to the
    operator's terminal at the default level (review fix 2026-10-11)."""
    return logging.INFO if cmd in RUN_COMMANDS else logging.DEBUG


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


def _triage_rules_or_exit(args):
    """B4: load/validate --triage BEFORE anything expensive happens
    (scorer load, run-dir allocation) — same refusal law as B3. An
    invalid file (TriageConfigError/OSError/JSON error) prints the
    reason to stderr and returns 2; omitted = the layer is DISABLED
    (None flows through and every output stays byte-identical)."""
    if getattr(args, "triage", None) is None:
        return None
    from .triage import load_triage
    try:
        return load_triage(args.triage)
    except (ValueError, OSError) as e:   # TriageConfigError is a ValueError
        print("nids: invalid --triage: %s" % e, file=sys.stderr)
        return 2


def _syslog_sink_or_exit(args):
    """B6: construct the incident syslog sink BEFORE anything expensive
    happens (scorer load, run-dir allocation) — same refusal law as B3/
    B4. An unusable --syslog PATH (missing/dead socket) prints the
    reason to stderr and returns 2; omitted = the sink is DISABLED
    (None flows through and every output stays byte-identical)."""
    if getattr(args, "syslog", None) is None:
        return None
    from .sink import IncidentSyslogSink
    try:
        return IncidentSyslogSink(args.syslog)
    except (ValueError, OSError) as e:
        print("nids: invalid --syslog: %s" % e, file=sys.stderr)
        return 2


def _gate_or_exit(args, required=False):
    """D37/D38: construct the IncidentGate BEFORE anything expensive
    happens (scorer load, run-dir allocation) — same refusal law as
    B3/B4/B6. Returns the gate, None when DISABLED, or 2 after
    printing the reason to stderr.
    - replay/live: no rule flag = the gate is disabled (None — every
      output stays byte-identical). A bare --gate-mode (no rule flag)
      is REFUSED: a mode with no rule silently does nothing, and an
      operator must never believe a control is active when it is not.
    - gate-sim (required=True): at least one of --mm-floor/--mcast is
      required — a sim without a rule has nothing to report."""
    if hasattr(args, "gate_mm_floor"):    # replay/live flags
        mm_floor = args.gate_mm_floor
        mcast = bool(args.gate_mcast)
        mode = args.gate_mode
    else:                                 # gate-sim flags (shadow only)
        mm_floor = getattr(args, "mm_floor", None)
        mcast = bool(getattr(args, "mcast", False))
        mode = None
    if mm_floor is None and not mcast:
        if required:
            print("nids: gate-sim needs a rule: give --mm-floor "
                  "and/or --mcast", file=sys.stderr)
            return 2
        if mode is not None:
            print("nids: invalid --gate-mode: a mode without a rule "
                  "flag (--gate-mm-floor/--gate-mcast) enables "
                  "nothing", file=sys.stderr)
            return 2
        return None
    from .gate import IncidentGate
    try:
        return IncidentGate(mm_floor=mm_floor, mcast=mcast,
                            mode=mode or "shadow")
    except ValueError as e:   # GateConfigError is a ValueError
        print("nids: invalid --gate-mm-floor/--gate-mcast/--gate-mode:"
              " %s" % e, file=sys.stderr)
        return 2


def _log_parent():
    """V1.11 (delta 23, spec §7): the shared log-flag argparse parent,
    passed via parents=[...] to EVERY sub.add_parser — every nids
    subcommand accepts the same six flags. --log-level defaults to
    None (never INFO) so the NIDS_LOG_LEVEL env fallback can apply:
    precedence is flag > env > default."""
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--log-level", default=None, metavar="LEVEL",
                   help="app log level for every nids.* logger (env: "
                        "NIDS_LOG_LEVEL; default INFO); an unknown "
                        "level refuses to start")
    p.add_argument("--log-debug", default=None, metavar="A,B,C",
                   help="comma-separated loggers (prefix match, e.g. "
                        "nids.capture) forced to DEBUG (env: "
                        "NIDS_LOG_DEBUG)")
    p.add_argument("--log-trace", action="store_true",
                   help="enable per-flow nids.flow.trace records "
                        "(env: NIDS_LOG_TRACE=1)")
    p.add_argument("--log-file-max-mb", type=int, default=50,
                   help="app.jsonl rotation size in MB (default 50)")
    p.add_argument("--log-file-backups", type=int, default=5,
                   help="rotated app.jsonl.N files kept (default 5)")
    p.add_argument("--no-log-file", action="store_true",
                   help="log to stderr only; no app.jsonl in the "
                        "run dir")
    return p


def _json_safe_args(args):
    """vars(args) minus non-JSON values — the cli.start `args` field
    records the effective configuration and must stay schema-clean
    (logsetup would repr()-fall back anyway; only real values belong)."""
    safe = (bool, int, float, str, type(None), list)
    return {k: v for k, v in vars(args).items() if isinstance(v, safe)}


def _configure_logging(args):
    """V1.11: resolve flag > env (NIDS_LOG_*) > default and install
    the app logging tree BEFORE the dispatch (spec §4.1, §7). An
    invalid level is the contract refusal — `nids: invalid
    --log-level: …` on stderr, exit 2 — and happens before any run
    dir or log file exists (P0-1). Returns 2 on refusal, else None."""
    from . import logsetup
    try:
        level, debug_modules, trace = logsetup.resolve_options(
            args.log_level, args.log_debug, args.log_trace, os.environ)
        logsetup.configure("nids", level=level,
                           debug_modules=debug_modules, trace=trace,
                           file_enabled=not args.no_log_file,
                           max_mb=args.log_file_max_mb,
                           backups=args.log_file_backups)
    except ValueError as e:
        print("nids: invalid --log-level: %s" % e, file=sys.stderr)
        return 2
    return None


def _attach_run_dir(run_dir, mode):
    """V1.11: attach the rotating app.jsonl the moment the run dir is
    known and log run.attached — records from here on carry
    run_id/mode; everything before this point starts NO file (P0-1:
    refusals leave no litter)."""
    from . import logsetup
    run_dir = Path(run_dir)
    logsetup.attach_run_dir(run_dir, run_dir.name, mode)
    log.info("run dir attached", extra=logsetup.ev(
        "run.attached", run_dir=str(run_dir)))


def _rules_opts_or_exit(args):
    """Delta 24: validate the rule-channel flags BEFORE the scorer load.
    Returns None (channel disabled), 2 (refused; message on stderr) or
    the options dict for _rule_channel()."""
    from .rules import D28_ROLES
    enabled = bool(getattr(args, "rules", False))
    role = getattr(args, "d28_role", None) or "alerting"
    notice = getattr(args, "zeek_notice", None)
    if role not in D28_ROLES:
        print("nids: invalid --d28-role: %r (alerting|advisory)" % role,
              file=sys.stderr)
        return 2
    if not enabled:
        if role != "alerting":
            print("nids: invalid --d28-role advisory: requires --rules "
                  "(nothing else would open an incident)",
                  file=sys.stderr)
            return 2
        if notice:
            print("nids: invalid --zeek-notice: requires --rules",
                  file=sys.stderr)
            return 2
        return None
    return {"d28_role": role, "zeek_notice": notice}


def _rule_channel(opts, scorer, live):
    """Build the RuleChannel once the scorer (its taus) is loaded. Live
    channels drop alerts that predate the run (the eve.json backlog);
    replay accepts every alert and reads notice.log from its start."""
    if opts is None:
        return None
    from .rules import RuleChannel, live_min_ts
    return RuleChannel(zeek_notice=opts["zeek_notice"],
                       d28_role=opts["d28_role"],
                       min_ts=live_min_ts() if live else None,
                       tau_att=scorer.tau["att"],
                       tau_norm=scorer.tau["norm"],
                       notice_from_start=not live)


def cmd_replay(args):
    # B3/B4/B6 + D37/D38 (deltas 12/13/16/17): validation FIRST — an
    # invalid list, triage file, syslog socket or gate config must
    # refuse to start (exit 2) without loading the scorer or littering
    # a run dir
    resolvers = _known_resolvers_or_exit(args)
    if resolvers == 2:
        return 2
    triage = _triage_rules_or_exit(args)
    if triage == 2:
        return 2
    syslog = _syslog_sink_or_exit(args)
    if syslog == 2:
        return 2
    gate = _gate_or_exit(args)
    if gate == 2:
        return 2
    rules_opts = _rules_opts_or_exit(args)
    if rules_opts == 2:
        return 2
    from .alerts import LiveTeacher
    from .runtime import allocate_run_dir, run_replay
    teacher = LiveTeacher(args.eve) if args.eve else None
    out_dir = args.out or str(allocate_run_dir(DEFAULT_OUT, "replay"))
    _attach_run_dir(out_dir, "replay")
    scorer = _scorer()
    run_replay(args.pcaps, out_dir, scorer, teacher=teacher,
               known_resolvers=resolvers, triage=triage, syslog=syslog,
               gate=gate,
               rules=_rule_channel(rules_opts, scorer, live=False),
               # getattr: argparse store_true defaults to False; the
               # fallback keeps Namespace callers predating --explain
               # working (same law as --iface-follow-s)
               explain=getattr(args, "explain", False))
    return 0   # report is on disk; a truthy return here would exit(1)


def cmd_live(args):
    # B3/B4/B6 + D37/D38 (deltas 12/13/16/17): validation BEFORE the
    # scorer load / run dir, like cmd_replay — and before the signal
    # handlers, which are only needed once the (30s) load begins
    resolvers = _known_resolvers_or_exit(args)
    if resolvers == 2:
        return 2
    triage = _triage_rules_or_exit(args)
    if triage == 2:
        return 2
    syslog = _syslog_sink_or_exit(args)
    if syslog == 2:
        return 2
    gate = _gate_or_exit(args)
    if gate == 2:
        return 2
    rules_opts = _rules_opts_or_exit(args)
    if rules_opts == 2:
        return 2
    # V1.10 (delta 18): --iface-follow-s is an -i auto-only flag —
    # refused (exit 2, BEFORE the scorer load) otherwise; default 30 s
    # under auto, disabled (0) under an explicit -i. A negative or
    # non-finite value is an operator error, refused like one.
    iface_auto = args.iface == "auto"
    from .netiface import DEFAULT_FOLLOW_S
    follow_s = getattr(args, "iface_follow_s", None)
    if follow_s is not None and not iface_auto:
        print("nids: invalid --iface-follow-s: only valid with "
              "-i auto", file=sys.stderr)
        return 2
    # NaN fails >= 0; inf must be refused explicitly (2026-10-07
    # review fix): Event.wait(inf) raises OverflowError, killing the
    # follow watcher while the run looks armed
    if follow_s is not None and not (follow_s >= 0
                                     and math.isfinite(follow_s)):
        print("nids: invalid --iface-follow-s: must be a finite value "
              ">= 0 (0 disables)", file=sys.stderr)
        return 2
    if follow_s is None:
        follow_s = DEFAULT_FOLLOW_S if iface_auto else 0.0
    import signal
    import threading
    from . import logsetup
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
        log.info("stop requested during scorer load — clean exit",
                 extra=logsetup.ev("live.stop_during_load"))
        if syslog is not None:
            syslog.stop()      # sink thread/socket opened at validation
        return 0
    # V1.10 (delta 18): -i auto resolves the interface HERE — after
    # the load (fresh choice) and BEFORE any run-dir allocation:
    # nothing resolving exits 2 with no litter (P0-1) and systemd's
    # Restart=on-failure retries until a link carries the route.
    if iface_auto:
        from .netiface import resolve_default_iface
        iface = resolve_default_iface()
        if iface is None:
            print("nids: -i auto: no default-route interface",
                  file=sys.stderr)
            if syslog is not None:
                syslog.stop()
            return 2
    else:
        iface = args.iface
    # ...THEN the run dir + pointer are allocated: a refused/failed
    # load litters neither a run-<id> dir nor latest.json (P0-1)
    run_dir = allocate_run_dir(args.out, "live")
    _attach_run_dir(run_dir, "live")
    report = run_live_mode(iface, args.pcap_stream, str(run_dir),
                           scorer, eve_path=args.eve, teacher=teacher,
                           record_features=args.record_features,
                           capture_file=args.capture_file,
                           capture_err_log=err_log,
                           stop_event=stop,
                           checkpoint_s=args.checkpoint_s,
                           known_resolvers=resolvers, triage=triage,
                           syslog=syslog, gate=gate,
                           explain=getattr(args, "explain", False),
                           rules=_rule_channel(rules_opts, scorer,
                                               live=True),
                           iface_meta={"iface": iface,
                                       "mode": "auto" if iface_auto
                                       else "explicit",
                                       "follow_s": follow_s})
    _finish_pointer(args.out, run_dir, report)
    # V1.10 (delta 18): a debounced default-route move ended the run
    # through the clean path — exit 75 (EX_TEMPFAIL) so systemd's
    # Restart=on-failure brings the service back ON the new interface.
    # ONLY an -i auto run can switch: an explicit -i never returns 75,
    # whatever a report might claim.
    if iface_auto and (report.get("capture") or {}).get("switched_to"):
        return 75
    # 2026-10-07 review fix: under -i auto a capture producer that DIED
    # (no operator stop — e.g. the USB adapter was unplugged, dumpcap
    # exits before the 2-check follow debounce can confirm a move) is
    # the same "interface went away" event: exit 75 so systemd's
    # Restart=on-failure re-resolves. A clean 0 here left the service
    # stopped for good. Explicit -i keeps its exit law unchanged.
    if iface_auto and (report.get("ingest") or {}).get("producer_exited"):
        return 75
    return 0


def cmd_status(args):
    from .runtime import status
    status(args.out)
    return 0


def cmd_iface(args):
    """V1.10 (delta 18): print the interface carrying the IPv4 default
    route — the standalone -i auto resolution for operators and
    pre-flight checks. Exit 1 with a message when nothing resolves."""
    from .netiface import resolve_default_iface
    iface = resolve_default_iface()
    if iface is None:
        print("nids: no default-route interface", file=sys.stderr)
        return 1
    print(iface)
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


def _sim_run_dirs(runs_root):
    """The sim's run universe: immediate run-* children of ROOT
    (sorted, for deterministic output) plus ROOT itself when it holds
    a decisions.jsonl (legacy pre-P0-1 layout)."""
    root = Path(runs_root)
    out = []
    if (root / "decisions.jsonl").is_file():
        out.append(root)
    out.extend(p for p in sorted(root.glob("run-*")) if p.is_dir())
    return out


def _wall_date(wall):
    """A decision's own wall-clock UTC date (B4 expiry law: each
    decision is judged on the day it was decided, so a replay of old
    runs behaves exactly like the original run did)."""
    try:
        return datetime.fromtimestamp(float(wall),
                                      timezone.utc).date()
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _triage_sim(rules, runs_root):
    """B4: offline, read-only simulation of a triage file over the
    recorded runs under ROOT. Streams every decisions.jsonl (constant
    memory), deduplicates flow keys per run (first line wins — old
    runs contain duplicate emissions, see spec §4 A1) and applies
    evaluate exactly as the runtime would. Runs with only
    decisions.jsonl.gz are listed as skipped, never read. Writes
    nothing."""
    per_rule = {e.id: {"kind": e.kind, "matched": 0,
                       "to_confident_normal": 0,
                       "to_confident_attack": 0,
                       "allowlisted_attack": 0, "_runs": set()}
                for e in rules.entries}
    totals = {"decisions": 0, "uncertain": 0, "uncertain_normal": 0,
              "allow_converted": 0, "ioc_converted": 0,
              "duplicates_suppressed": 0}
    runs = []
    skipped = []
    for run_dir in _sim_run_dirs(runs_root):
        dec = run_dir / "decisions.jsonl"
        if not dec.is_file():
            if (run_dir / "decisions.jsonl.gz").is_file():
                skipped.append(run_dir.name or str(run_dir))
            continue
        name = run_dir.name or str(run_dir)
        seen = set()
        n_dec = 0
        n_dup = 0
        with open(dec, "r") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                k = rec.get("key")
                if k in seen:            # first emission wins (A1)
                    n_dup += 1
                    continue
                seen.add(k)
                n_dec += 1
                route = rec.get("route")
                verdict = rec.get("verdict")
                if route == "uncertain":
                    totals["uncertain"] += 1
                    if verdict == "normal":
                        totals["uncertain_normal"] += 1
                today = _wall_date(rec.get("decision_wall_ts")) \
                    or rules.load_today
                res = rules.evaluate(rec, today)
                if res is None:
                    continue
                st = per_rule[res["rule_id"]]
                st["matched"] += 1
                st["_runs"].add(name)
                if res["kind"] == "ioc":
                    st["to_confident_attack"] += 1
                    totals["ioc_converted"] += 1
                elif res.get("tag") == "allowlisted_attack":
                    st["allowlisted_attack"] += 1
                elif res["triage_route"] == "confident_normal":
                    st["to_confident_normal"] += 1
                    totals["allow_converted"] += 1
        runs.append({"run": name, "decisions": n_dec,
                     "duplicates_suppressed": n_dup})
        totals["decisions"] += n_dec
        totals["duplicates_suppressed"] += n_dup
    rules_out = {}
    for eid, st in per_rule.items():
        st = dict(st)
        st["runs"] = sorted(st.pop("_runs"))
        rules_out[eid] = st
    n_unc = totals["uncertain"]
    n_un = totals["uncertain_normal"]
    totals["allow_pct_of_uncertain"] = (
        round(totals["allow_converted"] * 100.0 / n_unc, 2)
        if n_unc else None)
    totals["ioc_pct_of_uncertain_normal"] = (
        round(totals["ioc_converted"] * 100.0 / n_un, 2)
        if n_un else None)
    return {"runs": runs, "skipped": skipped, "rules": rules_out,
            "totals": totals}


def _print_sim(res):
    for r in res["runs"]:
        print("run %s: %d decisions (%d duplicates suppressed)"
              % (r["run"], r["decisions"], r["duplicates_suppressed"]))
    for eid, st in res["rules"].items():
        print("rule %s [%s]:" % (eid, st["kind"]))
        print("  matched               %d" % st["matched"])
        print("  -> confident_normal   %d" % st["to_confident_normal"])
        print("  -> confident_attack   %d" % st["to_confident_attack"])
        print("  allowlisted_attack    %d" % st["allowlisted_attack"])
        print("  runs: %s" % (", ".join(st["runs"]) or "-"))
    t = res["totals"]
    print("totals:")
    print("  decisions %d (duplicates suppressed %d)"
          % (t["decisions"], t["duplicates_suppressed"]))
    print("  uncertain %d  uncertain+normal %d"
          % (t["uncertain"], t["uncertain_normal"]))
    print("  allow converted %d (%s%% of uncertain)"
          % (t["allow_converted"], t["allow_pct_of_uncertain"]))
    print("  ioc converted %d (%s%% of uncertain+normal)"
          % (t["ioc_converted"], t["ioc_pct_of_uncertain_normal"]))
    if res["skipped"]:
        print("skipped (decisions.jsonl.gz only): %s"
              % ", ".join(res["skipped"]))


def cmd_triage_sim(args):
    # B4 (delta 13): the same refusal law as live/replay — an invalid
    # file prints the reason and exits 2 before any reading starts
    triage = _triage_rules_or_exit(args)
    if triage == 2:
        return 2
    res = _triage_sim(triage, args.runs)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        _print_sim(res)
    return 0


def _reduction_pct(ungated, gated):
    """Incident reduction % (gated vs ungated); None when nothing was
    ungated (no reduction to speak of)."""
    return round((ungated - gated) * 100.0 / ungated, 2) if ungated \
        else None


def _gate_sim(gate, runs_root, rules=None):
    """D37/D38: offline, read-only simulation of the incident gate over
    the recorded runs under ROOT — the run universe, dedup and skip law
    of triage-sim (_sim_run_dirs, first emission wins). Every run's
    deduped attack decisions are replayed through the REAL
    AlertAggregator TWICE — once ungated, once with the gate's matches
    withheld — inside a throwaway temp dir (never under ROOT), so the
    incident counts measure exactly what enforce would have changed.
    The gate itself is applied exactly as the runtime would. Only
    bounded aggregates are kept: per-run counters, per-rule service
    counters for the top-10 and the aggregators' own open-incident
    state. rules (a TriageRules or None): when given, an attack
    decision triage matches as ioc is known-bad and bypasses the gate,
    exactly as the runtime does (2026-10-07 review fix). Writes
    nothing."""
    from .aggregation import AlertAggregator
    top = {r: {} for r in ("mm_floor", "mcast")}   # rule -> service n
    totals = {"attack_decisions": 0,
              "would_drop": {"mm_floor": 0, "mcast": 0},
              "incidents_ungated": 0, "incidents_gated": 0}
    runs = []
    skipped = []
    for run_dir in _sim_run_dirs(runs_root):
        dec = run_dir / "decisions.jsonl"
        if not dec.is_file():
            if (run_dir / "decisions.jsonl.gz").is_file():
                skipped.append(run_dir.name or str(run_dir))
            continue
        name = run_dir.name or str(run_dir)
        seen = set()
        n_dec = 0
        n_atk = 0
        drops = {"mm_floor": 0, "mcast": 0}
        with tempfile.TemporaryDirectory() as sim_td:
            ungated = AlertAggregator(Path(sim_td) / "ungated.jsonl")
            gated = AlertAggregator(Path(sim_td) / "gated.jsonl")
            with open(dec, "r") as fh:
                for line in fh:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    k = rec.get("key")
                    if k in seen:            # first emission wins (A1)
                        continue
                    seen.add(k)
                    n_dec += 1
                    if rec.get("verdict") != "attack":
                        continue
                    n_atk += 1
                    ungated.submit(rec)      # ungated: EVERY attack
                    known_bad = False
                    if rules is not None:    # runtime: triage first
                        today = _wall_date(rec.get("decision_wall_ts")) \
                            or rules.load_today
                        tres = rules.evaluate(rec, today)
                        known_bad = (tres is not None
                                     and tres["kind"] == "ioc")
                    res = gate.evaluate(rec, known_bad=known_bad)
                    if res is None:
                        gated.submit(rec)
                        continue
                    rule = res["rule"]
                    drops[rule] += 1
                    a = rec.get("attrs") or {}
                    svc = (str(a.get("dst_ip")),
                           str(a.get("dst_port")))
                    top[rule][svc] = top[rule].get(svc, 0) + 1
            n_ungated = ungated.stop_flush()["incidents"]
            n_gated = gated.stop_flush()["incidents"]
        runs.append({"run": name, "decisions": n_dec,
                     "attack_decisions": n_atk,
                     "would_drop": dict(drops),
                     "incidents_ungated": n_ungated,
                     "incidents_gated": n_gated,
                     "reduction_pct": _reduction_pct(n_ungated,
                                                     n_gated)})
        totals["attack_decisions"] += n_atk
        for rule in drops:
            totals["would_drop"][rule] += drops[rule]
        totals["incidents_ungated"] += n_ungated
        totals["incidents_gated"] += n_gated
    totals["reduction_pct"] = _reduction_pct(totals["incidents_ungated"],
                                             totals["incidents_gated"])
    top_out = {}
    for rule in ("mm_floor", "mcast"):
        ranked = sorted(top[rule].items(),
                        key=lambda kv: (-kv[1], kv[0]))[:10]
        top_out[rule] = [{"dst_ip": ip, "dst_port": port, "count": n}
                         for (ip, port), n in ranked]
    return {"runs": runs, "skipped": skipped, "totals": totals,
            "top_services": top_out}


def _print_gate_sim(res):
    for r in res["runs"]:
        print("run %s: %d decisions, %d attack, would-drop"
              " mm_floor=%d mcast=%d, incidents %d -> %d (%s%%)"
              % (r["run"], r["decisions"], r["attack_decisions"],
                 r["would_drop"]["mm_floor"],
                 r["would_drop"]["mcast"], r["incidents_ungated"],
                 r["incidents_gated"], r["reduction_pct"]))
    t = res["totals"]
    print("totals:")
    print("  attack decisions %d" % t["attack_decisions"])
    print("  would-drop mm_floor %d  mcast %d"
          % (t["would_drop"]["mm_floor"], t["would_drop"]["mcast"]))
    print("  incidents ungated %d -> gated %d (%s%% reduction)"
          % (t["incidents_ungated"], t["incidents_gated"],
             t["reduction_pct"]))
    for rule in ("mm_floor", "mcast"):
        rows = res["top_services"][rule]
        if not rows:
            continue
        print("  top %s would-drop services:" % rule)
        for row in rows:
            print("    %-42s :%-6s %d"
                  % (row["dst_ip"], row["dst_port"], row["count"]))
    if res["skipped"]:
        print("skipped (decisions.jsonl.gz only): %s"
              % ", ".join(res["skipped"]))


def cmd_gate_sim(args):
    # D37/D38 (delta 17): refusal law first — at least one rule flag is
    # required, invalid values exit 2 before any reading starts.
    # READ-ONLY: nothing is ever written under --runs (the aggregator
    # replays land in a throwaway temp dir).
    gate = _gate_or_exit(args, required=True)
    if gate == 2:
        return 2
    rules = _triage_rules_or_exit(args)
    if rules == 2:
        return 2
    res = _gate_sim(gate, args.runs, rules)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        _print_gate_sim(res)
    return 0


def _span_ts(raw):
    """corr-sim span stamp: epoch seconds, or 'YYYY-MM-DD HH:MM' in
    the machine's LOCAL time zone. ValueError names the bad value."""
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        return datetime.strptime(str(raw),
                                 "%Y-%m-%d %H:%M").timestamp()
    except ValueError:
        raise ValueError("START/END must be epoch seconds or "
                         "'YYYY-MM-DD HH:MM', got %r" % raw) from None


def _attack_marks_or_exit(args):
    """corr-sim (delta 19): validate --attack-ip / --attack-span
    BEFORE any reading starts (same refusal law as the other sims).
    Returns (ips, spans) — canonical IP strings and (ip, start, end)
    epoch triples — or 2 after printing the reason to stderr."""
    ips = set()
    for raw in getattr(args, "attack_ip", None) or []:
        try:
            ips.add(str(ipaddress.ip_address(raw)))
        except ValueError:
            print("nids: invalid --attack-ip: %r" % raw, file=sys.stderr)
            return 2
    spans = []
    flat = getattr(args, "attack_span", None) or []
    if len(flat) % 3:
        print("nids: invalid --attack-span: give IP START END "
              "triples", file=sys.stderr)
        return 2
    for i in range(0, len(flat), 3):
        try:
            ip = str(ipaddress.ip_address(flat[i]))
            start = _span_ts(flat[i + 1])
            end = _span_ts(flat[i + 2])
        except ValueError as e:
            print("nids: invalid --attack-span: %s" % e, file=sys.stderr)
            return 2
        if start > end:   # a swapped span could never match anything
            print("nids: invalid --attack-span: START %r is after END "
                  "%r" % (flat[i + 1], flat[i + 2]), file=sys.stderr)
            return 2
        spans.append((ip, start, end))
    return ips, spans


def _is_known_attack(inc, attack_ips, spans):
    """corr-sim known-attack law: the incident's src or dst is a
    marked --attack-ip, or matches an --attack-span IP whose
    [START, END] window overlaps [first_seen, last_seen]."""
    ips = {inc.get("src_ip"), inc.get("dst_ip")}
    if ips & attack_ips:
        return True
    try:
        fs = float(inc.get("first_seen"))
        ls = float(inc.get("last_seen"))
    except (TypeError, ValueError):
        return False
    for ip, start, end in spans:
        if ip in ips and fs <= end and ls >= start:
            return True
    return False


def _corr_sim_run_dirs(runs_root):
    """corr-sim's run universe: the shared sim law (_sim_run_dirs:
    immediate run-* children of ROOT plus ROOT itself when it holds
    decisions.jsonl) PLUS any other immediate child directory that
    holds a decisions.jsonl — the lab-capture replays live under
    attack-named dirs (out/gate-test/nmap-syn-sv-scan/...), not run-*
    ones. Sorted, deduped, deterministic; the .gz-only skip law is
    unchanged."""
    root = Path(runs_root)
    out = _sim_run_dirs(root)
    seen = {p.resolve() for p in out}
    extra = [p for p in sorted(root.glob("*"))
             if p.is_dir() and p.resolve() not in seen
             and (p / "decisions.jsonl").is_file()]
    return out + extra


def _corr_sim(resolvers, attack_ips, spans, runs_root):
    """D30 corroboration amendment (delta 19): offline, read-only
    replay of the recorded runs under ROOT through the REAL correlation
    channel + tagger — the run universe, dedup and skip law of the
    other sims (_corr_sim_run_dirs, first emission wins). Every run
    streams its decisions.jsonl through a FRESH CorrelationChannel +
    AlertAggregator(enrich=channel.enrich_incident) inside a throwaway
    temp dir (never under ROOT), wired exactly as the runtime: attack
    verdicts to the aggregator, EVERY decision to the channel, and the
    channel drained BEFORE the aggregator closes its incidents (F2).
    The per-run/total incident split streams the temp incidents.jsonl
    (constant memory). Writes nothing."""
    from .aggregation import AlertAggregator
    from .correlation import CorrelationChannel
    zero_rec = {"sweep_event": 0, "background_tag": 0, "beacon_pair": 0,
                "dns_unexpected_server": 0}
    totals = {"decisions": 0, "incidents": 0,
              "demoted": {"burst_repeat": 0, "long_persistent": 0},
              "corroborated_exempt": 0,
              "correlation_records": dict(zero_rec),
              "known_attack": {"incidents": 0, "shown": 0,
                               "demoted": 0}}
    runs = []
    skipped = []
    for run_dir in _corr_sim_run_dirs(runs_root):
        dec = run_dir / "decisions.jsonl"
        if not dec.is_file():
            if (run_dir / "decisions.jsonl.gz").is_file():
                skipped.append(run_dir.name or str(run_dir))
            continue
        name = run_dir.name or str(run_dir)
        seen = set()
        n_dec = 0
        with tempfile.TemporaryDirectory() as sim_td:
            channel = CorrelationChannel(
                Path(sim_td) / "correlation.jsonl",
                known_resolvers=resolvers)
            agg = AlertAggregator(Path(sim_td) / "incidents.jsonl",
                                  enrich=channel.enrich_incident)
            with open(dec, "r") as fh:
                for line in fh:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    k = rec.get("key")
                    if k in seen:            # first emission wins (A1)
                        continue
                    seen.add(k)
                    n_dec += 1
                    if rec.get("verdict") == "attack":
                        agg.submit(rec)      # runtime order: aggregator
                    channel.submit(rec)      # ...then EVERY decision
            channel.stop_flush()   # F2: drain BEFORE the aggregator
            summary = agg.stop_flush()   # (end_of_run closes enrich here)
            # Idempotent (pinned by tests): the FINAL counters — tags
            # and exemptions written during the end_of_run closes
            # above are counted only after the aggregator stopped
            cs = channel.stop_flush()
            demoted = {"burst_repeat": 0, "long_persistent": 0}
            ka = {"incidents": 0, "shown": 0, "demoted": 0}
            # The aggregator creates incidents.jsonl lazily: a run
            # with zero attack verdicts has no file (and no incidents)
            inc_path = Path(sim_td) / "incidents.jsonl"
            if inc_path.is_file():
                with open(inc_path, "r") as ih:
                    for line in ih:
                        try:
                            inc = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(inc, dict):
                            continue
                        corr = inc.get("correlation") or {}
                        if corr.get("background_suspect"):
                            rule = corr.get("rule")
                            if rule in demoted:
                                demoted[rule] += 1
                        if _is_known_attack(inc, attack_ips, spans):
                            ka["incidents"] += 1
                            if corr.get("background_suspect"):
                                ka["demoted"] += 1
                            else:
                                ka["shown"] += 1
        records = {"sweep_event": cs.get("sweep_events", 0),
                   "background_tag": cs.get("background_tags", 0),
                   "beacon_pair": cs.get("beacon_events", 0),
                   "dns_unexpected_server":
                       cs.get("dns_unexpected_events", 0)}
        exempt = cs.get("corroborated_exempt", 0)
        runs.append({"run": name, "decisions": n_dec,
                     "incidents": summary["incidents"],
                     "demoted": demoted, "corroborated_exempt": exempt,
                     "correlation_records": records,
                     "known_attack": dict(ka)})
        totals["decisions"] += n_dec
        totals["incidents"] += summary["incidents"]
        for rule in demoted:
            totals["demoted"][rule] += demoted[rule]
        totals["corroborated_exempt"] += exempt
        for k in zero_rec:
            totals["correlation_records"][k] += records[k]
        for k in ka:
            totals["known_attack"][k] += ka[k]
    return {"runs": runs, "skipped": skipped, "totals": totals}


def _print_corr_sim(res):
    for r in res["runs"]:
        print("run %s: %d decisions, %d incidents, demoted"
              " burst_repeat=%d long_persistent=%d,"
              " corroborated_exempt=%d"
              % (r["run"], r["decisions"], r["incidents"],
                 r["demoted"]["burst_repeat"],
                 r["demoted"]["long_persistent"],
                 r["corroborated_exempt"]))
        c = r["correlation_records"]
        print("  correlation records: sweep_event=%d"
              " background_tag=%d beacon_pair=%d"
              " dns_unexpected_server=%d"
              % (c["sweep_event"], c["background_tag"],
                 c["beacon_pair"], c["dns_unexpected_server"]))
        print("  known-attack incidents %d (shown %d / demoted %d)"
              % (r["known_attack"]["incidents"],
                 r["known_attack"]["shown"],
                 r["known_attack"]["demoted"]))
    t = res["totals"]
    print("totals:")
    print("  decisions %d  incidents %d"
          % (t["decisions"], t["incidents"]))
    print("  demoted burst_repeat %d  long_persistent %d"
          % (t["demoted"]["burst_repeat"],
             t["demoted"]["long_persistent"]))
    print("  corroborated_exempt %d" % t["corroborated_exempt"])
    c = t["correlation_records"]
    print("  correlation records: sweep_event %d  background_tag %d"
          "  beacon_pair %d  dns_unexpected_server %d"
          % (c["sweep_event"], c["background_tag"], c["beacon_pair"],
             c["dns_unexpected_server"]))
    print("  known-attack incidents %d (shown %d / demoted %d)"
          % (t["known_attack"]["incidents"], t["known_attack"]["shown"],
             t["known_attack"]["demoted"]))
    if res["skipped"]:
        print("skipped (decisions.jsonl.gz only): %s"
              % ", ".join(res["skipped"]))


def cmd_corr_sim(args):
    # D30 amendment (delta 19): refusal law first — an invalid
    # resolver list or attack mark exits 2 before any reading starts.
    # READ-ONLY: the channel + aggregator replay lands in a throwaway
    # temp dir, never under --runs.
    resolvers = _known_resolvers_or_exit(args)
    if resolvers == 2:
        return 2
    marks = _attack_marks_or_exit(args)
    if marks == 2:
        return 2
    res = _corr_sim(resolvers, marks[0], marks[1], args.runs)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        _print_corr_sim(res)
    return 0


def _queue_annotations(r):
    """The row's annotation badges, e.g.
    `BEACON×5 DNS×7 IOC×142 SWEEP×2 BENIGN`."""
    ann = []
    if r["beacon_event_ids"]:
        ann.append("BEACON×%d" % len(r["beacon_event_ids"]))
    if r["dns_unexpected_event_ids"]:
        ann.append("DNS×%d" % len(r["dns_unexpected_event_ids"]))
    if r["triage"].get("ioc"):
        ann.append("IOC×%d" % r["triage"]["ioc"])
    if r["sweep_events"]:
        ann.append("SWEEP×%d" % r["sweep_events"])
    if r["triaged_benign"]:
        ann.append("BENIGN")
    return " ".join(ann) if ann else "-"


def _print_queue(res):
    """Compact fixed-width table: rank, client -> server:port/proto,
    flows, fused mean/sd/max, annotations; then the totals line."""
    print("run: %s" % res["run_dir"])
    print("  #  client           -> server:port/proto        flows"
          "  fused mean/sd/max    annotations")
    for i, r in enumerate(res["rows"], 1):
        mean = ("%.3f" % r["fused_mean"]
                if r["fused_mean"] is not None else "-")
        sd = ("%.3f" % r["fused_sd"]
              if r["fused_sd"] is not None else "-")
        mx = ("%.3f" % r["fused_max"]
              if r["fused_max"] is not None else "-")
        target = "%s:%s/%s" % (r["server_ip"], r["service_port"],
                               r["protocol"])
        print("  %-2d %-16s -> %-23s %6d  %s/%s/%s  %s"
              % (i, r["client_ip"], target, r["flows"], mean, sd, mx,
                 _queue_annotations(r)))
    print("totals: decisions %d (%d duplicates skipped, %d unparsable"
          " lines), uncertain %d in %d groups, showing %d rows"
          % (res["decisions"], res["duplicates_skipped"],
             res["unparsable_lines"], res["uncertain"], res["groups"],
             len(res["rows"])))


def cmd_queue(args):
    # B5 (delta 14): READ-ONLY analyst report — resolves the run,
    # refuses (exit 2) when there is no decisions file, and never
    # writes anything.
    from .runtime import resolve_run_dir
    if args.run:
        run_dir = Path(args.run)   # exact run dir wins over --out
    else:
        run_dir, _ = resolve_run_dir(args.out)
    if not ((run_dir / "decisions.jsonl").is_file()
            or (run_dir / "decisions.jsonl.gz").is_file()):
        print("nids: no decisions.jsonl(.gz) in run dir: %s"
              % run_dir, file=sys.stderr)
        return 2
    from .queue import build_queue
    res = build_queue(run_dir, top=args.top, min_fused=args.min_fused)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        _print_queue(res)
    return 0


def cmd_lab_eval(args):
    # lab-eval (delta 15): refusal law first — an invalid labels file
    # prints the reason and exits 2 BEFORE the scorer load or any
    # replay starts (same law as --known-resolvers / --triage)
    from .labeval import format_report, load_labels, run_lab_eval
    try:
        load_labels(args.labels)
    except ValueError as e:
        print("nids: invalid --labels: %s" % e, file=sys.stderr)
        return 2
    result = run_lab_eval(args.labels, args.out, _scorer(), tol=args.tol)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_report(result))
    # entry failures fail the command (exit 1); the report was still
    # printed/written — and a clean run returns 0 explicitly (a truthy
    # value here would exit(1), see cmd_replay)
    if any("error" in e for e in
           result["attacks"] + result["baselines"]):
        return 1
    return 0


# ------------------------------------------------------------- explain

_EXPLAIN_PER_DET = ("lof", "gmm_5", "gmm_10", "gmm_50")


def _x6g(v):
    """One text-output number law: %.6g, "null" for None."""
    return "null" if v is None else "%.6g" % v


def _scan_incident(run_dir, incident_id):
    """The incidents.jsonl(.gz) line whose incident_id matches (first
    wins; .gz transparent via nids.queue._open_stream). None when the
    file exists but no line matches; XaiDataError when neither file
    form exists. Read-only, constant memory."""
    from .explain import XaiDataError
    from .queue import _open_stream
    fh = _open_stream(Path(run_dir) / "incidents.jsonl")
    if fh is None:
        raise XaiDataError(
            "no incidents.jsonl(.gz) in run dir: %s" % run_dir)
    with fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) \
                    and rec.get("incident_id") == incident_id:
                return rec
    return None


def _explain_families_agg(fam_lists):
    """Per-family aggregation over the per-decision order_unresolved
    lists (incident mode AND the --global report): phi = mean, se =
    sqrt(Σse_i²)/n (independent per-decision samples), ci95 =
    phi ± CI_Z*se, then order_unresolved. A family with a null
    (non-finite) input aggregates to nulls sorted last — never raises,
    never invents a number. Task 7: implemented ONCE as
    nids.xai.pooled_families (nids.xai must not import the CLI); this
    delegate keeps the Task 6 call sites unchanged."""
    from .xai import pooled_families
    return pooled_families(fam_lists)


def _explain_incident_report(incident_id, recorded, results,
                             per_detector):
    """The incident-mode report: per-family aggregated phi ± CI over
    the explained decisions, each decision's fx/fused/fx_minus_recorded
    and faithful flag, and explained/recorded counts (recorded = the
    incident's decision_keys length, explained = how many of the first
    INC_MAX were found)."""
    from .explain import finite_or_none
    n = len(results)
    base = [r["baseline"] for r in results]
    errs = [r["additivity_error"] for r in results]
    out = {
        "incident_id": incident_id,
        "explained": n,
        "recorded": recorded,
        "attribution_function": "d28_fused",
        "unit": "fused-score points",
        "baseline": (finite_or_none(sum(base) / n)
                     if all(b is not None for b in base) else None),
        "families": _explain_families_agg(
            [r["families"] for r in results]),
        "additivity_error": (max(errs)
                             if all(e is not None for e in errs) else None),
        "decisions": [{"key": r["key"], "fx": r["fx"],
                       "fused": r["fused"],
                       "fx_minus_recorded": r["fx_minus_recorded"],
                       "faithful": r["faithfulness"]["faithful"],
                       "additivity_error": r["additivity_error"]}
                      for r in results],
        "note": results[0]["note"],
    }
    if per_detector:
        out["per_detector"] = {
            name: _explain_families_agg(
                [r["per_detector"][name] for r in results])
            for name in _EXPLAIN_PER_DET}
    return out


def _print_family_lines(fams):
    for it in fams:
        lo, hi = it["ci95"]
        half = None if (lo is None or hi is None) else (hi - lo) / 2.0
        phi = it["phi"]          # explicit sign: phi may be negative
        line = "  %s %s ±%s" % (it["family"],
                                "null" if phi is None else "%+.6g" % phi,
                                _x6g(half))
        if it["order_unresolved_with"]:
            line += "  order unresolved with %s" % ", ".join(
                it["order_unresolved_with"])
        print(line)


def _print_explain_decision(res):
    print(res["note"])
    print("%s  fused(recorded) %s  attribution fx %s  (batch-vs-live %s)"
          "  baseline %s"
          % (res["key"], _x6g(res["fused"]), _x6g(res["fx"]),
             _x6g(res["fx_minus_recorded"]), _x6g(res["baseline"])))
    _print_family_lines(res["families"])
    d = res["top_family_description"]
    print("how it differs from nearest normal flows (descriptive, not"
          " attribution):")
    for feat in d["features"][:8]:
        print("  %s %s (nearest-normal median %s)"
              % (feat["feature"], _x6g(feat["value"]),
                 _x6g(feat["normal_nn"])))
    fa = res["faithfulness"]
    print("faithfulness (sanity check): drop_top %s vs drop_rand %s"
          % (_x6g(fa["drop_top"]), _x6g(fa["drop_rand"])))
    if not fa["faithful"]:
        print("NOT FAITHFUL: top families did not lower the score more"
              " than random ones")
    for name, fams in (res.get("per_detector") or {}).items():
        print("per-detector attribution function %s:" % name)
        _print_family_lines(fams)


def _print_explain_incident(res):
    print(res["note"])
    print("%s  explained %d of %d recorded  baseline %s"
          % (res["incident_id"], res["explained"], res["recorded"],
             _x6g(res["baseline"])))
    print("families (mean over %d explained decisions):"
          % res["explained"])
    _print_family_lines(res["families"])
    print("decisions:")
    for d in res["decisions"]:
        print("  key %s  fx %s  fused %s  (batch-vs-live %s)  faithful"
              " %s"
              % (d["key"], _x6g(d["fx"]), _x6g(d["fused"]),
                 _x6g(d["fx_minus_recorded"]),
                 "true" if d["faithful"] else "false"))
    for name, fams in (res.get("per_detector") or {}).items():
        print("per-detector attribution function %s (mean over"
              " decisions):" % name)
        _print_family_lines(fams)


def _explain_exit_code(additivity_error, what):
    """Exit 0 success; exit 1 when the additivity check failed (the
    report was still printed — the stderr line follows it)."""
    from .xai import ADDITIVITY_TOL
    if additivity_error is not None \
            and additivity_error <= ADDITIVITY_TOL:
        return 0
    print("nids: explain: additivity check failed for %s: |Σphi − (fx −"
          " baseline)| = %s > %s"
          % (what, _x6g(additivity_error), _x6g(ADDITIVITY_TOL)),
          file=sys.stderr)
    return 1


def _print_explain_global(rep, skipped_gz):
    """The --global text report: the NOTE line, the one-line summary
    (sampled/eligible/skipped/faithful %), per group its n= header,
    the pooled family lines and the exact multimodz top-1 tally, then
    the .gz-only runs the universe skipped (when any)."""
    print(rep["note"])
    ff = rep["faithful_fraction"]
    print("global attribution — by %s: %d sampled of %d eligible attack"
          " decisions (skipped %d without usable x_raw); faithful %s%%"
          % (rep["by"], rep["sampled"], rep["eligible"],
             rep["skipped_bad_x_raw"],
             "null" if ff is None else "%.1f" % (100.0 * ff)))
    for g in rep["groups"]:
        print("%s  n=%d" % (g["group"], g["count"]))
        _print_family_lines(g["families"])
        print("  multimodz top-1: %s" % ", ".join(
            "%s (%d)" % (f, c) for f, c in g["multimodz_top1"]))
    if skipped_gz:
        print("gz-only runs skipped: %s" % ", ".join(skipped_gz))


def _explain_global(args):
    """XAI (delta 22, spec §6.5): the `--global` report over a runs
    root — a seeded reservoir sample of the universe's attack
    decisions with a usable x_raw, explained per group by
    nids.xai.global_report. Refusal law first, ALL before the scorer
    load (exit 2, "nids: explain: " on stderr): --global requires
    --runs and forbids the single-mode flags; --runs requires
    --global; --sample >= 1; --runs an existing directory; a non-empty
    READABLE universe (the sims' _corr_sim_run_dirs law — .gz-only
    runs are listed as skipped and never read, exactly like
    corr-sim/gate-sim). Nothing is ever written under --runs."""
    from .explain import XaiDataError, training_rows
    from .xai import ADDITIVITY_TOL, GLOBAL_SAMPLE, global_report
    if not getattr(args, "global_", False):
        print("nids: explain: --runs requires --global", file=sys.stderr)
        return 2
    if not getattr(args, "runs", None):
        print("nids: explain: --global requires --runs ROOT",
              file=sys.stderr)
        return 2
    forbidden = [flag for flag, given in (
        ("--run", args.run), ("--key", args.key),
        ("--incident", args.incident),
        ("--per-detector", args.per_detector)) if given]
    if forbidden:
        print("nids: explain: --global forbids %s"
              % ", ".join(forbidden), file=sys.stderr)
        return 2
    sample = getattr(args, "sample", GLOBAL_SAMPLE)
    if sample < 1:
        print("nids: explain: --sample must be >= 1, got %s" % sample,
              file=sys.stderr)
        return 2
    root = Path(args.runs)
    if not root.is_dir():
        print("nids: explain: --runs is not a directory: %s" % root,
              file=sys.stderr)
        return 2
    readable = []
    skipped_gz = []
    for run_dir in _corr_sim_run_dirs(root):
        if (run_dir / "decisions.jsonl").is_file():
            readable.append(run_dir)
        elif (run_dir / "decisions.jsonl.gz").is_file():
            skipped_gz.append(run_dir.name or str(run_dir))
    if not readable:
        print("nids: explain: no runs with decisions.jsonl under %s"
              % root, file=sys.stderr)
        return 2
    # _scorer() prints a load-info line with wall-clock timings; it goes
    # to STDERR here so --json stdout is pure JSON and the report is
    # byte-reproducible (the same law as single mode)
    with contextlib.redirect_stdout(sys.stderr):
        scorer = _scorer()
    try:
        training_rows(scorer)
    except XaiDataError as e:
        print("nids: explain: %s" % e, file=sys.stderr)
        return 2
    rep = global_report(scorer, readable, sample=sample,
                        by=getattr(args, "by", "service"))
    if args.json:
        print(json.dumps(rep, indent=2, allow_nan=False))
    else:
        _print_explain_global(rep, skipped_gz)
    err = rep["additivity_max"]
    if err is not None and err > ADDITIVITY_TOL:
        print("nids: explain: additivity check failed for the global"
              " report: |Σphi − (fx − baseline)| = %s > %s"
              % (_x6g(err), _x6g(ADDITIVITY_TOL)), file=sys.stderr)
        return 1
    return 0


def cmd_explain(args):
    # XAI (delta 21): OFFLINE READ-ONLY drill-down over ONE recorded
    # run — grouped-Shapley attribution for one decision or an
    # incident's first INC_MAX decision keys. Refusal law first, ALL
    # before the scorer load (exit 2, "nids: explain: " on stderr);
    # nothing is ever written under --run.
    from .explain import FAMILIES, XaiDataError, training_rows
    from .xai import INC_MAX, explain_decision, find_decisions
    expected_len = sum(len(m) for m in FAMILIES.values())
    # delta 22: the --global branch (its own refusal law, exit 2,
    # before the scorer load). Any --global/--runs presence routes
    # here; the single-mode law below is unchanged.
    if getattr(args, "global_", False) or getattr(args, "runs", None):
        return _explain_global(args)
    # (1) argument combination: --run required, exactly one of
    # --key/--incident
    has_key = args.key is not None
    has_inc = args.incident is not None
    if (has_key == has_inc) or not args.run:
        print("nids: explain: give --run DIR and exactly one of --key"
              " KEY or --incident INC-ID", file=sys.stderr)
        return 2
    # (2) run dir + decisions.jsonl[.gz]
    run_dir = Path(args.run)
    if not ((run_dir / "decisions.jsonl").is_file()
            or (run_dir / "decisions.jsonl.gz").is_file()):
        print("nids: explain: no decisions.jsonl(.gz) in run dir: %s"
              % run_dir, file=sys.stderr)
        return 2
    # (3) key / incident found
    try:
        if has_key:
            found = find_decisions(run_dir, [args.key])
            if not found:
                print("nids: explain: key not found in %s: %s"
                      % (run_dir, args.key), file=sys.stderr)
                return 2
            recs = [found[args.key]]
            m_recorded = 1
        else:
            inc = _scan_incident(run_dir, args.incident)
            if inc is None:
                print("nids: explain: incident not found in %s: %s"
                      % (run_dir, args.incident), file=sys.stderr)
                return 2
            all_keys = list(inc.get("decision_keys") or [])
            keys = all_keys[:INC_MAX]
            found = find_decisions(run_dir, keys)
            if not found:
                print("nids: explain: incident %s: none of its %d"
                      " decision keys found in %s"
                      % (args.incident, len(keys), run_dir),
                      file=sys.stderr)
                return 2
            m_recorded = len(all_keys)
            recs = [found[k] for k in keys if k in found]
    except XaiDataError as e:
        print("nids: explain: %s" % e, file=sys.stderr)
        return 2
    # (4) every selected decision recorded x_raw
    for rec in recs:
        if rec.get("x_raw") is None:
            print("nids: explain: decision %s has no x_raw — the run"
                  " was not recorded with --record-features"
                  % rec.get("key"), file=sys.stderr)
            return 2
    # (5) every x_raw has the contract length
    for rec in recs:
        n = len(rec["x_raw"])
        if n != expected_len:
            print("nids: explain: decision %s: x_raw length %d != %d"
                  " (recorded by another feature contract)"
                  % (rec.get("key"), n, expected_len), file=sys.stderr)
            return 2
    # _scorer() prints a load-info line with wall-clock timings; it goes
    # to STDERR here so --json stdout is pure JSON and the report is
    # byte-reproducible (review fix 2026-10-08, owner gate point 7)
    with contextlib.redirect_stdout(sys.stderr):
        scorer = _scorer()
    try:
        training_rows(scorer)
    except XaiDataError as e:
        print("nids: explain: %s" % e, file=sys.stderr)
        return 2
    if has_key:
        res = explain_decision(scorer, recs[0],
                               per_detector=args.per_detector)
        if args.json:
            print(json.dumps(res, indent=2, allow_nan=False))
        else:
            _print_explain_decision(res)
        return _explain_exit_code(res["additivity_error"],
                                  what="decision %s" % res["key"])
    results = [explain_decision(scorer, rec,
                                per_detector=args.per_detector)
               for rec in recs]
    rep = _explain_incident_report(args.incident, m_recorded, results,
                                   args.per_detector)
    if args.json:
        print(json.dumps(rep, indent=2, allow_nan=False))
    else:
        _print_explain_incident(rep)
    return _explain_exit_code(rep["additivity_error"],
                              what="incident %s" % args.incident)


def main(argv=None):
    from .xai import GLOBAL_SAMPLE
    ap = argparse.ArgumentParser(
        prog="nids", description="V1.9 product CLI (D28 weighted fusion)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    rp = sub.add_parser("replay", parents=[_log_parent()],
                        help="deterministic replay over PCAPs")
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
    rp.add_argument("--triage", default=None,
                    help="B4: JSON file of allow/IOC triage rules "
                         "(validated before start; invalid file "
                         "refuses to start); omitted = the triage "
                         "layer is disabled")
    rp.add_argument("--syslog", default=None,
                    help="B6: local syslog socket that receives ONE "
                         "message (JSON body) per closed incident, "
                         "e.g. /dev/log (validated before start; an "
                         "unusable socket refuses to start); "
                         "omitted = the incident syslog sink is "
                         "disabled")
    rp.add_argument("--gate-mm-floor", type=float, default=None,
                    help="D37: incident-gate multimodz corroboration "
                         "floor (0 < X <= 0.97; multimodz-only attack "
                         "decisions whose fused score is below X are "
                         "gated); omitted = the rule is disabled")
    rp.add_argument("--gate-mcast", action="store_true",
                    help="D38: gate attack decisions whose destination "
                         "is IPv4 multicast (224.0.0.0/4), IPv6 "
                         "multicast (ff00::/8) or 255.255.255.255 "
                         "(limited broadcast)")
    rp.add_argument("--gate-mode", default=None,
                    help="D37/D38: shadow (default — incidents "
                         "unchanged, gate.jsonl evidence only) or "
                         "enforce (matched decisions are withheld "
                         "from the aggregator); given without any "
                         "rule flag it refuses to start")
    rp.add_argument("--explain", action="store_true",
                    help="XAI (spec 2026-10-07): add an exact live "
                         "explanation block to attack decisions and "
                         "incidents (off = byte-identical outputs)")
    rp.add_argument("--rules", action="store_true",
                    help="delta 24: Suricata alerts (eve, product "
                         "policy: severity <= 2, no INFO/POLICY) and "
                         "--zeek-notice notices become incidents "
                         "(nids.rules); off = byte-identical outputs")
    rp.add_argument("--zeek-notice", default=None, metavar="PATH",
                    help="delta 24: Zeek JSON notice.log to tail "
                         "(scan / brute-force notes); requires --rules")
    rp.add_argument("--d28-role", default="alerting",
                    choices=("alerting", "advisory"),
                    help="delta 24: alerting (default) = D28 attack "
                         "decisions open incidents; advisory (requires "
                         "--rules) = D28 only ranks rule incidents")

    lv = sub.add_parser("live", parents=[_log_parent()],
                        help="live mode on an interface")
    lv.add_argument(
        "-i", "--iface", required=True,
        help="capture interface NAME, or 'auto' (V1.10) to follow the "
             "interface carrying the IPv4 default route (resolved "
             "fresh at start; re-checked every --iface-follow-s "
             "seconds; exit 2 when nothing resolves)")
    lv.add_argument(
        "--iface-follow-s", type=float, default=None,
        help="V1.10: with -i auto ONLY (refused otherwise), re-check "
             "the default-route interface every N seconds (default "
             "30; 0 disables). Two consecutive different resolutions "
             "stop the run cleanly and exit 75 so systemd restarts "
             "on the new interface")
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
    lv.add_argument("--triage", default=None,
                    help="B4: JSON file of allow/IOC triage rules "
                         "(validated before start; invalid file "
                         "refuses to start); omitted = the triage "
                         "layer is disabled")
    lv.add_argument("--syslog", default=None,
                    help="B6: local syslog socket that receives ONE "
                         "message (JSON body) per closed incident, "
                         "e.g. /dev/log (validated before start; an "
                         "unusable socket refuses to start); "
                         "omitted = the incident syslog sink is "
                         "disabled")
    lv.add_argument("--gate-mm-floor", type=float, default=None,
                    help="D37: incident-gate multimodz corroboration "
                         "floor (0 < X <= 0.97; multimodz-only attack "
                         "decisions whose fused score is below X are "
                         "gated); omitted = the rule is disabled")
    lv.add_argument("--gate-mcast", action="store_true",
                    help="D38: gate attack decisions whose destination "
                         "is IPv4 multicast (224.0.0.0/4), IPv6 "
                         "multicast (ff00::/8) or 255.255.255.255 "
                         "(limited broadcast)")
    lv.add_argument("--gate-mode", default=None,
                    help="D37/D38: shadow (default — incidents "
                         "unchanged, gate.jsonl evidence only) or "
                         "enforce (matched decisions are withheld "
                         "from the aggregator); given without any "
                         "rule flag it refuses to start")
    lv.add_argument("--explain", action="store_true",
                    help="XAI (spec 2026-10-07): add an exact live "
                         "explanation block to attack decisions and "
                         "incidents (off = byte-identical outputs)")
    lv.add_argument("--rules", action="store_true",
                    help="delta 24: Suricata alerts (eve, product "
                         "policy: severity <= 2, no INFO/POLICY) and "
                         "--zeek-notice notices become incidents "
                         "(nids.rules); off = byte-identical outputs")
    lv.add_argument("--zeek-notice", default=None, metavar="PATH",
                    help="delta 24: Zeek JSON notice.log to tail "
                         "(scan / brute-force notes); requires --rules")
    lv.add_argument("--d28-role", default="alerting",
                    choices=("alerting", "advisory"),
                    help="delta 24: alerting (default) = D28 attack "
                         "decisions open incidents; advisory (requires "
                         "--rules) = D28 only ranks rule incidents")

    st = sub.add_parser("status", parents=[_log_parent()],
                        help="last run summary")
    st.add_argument("--out", default=str(DEFAULT_OUT))

    dr = sub.add_parser("doctor", parents=[_log_parent()],
                        help="health report (CONTRACTS §2)")
    dr.add_argument("--out", default=str(DEFAULT_OUT))
    dr.add_argument("--eve", default=None)

    vf = sub.add_parser("verify", parents=[_log_parent()],
                        help="product integrity verification (P1-P8)")

    ifc = sub.add_parser(
        "iface", parents=[_log_parent()],
        help="V1.10: print the interface carrying the IPv4 default "
             "route (exit 1 when none resolves)")

    ev = sub.add_parser(
        "evaluate", parents=[_log_parent()],
        help="score aggregation vs D27 truth (S1-S3)")
    ev.add_argument("--fixtures", required=True,
                    help="v19-injection-benchmark/out directory")
    ev.add_argument("--scenarios", nargs="+", default=["S1", "S2", "S3"])
    ev.add_argument("--out", default=str(PRODUCT / "out" / "eval"))
    ev.add_argument("--tol", type=float, default=0.05)

    rf = sub.add_parser(
        "refresh-manifest", parents=[_log_parent()],
        help="re-pin runtime source SHAs (loud, existing entries only)")

    ar = sub.add_parser(
        "archive", parents=[_log_parent()],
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

    ts = sub.add_parser(
        "triage-sim", parents=[_log_parent()],
        help="B4: offline read-only simulation of a triage file over "
             "recorded runs (never writes anything)")
    ts.add_argument("--triage", required=True,
                    help="B4: JSON file of allow/IOC triage rules "
                         "(validated first; invalid file exits 2)")
    ts.add_argument("--runs", required=True,
                    help="runs root: every immediate run-<id> child "
                         "(and the root itself when it holds "
                         "decisions.jsonl) is simulated")
    ts.add_argument("--json", action="store_true",
                    help="print the report as a JSON object instead "
                         "of text")

    gs = sub.add_parser(
        "gate-sim", parents=[_log_parent()],
        help="D37/D38: offline read-only incident-gate simulation "
             "over recorded runs (never writes anything)")
    gs.add_argument("--runs", required=True,
                    help="runs root: every immediate run-<id> child "
                         "(and the root itself when it holds "
                         "decisions.jsonl) is simulated")
    gs.add_argument("--mm-floor", type=float, default=None,
                    help="D37: multimodz corroboration floor "
                         "(0 < X <= 0.97)")
    gs.add_argument("--mcast", action="store_true",
                    help="D38: gate multicast/broadcast destinations")
    gs.add_argument("--triage", default=None, metavar="FILE",
                    help="B4 triage rules file: an attack decision "
                         "matching an ioc entry is known-bad and "
                         "bypasses the gate, as in the runtime "
                         "(invalid file exits 2)")
    gs.add_argument("--json", action="store_true",
                    help="print the report as a JSON object instead "
                         "of text")

    cs = sub.add_parser(
        "corr-sim", parents=[_log_parent()],
        help="D30 amendment (2026-10-06): offline read-only replay of "
             "recorded runs through the correlation channel + tagger "
             "(never writes anything)")
    cs.add_argument("--runs", required=True,
                    help="runs root: every immediate run-<id> child, "
                         "any other immediate directory holding "
                         "decisions.jsonl (lab-capture layout), and "
                         "the root itself when it holds "
                         "decisions.jsonl is simulated")
    cs.add_argument("--known-resolvers", default=None,
                    help="B3: comma-separated IPs of the legitimate "
                         "DNS resolvers (validated first; invalid "
                         "list exits 2); omitted = the unexpected-"
                         "DNS-server detector is disabled")
    cs.add_argument("--attack-ip", nargs="+", action="extend",
                    default=[], metavar="IP",
                    help="known-attack marker: incidents whose src or "
                         "dst is one of these IPs are counted "
                         "separately (shown vs demoted)")
    cs.add_argument("--attack-span", nargs="+", action="extend",
                    default=[],
                    metavar="IP START END",
                    help="known-attack marker by window: IP START END "
                         "triples (START/END = 'YYYY-MM-DD HH:MM' in "
                         "the machine's local time zone, or epoch "
                         "seconds); an incident whose "
                         "[first_seen, last_seen] overlaps the window "
                         "counts as known-attack")
    cs.add_argument("--json", action="store_true",
                    help="print the report as a JSON object instead "
                         "of text")

    q = sub.add_parser(
        "queue", parents=[_log_parent()],
        help="B5: ranked, annotated list of a run's route-uncertain "
             "service endpoints (READ-ONLY, writes nothing)")
    q.add_argument("--run", default=None,
                   help="exact run directory to review (wins over "
                        "--out when both are given)")
    q.add_argument("--out", default=str(DEFAULT_OUT),
                   help="runs root whose ACTIVE run (latest.json "
                        "target) is reviewed (default: %s)"
                        % DEFAULT_OUT)
    q.add_argument("--top", type=int, default=50,
                   help="show only the first N ranked rows "
                        "(default 50)")
    q.add_argument("--min-fused", type=float, default=None,
                   help="drop groups whose max fused score is below "
                        "this value")
    q.add_argument("--json", action="store_true",
                   help="print the report as a JSON object instead "
                        "of text")

    lab = sub.add_parser("lab-eval", parents=[_log_parent()],
        help="score a lab attack-matrix (pcaps + attacker-IP/window labels) — "
             "detection rate, time-to-detect, false positives; audit tooling, "
             "detector untouched")
    lab.add_argument("--labels", required=True,
                     help="JSON labels file (see docs/superpowers/specs/"
                          "2026-09-30-lab-attack-evaluation-design.md)")
    lab.add_argument("--out", default=str(PRODUCT / "out" / "lab_eval"),
                     help="root dir for per-entry replay run dirs")
    lab.add_argument("--tol", type=float, default=None,
                     help="time tolerance seconds (overrides labels "
                          "tol_s; default 2.0)")
    lab.add_argument("--json", action="store_true",
                     help="print the report as a JSON object instead "
                          "of the table")

    ex = sub.add_parser(
        "explain", parents=[_log_parent()],
        help="XAI (2026-10-07): grouped-Shapley family attribution "
             "for ONE recorded decision or incident (READ-ONLY, "
             "writes nothing)")
    ex.add_argument("--run", default=None,
                    help="run directory holding decisions.jsonl(.gz) "
                         "(and incidents.jsonl(.gz) for --incident)")
    ex.add_argument("--key", default=None,
                    help="decision key to explain (exactly one of "
                         "--key/--incident)")
    ex.add_argument("--incident", default=None,
                    help="incident id to explain (its first 20 "
                         "decision keys; exactly one of "
                         "--key/--incident)")
    ex.add_argument("--per-detector", action="store_true",
                    help="also attribute each core detector's own "
                         "percentile (lof, gmm_5, gmm_10, gmm_50)")
    ex.add_argument("--runs", default=None,
                    help="XAI --global: runs root scanned with the "
                         "corr-sim universe law (immediate run-* "
                         "children, any other immediate directory "
                         "holding decisions.jsonl, the root itself; "
                         ".gz-only runs are listed as skipped)")
    ex.add_argument("--global", action="store_true", dest="global_",
                    default=False,
                    help="XAI: global grouped report — reservoir-sample "
                         "attack decisions with a usable x_raw across "
                         "--runs (pinned seed) and report per-group "
                         "family attribution")
    ex.add_argument("--sample", type=int, default=GLOBAL_SAMPLE,
                    help="XAI --global sample size (default %d)"
                         % GLOBAL_SAMPLE)
    ex.add_argument("--by", choices=("service", "reason"),
                    default="service",
                    help="XAI --global grouping key (default service = "
                         "dst_ip:dst_port/proto)")
    ex.add_argument("--json", action="store_true",
                    help="print the report as a JSON object instead "
                         "of text")

    args = ap.parse_args(argv)
    # V1.11 (delta 23): the app log is configured FIRST — an invalid
    # level refuses (exit 2) before any dispatch or file exists, and
    # every command below runs with logging armed. The listener is
    # stopped in finally, so even a crashing command flushes and
    # closes the log (spec §9).
    if _configure_logging(args) == 2:
        return 2
    from . import logsetup
    lifecycle = _lifecycle_level(args.cmd)
    log.log(lifecycle, "command start", extra=logsetup.ev(
        "cli.start", cmd=args.cmd, args=_json_safe_args(args)))
    rc = None
    try:
        rc = {"replay": cmd_replay, "live": cmd_live, "status": cmd_status,
              "doctor": cmd_doctor, "verify": cmd_verify, "iface": cmd_iface,
              "evaluate": cmd_evaluate,
              "refresh-manifest": cmd_refresh_manifest,
              "archive": cmd_archive,
              "triage-sim": cmd_triage_sim,
              "gate-sim": cmd_gate_sim,
              "corr-sim": cmd_corr_sim,
              "queue": cmd_queue,
              "lab-eval": cmd_lab_eval,
              "explain": cmd_explain}[args.cmd](args)
        return rc
    finally:
        log.log(lifecycle, "command exit",
                extra=logsetup.ev("cli.exit", rc=rc))
        logsetup.shutdown()


if __name__ == "__main__":
    sys.exit(main() or 0)
