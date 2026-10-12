"""V1.9 runtime — pipeline assembly: capture -> D28 scoring -> audit trail.

Provenance
# origin:   v13-live-inline/scripts/live_pipeline.py (Pipeline, route_counts,
#           emitter_counts, budget_summary, run_replay/run_live_mode/status)
#           v13-live-inline/scripts/feedback.py (FeedbackWorker -> AuditWorker)
#           v13-live-inline/scripts/common.py (flow_key, jappend,
#           PSI_THRESHOLD, PSI_MIN_SAMPLE, TRIGGER_POOL)
#           v02-teacher/scripts/teacher_label.py (canon via nids.alerts)
#           v06-feedback-loop/scripts/feedback_loop.py (psi)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    (1) NO update/promotion path: the D7/PSI trigger is COMPUTED AND
#               LOGGED ONLY; on fire the worker emits {"type": "update_denied"}
#               and never executes anything (V1.9 audit-only queue, owner
#               decision 3);
#            (2) NO legacy model_set dependency: scorer is constructor-
#               injected (duck-typed), its model_set record used directly;
#            (3) ReplayTeacher absent (research-only): replay/live modes take
#               an injected teacher or fall back to a degraded stub;
#            (4) decision lines carry the Step 3 contract fields
#               (reason, runtime_version, provenance);
#            (5) output paths parameterized (no repo-constant OUT); the
#               rw_track redirect is not carried into the product;
#            (6) replay emits the degraded-teacher warning event (V1.9 P14:
#               degraded state is always reported, not silent);
#            (7) post-detection Alert Aggregator layered after the raw
#                decision log (nids.aggregation): consumes emitted attack
#                decisions, never alters a verdict/route/the decision
#                stream (spec 2026-09-19-alert-aggregation-design.md);
#            (8) post-detection correlation channel layered after the
#                decision log (nids.correlation): consumes EVERY emitted
#                decision and enriches closed incidents additively;
#                never alters a verdict/route/decision line (spec
#                2026-09-19-temporal-correlation-design.md);
#            (9) P0-1 hardening: startup NEVER deletes evidence — the
#                decisions/loop_events unlink calls are removed; runs
#                are isolated in run-id directories allocated by
#                allocate_run_dir() with a latest.json pointer (evidence
#                survives crash/restart unmodified);
#           (10) P0-2 hardening: per-flow fault isolation — a flow that
#                fails feature validation or scoring produces a
#                structured ingest_error event + an audit-escalated
#                error decision (route uncertain, verdict error, reason
#                ingest_error) and ingestion continues; never hidden,
#                never treated as normal;
#           (11) memory hardening: the Pipeline retains NO per-decision
#                state across a run — bounded aggregates only (decision
#                count, route/emitter counts, scoring latencies in an
#                8-byte-per-flow float array); the teacher label-merge
#                and the audit-case enqueue STREAM this run's section
#                of decisions.jsonl from the startup byte offset
#                (prior-run lines copied verbatim), so a 48-72h live
#                service no longer accumulates millions of decision
#                dicts (OOM before live_report.json could be written);
#                report values are unchanged — guarded byte-for-byte by
#                tests/test_p0_hardening.py;
#           (12) memory hardening follow-up (2026-09-28): AuditWorker
#                keeps two bounded counters (n_cases, n_trusted)
#                instead of materializing every mirrored case dict —
#                degraded-teacher mode escalates EVERY flow, so a long
#                live run OOMed on the case list before
#                live_report.json could be written; the mirror
#                (feedback_queue.jsonl) and every d7_trigger/report
#                value are unchanged;
#           (13) A1 single emission (2026-09-28): handle_flow keeps a
#                bounded recent-key set (OrderedDict, cap
#                RECENT_KEYS_MAX, oldest evicted) and suppresses a
#                second emission of an already-decided key — counted in
#                live_report.json.ingest.duplicates_suppressed plus one
#                duplicate_suppressed loop event per 1,000; cicflowmeter
#                handed the same flow to the pipeline twice (gc + sweep,
#                484 keys / 4 h live run); first emission wins and the
#                decision lines of every non-duplicate flow are
#                byte-identical;
#           (14) A2 checkpoint (2026-09-28): a daemon thread rewrites
#                live_report.partial.json ATOMICALLY (tmp + replace)
#                every checkpoint_s seconds (run_live_mode only;
#                --checkpoint-s, default 60, 0 = off) from the bounded
#                aggregates ONLY — a run killed without a clean stop
#                (power-off, SIGKILL, OOM: an 8 h run lost its report
#                this way) loses at most one interval of summary
#                instead of the whole report; the final live_report.json
#                is unchanged and still written only at a clean end;
#                the partial file is evidence (P0-1) and is never
#                deleted; status() surfaces it while no final report
#                exists; never consulted by any gate;
#           (15) B3 known resolvers (2026-09-28): the optional
#                operator-supplied known_resolvers list flows through
#                run_replay/run_live_mode into the CorrelationChannel's
#                additive DnsServerCorrelator (nids.correlation) — DNS
#                :53 traffic toward a resolver OUTSIDE the list is
#                reported as dns_unexpected_server records in
#                correlation.jsonl; with NO list the detector is
#                DISABLED and every existing output stays
#                byte-identical (spec 2026-09-28 §5 B3);
#           (16) B4 triage (2026-09-28): an optional injected
#                TriageRules (nids.triage, validated by load_triage)
#                runs AFTER detection in handle_flow — after the
#                decision line is on disk and the aggregator and
#                correlation have consumed the record unchanged.
#                evaluate() may return an allow conversion
#                (uncertain+normal -> confident_normal), an allowlisted
#                attack TAG (route untouched), or an ioc match
#                (confident_attack + a SHALLOW-COPY record with
#                verdict="attack", reason="ioc_match",
#                route="confident_attack" submitted to the aggregator
#                so an incident forms; never submitted twice for an
#                already-attack verdict). Changed decisions get ONE
#                line in triage.jsonl; a first-seen expired entry gets
#                ONE triage_entry_expired loop event;
#                decisions.jsonl is never rewritten and stays
#                byte-identical; the live_report.json gains a `triage`
#                block ONLY when the layer is enabled (with triage=None
#                every output is byte-identical to delta 15)
#                (spec 2026-09-28 §5 B4);
#           (17) B6 incident syslog sink (2026-10-03): an optional
#                injected IncidentSyslogSink (nids.sink) receives every
#                closed incident via the aggregator's additive on_close
#                hook (nids.aggregation) — submit only enqueues (never
#                blocks, never raises, drop-oldest past the 1,000 cap)
#                and the sink's own daemon thread forwards the record
#                as ONE syslog message (JSON body). None = disabled:
#                incidents.jsonl and every report key stay
#                byte-identical; enabled runs add an `alert_sink`
#                block to live_report.json ONLY when the sink is
#                enabled (same law as the `triage` block). The sink is
#                stopped with a bounded timeout AFTER the aggregator's
#                end_of_run flush, so every close of the run —
#                including end_of_run — is forwarded (spec
#                2026-09-28 §5 B6);
#           (18) D2/Task 2.1 (2026-10-04): the per-case
#                feedback_queue.jsonl mirror and the per-run
#                d7_trigger/update_denied loop events are REMOVED — the
#                teacher confidence never reaches T_TRUST and no update
#                path exists, so both were pure reporting overhead; the
#                AuditWorker keeps its bounded counters and, at drain
#                end, computes ONE PSI drift number (same guard as
#                before) reported in live_report.json.drift for owner
#                review only; README invariant 3 (no update/promotion/
#                training path) is unchanged.
#           (19) D2/Task 2.2 (2026-10-04): the dead `trusted` notion is
#                REMOVED — the live teacher is Suricata-only (one
#                engine), so confidence tops out at 0.65, never reaches
#                the old T_TRUST=0.80, and the flag gated nothing (no
#                update path exists). T_TRUST, the per-case `trusted`
#                flag and the AuditWorker n_trusted counter are gone —
#                the report queue block is {n_cases} only; the
#                confidence values themselves are unchanged. The
#                mislabeled teacher latency is renamed honestly:
#                teacher_latency_ms -> teacher_label_age_ms (per
#                decision) and teacher_max_lag_ms ->
#                teacher_max_label_age_ms (report) — it measures the
#                age from a decision to the END-OF-RUN label merge
#                (scales with run length; batched at run end, not a
#                real-time latency), so the meaningless 60 s
#                budget_teacher_ms is dropped; budget_scoring_ms stays
#                (scoring latency is a real SLA).
#           (20) D37/D38 incident gate (2026-10-06): an optional
#                injected IncidentGate (nids.gate) runs in handle_flow
#                between the decision append and the aggregator submit
#                — pure post-detection rules (multimodz corroboration
#                floor; multicast/broadcast destinations) that pick
#                which attack decisions become incidents. A match
#                writes ONE gate.jsonl line; shadow mode (default)
#                still submits everything (incidents unchanged),
#                enforce mode withholds the matched decision from the
#                aggregator ONLY — verdicts, decisions.jsonl, the
#                correlation channel and triage are untouched, and
#                triage's ioc copy never passes through the gate.
#                None = disabled: gate.jsonl is never created and the
#                report carries no `incident_gate` key (byte-identical
#                outputs; the same law as `triage`/`alert_sink`)
#                (spec docs/superpowers/specs/2026-10-06-incident-
#                gate-proposals.md; contract §8.2);
#           (21) V1.10 capture-interface selection (2026-10-06):
#                run_live_mode gains an optional iface_meta dict
#                ({"iface", "mode": "auto"|"explicit", "follow_s"}) —
#                cmd_live passes it for BOTH -i modes (None keeps
#                every existing caller byte-identical). It writes ONE
#                iface_selected loop event at run start; -i auto with
#                follow_s > 0 additionally starts the debounced
#                IfaceFollowWatcher (nids.netiface): a confirmed
#                default-route move writes ONE iface_changed loop
#                event and sets the RUN's stop event, so the run ends
#                through the normal clean path (final report +
#                latest.json) and cmd_live returns exit 75 for the
#                systemd restart on the new interface. -i auto runs
#                add a `capture` block
#                {"iface", "mode": "auto", "follow_s", "switched_to"}
#                to live_report.json ONLY when the mode is auto
#                (explicit -i keeps the report byte-identical — the
#                same law as `triage`/`alert_sink`/`incident_gate`).
#                Contract: PRODUCT_CONTRACTS.md section 8.3;
#           (22) XAI --explain (2026-10-07): an optional live
#                explainer (nids.explain.LiveExplainer, built from the
#                frozen scorer when explain=True) adds an `explanation`
#                block to ATTACK decisions only — computed in
#                handle_flow AFTER score_row from the same x and score
#                dict, so no detection field can move; any explainer
#                failure degrades to {"method": "native-v1",
#                "error": <type>} and the decision is still written
#                (never lost to XAI). The aggregator rolls non-error
#                blocks into the incident `explanation` (nids.
#                aggregation). The report gains an `explain` block
#                {enabled, explained, errors, latency_ms{p50,p95}}
#                ONLY when enabled (the same law as
#                `triage`/`alert_sink`/`incident_gate`); explain=False
#                keeps every output byte-identical (spec
#                docs/superpowers/specs/2026-10-07-xai-design.md §5,
#                §9 criteria 1-2);
#           (23) V1.11 application logging (2026-10-11, spec
#                docs/superpowers/specs/2026-10-11-application-logging-
#                design.md): leveled records on the module logger
#                (nids.runtime) — run.started/run.stopped INFO,
#                checkpoint.written DEBUG, pipeline.stats DEBUG every
#                10 s (StatsThread, started ONLY at DEBUG level),
#                teacher.degraded WARNING; the last-resort stderr prints
#                for the ingest-error handler and a failed partial
#                report become log.error records with traceback.
#                Observability only — no score, verdict, route,
#                decision line or report byte changes; the per-decision
#                flow.decision trace (nids.flow.trace) is guarded by a
#                boolean cached once in Pipeline.__init__ (spec §8
#                hot-path rule).
#           (24) rule channel (2026-10-13, product change list items
#                2-5): an optional nids.rules.RuleChannel (rules=None
#                keeps every output byte-identical). Suricata alerts
#                (LiveTeacher on_alert hook) and Zeek notices that pass
#                the product policy are written to rule_alerts.jsonl and
#                submitted to the aggregator as attack records; rule
#                incidents gain `rule` and `d28_advisory` blocks; the
#                report gains a `rules` block. d28_role "advisory": D28
#                attack decisions are still scored and written but never
#                submitted to the aggregator (no D28-only incident).
"""
import array
import json
import logging
import os
import queue as queue_mod
import secrets
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from . import logsetup
from .aggregation import AlertAggregator
from .correlation import CorrelationChannel
from .alerts import canon
from .explain import LiveExplainer
from .features import build_vector

log = logging.getLogger(__name__)
# TRACE level: one record per decision (off unless --log-trace, spec §6)
trace = logging.getLogger("nids.flow.trace")

TRIGGER_POOL = 50     # D7 (audit signal only — never executed)
PSI_THRESHOLD = 0.2   # D7 (audit signal only)
PSI_MIN_SAMPLE = 200  # live PSI guard

RUNTIME_VERSION = "V1.9"

RECENT_KEYS_MAX = 65536  # A1 duplicate guard cap (oldest evicted)

SYSLOG_STOP_TIMEOUT_S = 5.0  # B6: bounded sink shutdown — the run tail
                             # must never hang on a dead syslog socket


def jappend(path, obj: dict) -> None:
    """Append one JSON line (jsonl). Verbatim from v13 common.py."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(obj) + "\n")


def flow_key(d: dict) -> str:
    """Canonical flow key: D1 bidirectional 5-tuple + start ts (as emitted).
    Verbatim from v13 common.py (canon via nids.alerts)."""
    c = canon(d["src_ip"], d["src_port"], d["dst_ip"], d["dst_port"],
              d["protocol"])
    return "|".join(str(x) for x in c) + "|" + str(d["timestamp"])


def _safe_flow_key(d: dict) -> str:
    """flow_key that never raises (P0-2): a malformed flow must still
    produce an auditable error record."""
    try:
        return flow_key(d)
    except Exception:
        return "|".join(str(d.get(k)) for k in
                        ("src_ip", "src_port", "dst_ip", "dst_port",
                         "protocol", "timestamp"))


class _NanFeatureError(ValueError):
    """P0-2: feature validation found NaN (missing/non-numeric values)
    that would crash the frozen scorer downstream."""


def new_run_id():
    """P0-1: UTC-timestamped run identity with a random suffix."""
    return (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            + "-" + secrets.token_hex(3))


def allocate_run_dir(runs_root, mode):
    """P0-1: allocate a FRESH run-id directory under runs_root and write
    the latest.json pointer. Evidence is never reused or deleted: every
    run owns its directory, crash/restart preserves prior runs."""
    root = Path(runs_root)
    root.mkdir(parents=True, exist_ok=True)
    while True:                       # collision-safe (no TOCTOU on exists)
        run_dir = root / f"run-{new_run_id()}"
        try:
            run_dir.mkdir(parents=True)
            break
        except FileExistsError:
            continue
    pointer = {
        "run_id": run_dir.name,
        "run_dir": str(run_dir.resolve()),
        "mode": mode,
        "started_utc": datetime.now(timezone.utc).isoformat(
            timespec="seconds"),
        "pid": os.getpid(),
    }
    ptr_tmp = root / "latest.json.tmp"
    ptr_tmp.write_text(json.dumps(pointer, indent=2) + "\n")
    ptr_tmp.replace(root / "latest.json")      # atomic pointer write
    return run_dir


def resolve_run_dir(out_dir):
    """P0-1: map a CLI --out (runs root OR exact run dir) to the active
    run directory. Returns (run_dir, run_id or None). Used by status,
    doctor — anything that reads a run's files after the fact.
    Precedence: the latest.json pointer WINS over any legacy loose
    report sitting directly in a runs root (pre-P0-1 layout) — a stale
    root file must never mask the active run."""
    out_dir = Path(out_dir)
    ptr = out_dir / "latest.json"
    if ptr.is_file():
        try:
            p = json.loads(ptr.read_text())
            rd = Path(p["run_dir"])
            if rd.is_dir():
                return rd, p.get("run_id")
        except (OSError, ValueError, KeyError, TypeError):
            pass
    if ((out_dir / "decisions.jsonl").is_file()
            or (out_dir / "live_report.json").is_file()):
        return out_dir, None
    return out_dir, None


def psi(expected, actual, bins=10):
    """Population Stability Index (D7 drift signal). Verbatim from v06
    feedback_loop.py."""
    edges = np.percentile(expected, np.linspace(0, 100, bins + 1))
    edges = np.unique(edges)
    edges[0], edges[-1] = -np.inf, np.inf
    e = np.histogram(expected, bins=edges)[0] / len(expected)
    a = np.histogram(actual, bins=edges)[0] / max(len(actual), 1)
    e = np.clip(e, 1e-6, None)
    a = np.clip(a, 1e-6, None)
    return float(np.sum((a - e) * np.log(a / e)))


def _num(v):
    """JSON-safe float: None for None/NaN, else float(v). Verbatim."""
    if v is None:
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return None if f != f else f


def route_counts(decisions):
    out = {}
    for d in decisions:
        out[d["route"]] = out.get(d["route"], 0) + 1
    return out


def emitter_counts(decisions):
    out = {}
    for d in decisions:
        out[d["emitter"]] = out.get(d["emitter"], 0) + 1
    return out


def _budget_summary(latencies, teacher_lag_max, n):
    """Budget block from bounded aggregates (delta 11): p50/p99 via
    np.percentile over EVERY scoring latency (exact, 8 B/flow), plain
    max, and the largest teacher label age over labeled lines (None if
    none). Values are identical to the decision-list derivation."""
    lat = np.array(latencies, dtype=np.float64)
    return {
        "n": n,
        "scoring_p50_ms": round(float(np.percentile(lat, 50)), 2) if len(lat) else None,
        "scoring_p99_ms": round(float(np.percentile(lat, 99)), 2) if len(lat) else None,
        "scoring_max_ms": round(float(lat.max()), 2) if len(lat) else None,
        # delta 19: the max AGE from a decision to the end-of-run label
        # merge — scales with run length (labels are batched at run
        # end), so it is not a real-time latency and carries no budget
        "teacher_max_label_age_ms": round(teacher_lag_max, 1)
        if teacher_lag_max is not None else None,
        "budget_scoring_ms": 5000,
    }


def budget_summary(decisions):
    """Compatibility wrapper (tests/tools import path): the same budget
    block derived from a decision list. The Pipeline itself no longer
    holds one (delta 11) — the report is built from the aggregates."""
    lat = [d["scoring_latency_ms"] for d in decisions]
    tl = [d["teacher_label_age_ms"] for d in decisions
          if d["teacher_label_age_ms"] is not None]
    return _budget_summary(lat, max(tl) if tl else None, len(decisions))


class AuditWorker(threading.Thread):
    """Audit-only feedback queue (V1.9). Cases are COUNTED only (two
    bounded counters); at drain end ONE PSI drift number is computed and
    stored for live_report.json — never executed, no trigger, no update
    path (delta 18).

    Provenance: v13 feedback.py FeedbackWorker; delta (1) update executor
    removed (update_bridge/run_update not carried — no promotion path);
    (2) mirror path parameterized; (3) PSI carried from v06; (4) delta 12:
    bounded counters replace the per-case list (delta 12 in the module
    header); (5) delta 18: the feedback_queue.jsonl mirror and the
    d7_trigger/update_denied loop events are removed — one reported PSI
    number only.
    """

    def __init__(self, sink, out_dir):
        super().__init__(daemon=True)
        self.q = queue_mod.Queue()
        self.sink = sink
        self.out_dir = Path(out_dir)
        # delta 12: bounded counters, never a case list — consumers only
        # need len(cases) (report queue block; delta 19 dropped n_trusted)
        self.n_cases = 0
        # delta 18: the single PSI drift number for the report —
        # computed ONCE at drain end; None/0/False until then (and if
        # the thread never ran)
        self.psi_fused = None
        self.psi_n_live = 0
        self.psi_exceeds = False
        self.ref_fused = None
        self.live_fused = None
        self._stop = threading.Event()

    def submit(self, case: dict):
        self.q.put(case)

    def attach_drift(self, ref_fused, live_fused):
        self.ref_fused = ref_fused
        self.live_fused = live_fused

    def stop(self):
        self._stop.set()

    def run(self):
        while not (self._stop.is_set() and self.q.empty()):
            try:
                case = self.q.get(timeout=0.5)
            except queue_mod.Empty:
                continue
            self.n_cases += 1
        self._compute_drift()

    def _compute_drift(self):
        """Delta 18: emits NO loop events (no d7_trigger, no
        update_denied) and triggers nothing. At drain end the PSI drift
        number is computed ONCE with the same guard as the old trigger
        path and stored as attributes for live_report.json.drift (owner
        review only)."""
        self.psi_fused = None
        self.psi_n_live = 0
        self.psi_exceeds = False
        if self.live_fused is not None:
            sample = [float(x) for x in self.live_fused]
            self.psi_n_live = len(sample)
            if self.ref_fused is not None and len(sample) >= PSI_MIN_SAMPLE:
                v = psi(self.ref_fused,
                        np.asarray(sample, dtype=np.float64))
                self.psi_fused = round(float(v), 4)
                self.psi_exceeds = bool(v > PSI_THRESHOLD)


class _DegradedTeacher:
    """Fallback when no teacher is injected (ReplayTeacher is research-only).
    Provenance: new — replaces the absent v13 ReplayTeacher with the
    documented degraded semantics (every flow escalated, D20)."""

    def __init__(self):
        self.degraded = True
        self.warning = "no teacher injected; degraded mode (D20)"
        self.alerts = []
        self.timings = {}

    def start(self):
        pass

    def stop(self):
        pass

    def join(self, timeout=None):
        pass

    def correlate(self, flows):
        return {}


def _decide_reason(s):
    if s["fusion_pred"] and s["core_alert"]:
        return "core_threshold"
    if s["fusion_pred"]:
        return "specialist_multimodz"
    if s["gray"]:
        return "gray_zone"
    if s["ood_frac"] > 0:
        return "uncertain_ood"
    return "confident_normal"


class Pipeline:
    """Wires ingest -> D28 scoring -> (async teacher) -> audit trail.
    Provenance: v13 live_pipeline.Pipeline; deltas per module header
    (injected scorer/teacher, contract fields, no model_set, audit-only
    queue)."""

    def __init__(self, mode, scorer, out_dir, teacher=None,
                 record_features=False, known_resolvers=None,
                 triage=None, syslog=None, gate=None, explain=False,
                 rules=None):
        self.mode = mode
        self.scorer = scorer
        self.teacher = teacher if teacher is not None else _DegradedTeacher()
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.decisions_path = self.out_dir / "decisions.jsonl"
        self.events_path = self.out_dir / "loop_events.jsonl"
        self.report_path = self.out_dir / "live_report.json"
        # B4 (delta 16): injected TriageRules (nids.triage) or None.
        # None = layer disabled: triage.jsonl is never created and the
        # report carries no `triage` key (byte-identical outputs).
        self.triage = triage
        self.triage_path = self.out_dir / "triage.jsonl"
        # B6 (delta 17): injected IncidentSyslogSink (nids.sink) or
        # None. None = sink disabled: no socket is touched, and the
        # aggregator's on_close hook stays unset (byte-identical
        # incidents.jsonl and no `alert_sink` report key).
        self.syslog = syslog
        # handle_flow runs on the capture AND the sweeper thread: the
        # rule counters and triage.jsonl appends are serialized here
        self._triage_lock = threading.Lock()
        # D37/D38 (delta 20): injected IncidentGate (nids.gate) or
        # None. None = gate disabled: gate.jsonl is never created and
        # the report carries no `incident_gate` key (byte-identical
        # outputs). Shadow never changes an incident; enforce
        # withholds matched decisions from the aggregator only.
        self.gate = gate
        self.gate_path = self.out_dir / "gate.jsonl"
        # the gate's counters and gate.jsonl appends are serialized
        # here, exactly like triage (capture AND sweeper threads)
        self._gate_lock = threading.Lock()
        # XAI (delta 22): the live explainer is built from the frozen
        # scorer ONCE when explain=True; None = disabled: no decision
        # ever gains an `explanation` key and the report carries no
        # `explain` key (byte-identical outputs; the same law as
        # `triage`/`alert_sink`/`incident_gate`). Bounded aggregates:
        # the per-attack explain latency (8 B/attack, like scoring)
        # and two counters — all mutated under self._lock.
        self.explainer = LiveExplainer(scorer) if explain else None
        self._explain_latencies = array.array("d")
        self._n_explained = 0
        self._n_explain_errors = 0
        # A2 (delta 14): periodic checkpoint of the bounded aggregates —
        # a DIFFERENT file; the final report above keeps its contract
        # (its presence still means the run finished cleanly)
        self.partial_report_path = self.out_dir / "live_report.partial.json"
        # P0-1: NO unlink here — evidence from a previous run in this
        # directory is preserved; run isolation is the caller's duty
        # (allocate_run_dir / CLI run-id directories).
        # Delta 11: decisions.jsonl is the ONLY decision store. This
        # byte offset marks where THIS run's lines begin — everything
        # before it belongs to previous runs (P0-1 same-dir evidence)
        # and must survive every rewrite verbatim. The run keeps only
        # bounded aggregates (O(1) per flow): the count, route/emitter
        # histograms, scoring latencies (8-byte doubles — exact
        # p50/p99/max) and the largest labeled teacher label age. No
        # decision list: a 48-72h live run can no longer OOM on x_raw
        # records.
        self._decisions_start = (self.decisions_path.stat().st_size
                                 if self.decisions_path.is_file() else 0)
        self.n_decisions = 0
        self._route_counts = {}
        self._emitter_counts = {}
        self._scoring_latencies = array.array("d")
        self._teacher_lag_max = None
        self.fused_sample = deque(maxlen=5000)
        self.record_features = record_features
        self.corr = {}
        self.ingest_errors = {"ingest_errors_total": 0,
                              "nan_feature_errors": 0,
                              "scoring_errors": 0}
        # A1 (delta 13): recent keys already handed a decision — first
        # emission of a key wins. Bounded: oldest entries evicted past
        # RECENT_KEYS_MAX, so memory stays O(cap) on a 48-72h run.
        self._recent_keys = OrderedDict()
        self.duplicates_suppressed = 0
        self._lock = threading.Lock()
        # V1.11 (delta 23): trace-enabled is cached ONCE — the hot path
        # pays a boolean check, never a logger lookup (spec §8 hot-path
        # rule); logging is configured before any Pipeline is built
        self._trace_on = trace.isEnabledFor(logging.DEBUG)
        self.correlation = CorrelationChannel(
            self.out_dir / "correlation.jsonl",
            runtime_version=RUNTIME_VERSION,
            known_resolvers=known_resolvers)   # B3 (delta 15): None/disabled
        # Rule channel (delta 24): injected nids.rules.RuleChannel or
        # None. None = disabled: no rule_alerts.jsonl, no `rules` report
        # key, D28 attack decisions feed the aggregator as before
        # (byte-identical outputs). With a channel, Suricata (eve tail
        # hook) and Zeek (notice tail) alerts that pass the product
        # policy become incidents; d28_role "advisory" stops D28 attack
        # decisions from reaching the aggregator — they are still
        # written to decisions.jsonl and rank rule incidents through
        # the incident's d28_advisory block.
        self.rules = rules
        self._d28_alerting = rules is None or rules.d28_role == "alerting"
        self.aggregator = AlertAggregator(
            self.out_dir / "incidents.jsonl",
            runtime_version=RUNTIME_VERSION,
            enrich=(self._enrich_incident if rules is not None
                    else self.correlation.enrich_incident),
            # B6 (delta 17): forward every closed incident to the
            # sink — submit() is non-blocking/never-raises, so the
            # aggregator's lock is never held hostage
            on_close=(self.syslog.submit
                      if self.syslog is not None else None))
        if rules is not None:
            rules.bind(self.aggregator.submit, self.out_dir)
            if hasattr(self.teacher, "on_alert"):
                self.teacher.on_alert = rules.on_suricata_alert

    def _enrich_incident(self, incident):
        """Correlation enrichment + the rule channel's rule/d28_advisory
        blocks (rule incidents only)."""
        extra = dict(self.correlation.enrich_incident(incident) or {})
        extra.update(self.rules.enrich(incident))
        return extra

    def sink(self, event: dict):
        jappend(self.events_path, event)

    def _count_decision(self, rec):
        """Delta 11: fold one decision into the bounded aggregates —
        the per-decision list is gone, so this + the jappend'ed line on
        disk are the whole record. Caller holds self._lock."""
        self.n_decisions += 1
        self._route_counts[rec["route"]] = \
            self._route_counts.get(rec["route"], 0) + 1
        self._emitter_counts[rec["emitter"]] = \
            self._emitter_counts.get(rec["emitter"], 0) + 1
        self._scoring_latencies.append(rec["scoring_latency_ms"])

    def handle_flow(self, data: dict, emitter: str):
        """The scoring path: feature vector -> scorer -> one decision line.
        No teacher/audit/update call here; the post-detection aggregator
        (delta 7) consumes the emitted decision without altering it.
        P0-2: feature validation / scoring failures are isolated — the
        flow yields a structured error decision + ingest_error event and
        ingestion continues (never hidden, never scored as normal).
        A1 (delta 13): a key already handed a decision is suppressed
        here — counted, never scored, never a second decision line."""
        t0 = time.perf_counter()
        key = _safe_flow_key(data)
        with self._lock:
            if key in self._recent_keys:
                self.duplicates_suppressed += 1
                if self.duplicates_suppressed % 1000 == 0:
                    self.sink({"type": "duplicate_suppressed",
                               "n": self.duplicates_suppressed,
                               "runtime_version": RUNTIME_VERSION})
                return
            self._recent_keys[key] = None
            while len(self._recent_keys) > RECENT_KEYS_MAX:
                self._recent_keys.popitem(last=False)   # evict OLDEST
        try:
            x = build_vector(data, self.scorer.features)
            if np.isnan(x).any():
                raise _NanFeatureError(
                    "flow features contain NaN (missing/non-numeric values)")
            s = self.scorer.score_row(x)
        except Exception as e:                     # P0-2 fault isolation
            self._ingest_error(data, emitter, e, t0)
            return
        degraded = bool(getattr(self.teacher, "degraded", False))
        # A1: same key string as before (the guard computed it once) —
        # decision lines stay byte-identical for every non-duplicate flow
        rec = self._base_record(data, emitter, key)
        rec.update({
            "detector_context": s["pcts"],
            "fused": s["fused"],
            "fusion_pred": s["fusion_pred"],
            "core_alert": s["core_alert"],
            "specialist_alarms": s["spec_alarms"],
            "route": "uncertain" if degraded else s["route"],
            "verdict": "attack" if s["fusion_pred"] else "normal",
            "gray": s["gray"],
            "dispersion": s["dispersion"],
            "ood_frac": s["ood_frac"],
            "reason": _decide_reason(s) if not degraded else "degraded_escalation",
            "scoring_latency_ms": s["scoring_latency_ms"],
        })
        # XAI (delta 22): attack decisions ONLY — the explanation is
        # computed from the same x/s AFTER scoring, so it can never
        # change a detection field (scoring latency is measured inside
        # score_row and stays untouched). The explainer never raises
        # into handle_flow: any failure yields the error block and the
        # decision is still written (never lost to XAI, spec §5.5).
        # Normal/uncertain/error decisions never get the key.
        if self.explainer is not None and rec["verdict"] == "attack":
            t = time.perf_counter()
            try:
                e = self.explainer.explain(x, s)
                with self._lock:
                    self._n_explained += 1
            except Exception as err:
                e = {"method": "native-v1",
                     "error": type(err).__name__}
                with self._lock:
                    self._n_explain_errors += 1
            with self._lock:
                self._explain_latencies.append(
                    (time.perf_counter() - t) * 1000.0)
            rec["explanation"] = e
        if self.record_features:
            rec["x_raw"] = [_num(v) for v in x]
        with self._lock:
            self._count_decision(rec)
        self.fused_sample.append(s["fused"])
        jappend(self.decisions_path, rec)
        # V1.11 (delta 23): one trace record per decision — pure
        # observability AFTER the decision line is on disk; the cached
        # flag keeps the disabled cost to one boolean check
        if self._trace_on:
            trace.debug("decision", extra=logsetup.ev(
                "flow.decision", key=rec["key"], verdict=rec["verdict"],
                route=rec["route"], fused=rec["fused"]))
        # Post-detection triage (B4, delta 16) — phase 1: evaluate the
        # SAME already-emitted record and write triage's own additive
        # evidence (triage.jsonl / loop events). It runs BEFORE the
        # gate so a known-bad (ioc) match is known when the gate
        # decides: an ioc-matched ATTACK decision always bypasses the
        # gate (2026-10-07 review fix — enforce mode could otherwise
        # withhold a known-bad flow that triage never copies, leaving
        # it with no incident at all).
        triage_res = None
        if self.triage is not None:
            triage_res = self._triage_after_detection(rec)
        known_bad = triage_res is not None and triage_res["kind"] == "ioc"
        # Post-detection incident gate (delta 20): applies to attack
        # decisions only, after the decision line is on disk — a match
        # writes ONE gate.jsonl line; enforce mode withholds the
        # decision from the aggregator (the ONLY effect: verdicts,
        # decisions.jsonl, correlation and triage are untouched, and
        # the triage ioc copy below never passes through the gate).
        # Shadow mode changes nothing but the gate's own evidence.
        gated = False
        if self.gate is not None and rec["verdict"] == "attack":
            gated = self._gate_after_detection(
                rec, known_bad=known_bad) is not None
        # Rule channel (delta 24): every decision near the attack range
        # feeds the D28 advisory index (bounded) — ranking only.
        if self.rules is not None:
            self.rules.observe_decision(rec)
        # Post-detection layer (delta 7): consumes the emitted decision;
        # the raw log above is already on disk and is never altered.
        # d28_role "advisory" (delta 24): D28 never opens an incident.
        if rec["verdict"] == "attack" and self._d28_alerting and not (
                gated and self.gate.mode == "enforce"):
            self.aggregator.submit(rec)
        # Post-detection correlation channel (Step 3, delta 8): consumes
        # EVERY decision (attack + normal + uncertain); additive only.
        self.correlation.submit(rec)
        # Triage phase 2: an ioc match on a non-attack verdict submits
        # a SHALLOW COPY to the aggregator so an incident forms (after
        # the original's own submit, as before).
        if known_bad and rec["verdict"] != "attack":
            self._submit_ioc_copy(rec)

    def _gate_after_detection(self, rec, known_bad=False):
        """D37/D38 (delta 20): apply the injected IncidentGate to one
        already-emitted attack decision. Never mutates `rec`; never
        touches decisions.jsonl. One gate.jsonl line per MATCHED
        decision; returns the match dict (None = submitted as usual).
        Serialized like triage — handle_flow runs on the capture AND
        sweeper threads."""
        with self._gate_lock:
            res = self.gate.evaluate(rec, known_bad=known_bad)
            self.gate.record(res)
            if res is None:
                return None
            a = rec["attrs"]
            jappend(self.gate_path, {
                "type": "gate", "key": rec["key"], "ts": rec["ts"],
                "rule": res["rule"], "reason": res["reason"],
                "mode": self.gate.mode, "fused": rec["fused"],
                "dst_ip": a.get("dst_ip"), "dst_port": a.get("dst_port"),
                "runtime_version": RUNTIME_VERSION})
        return res

    def _triage_after_detection(self, rec):
        """B4 (delta 16): apply the injected TriageRules to one
        already-emitted decision. Never mutates `rec`; never touches
        decisions.jsonl. One triage.jsonl line per CHANGED decision;
        one triage_entry_expired loop event per rule id the first time
        its expiry is hit in this run (event emitted BEFORE the run's
        first change/ignore it belongs to). Returns the triage result
        (None = no rule matched) — handle_flow uses an ioc result to
        bypass the gate and to submit the ioc copy (phase 2)."""
        today = datetime.fromtimestamp(rec["decision_wall_ts"],
                                       timezone.utc).date()
        with self._triage_lock:
            warned_before = set(self.triage.expired_warned)
            res = self.triage.evaluate(rec, today)
            newly_expired = sorted(self.triage.expired_warned
                                   - warned_before)
            self._write_triage(rec, res)
        for rule_id in newly_expired:
            self.sink({"type": "triage_entry_expired",
                       "rule_id": rule_id,
                       "runtime_version": RUNTIME_VERSION})
        return res

    def _submit_ioc_copy(self, rec):
        """B4 phase 2: an ioc match on a NON-attack verdict forms an
        incident. The aggregator groups by canonical reason, so an ioc
        incident (signature ioc_match) never merges with a detector
        incident for the same pair. The copy is shallow: nothing
        downstream mutates the shared attrs dict."""
        copy = dict(rec)
        copy["verdict"] = "attack"
        copy["reason"] = "ioc_match"
        copy["route"] = "confident_attack"
        self.aggregator.submit(copy)

    def _write_triage(self, rec, res):
        """One triage.jsonl line per CHANGED decision (caller holds
        self._triage_lock)."""
        if res is None:
            return
        line = {"type": "triage", "key": rec["key"], "ts": rec["ts"],
                "rule_id": res["rule_id"], "kind": res["kind"],
                "raw_route": rec["route"],
                "raw_verdict": rec["verdict"],
                "triage_route": res["triage_route"],
                "runtime_version": RUNTIME_VERSION}
        if "tag" in res:
            line["tag"] = res["tag"]
        jappend(self.triage_path, line)

    def _flow_summary(self, data):
        def _pkts_sum(f, b):
            return _num((f or 0) + (b or 0)) \
                if f is not None or b is not None else None
        return {
            "dur_s": _num(data.get("flow_duration")),
            "bytes": _num((data.get("totlen_fwd_pkts") or 0)
                          + (data.get("totlen_bwd_pkts") or 0))
            if data.get("totlen_fwd_pkts") is not None
            or data.get("totlen_bwd_pkts") is not None else None,
            "pkts": _pkts_sum(data.get("tot_fwd_pkts"),
                              data.get("tot_bwd_pkts")),
        }

    def _base_record(self, data, emitter, key):
        """Decision-log contract fields shared by scored and error lines."""
        return {
            "type": "decision",
            "key": key,
            "ts": str(data.get("timestamp")),
            "mode": self.mode,
            "emitter": emitter,
            "degraded": bool(getattr(self.teacher, "degraded", False)),
            "decision_wall_ts": time.time(),
            "runtime_version": RUNTIME_VERSION,
            "provenance": {
                "model_sha256": self.scorer.model_set["payload_sha256"],
                "fusion_sha256":
                    self.scorer.model_set.get("fusion_artifact_sha256"),
                "manifest_ref": "PRODUCT_MANIFEST.json",
            },
            "teacher_label": None,
            "teacher_confidence": None,
            "teacher_label_age_ms": None,
            "flow": self._flow_summary(data),
            "attrs": {k: str(data.get(k)) for k in
                      ("src_ip", "src_port", "dst_ip", "dst_port",
                       "protocol")},
        }

    def _ingest_error(self, data, emitter, exc, t0):
        """P0-2: structured, auditable error path. Emits ONE error
        decision (route uncertain — escalated, never normal; verdict
        error — never aggregated as an attack), ONE ingest_error event,
        and updates the counters. The raw evidence stays on disk.
        Last resort: a failure INSIDE this handler must never kill the
        capture thread — it degrades to a fatal ingest_error event."""
        try:
            self._ingest_error_inner(data, emitter, exc, t0)
        except Exception as e2:
            try:
                self.sink({"type": "ingest_error_fatal",
                           "error": str(exc)[:200],
                           "handler_error": str(e2)[:200],
                           "emitter": emitter,
                           "ts": str(data.get("timestamp"))
                           if isinstance(data, dict) else None,
                           "runtime_version": RUNTIME_VERSION})
            except Exception:
                log.error("NIDS: ingest-error handler failed: %r; "
                          "original error: %r", e2, exc, exc_info=True)

    def _ingest_error_inner(self, data, emitter, exc, t0):
        err_class = ("nan_feature" if isinstance(exc, _NanFeatureError)
                     else "scoring_error")
        key = _safe_flow_key(data)
        rec = self._base_record(data, emitter, key)
        rec.update({
            "detector_context": {},
            "fused": None,
            "fusion_pred": False,
            "core_alert": False,
            "specialist_alarms": {},
            "route": "uncertain",
            "verdict": "error",
            "gray": False,
            "dispersion": None,
            "ood_frac": None,
            "reason": "ingest_error",
            "ingest_error": {"class": err_class,
                             "message": str(exc)[:300]},
            "scoring_latency_ms": round(
                (time.perf_counter() - t0) * 1000.0, 3),
        })
        if self.record_features:
            rec["x_raw"] = None
        with self._lock:
            self._count_decision(rec)
            self.ingest_errors["ingest_errors_total"] += 1
            self.ingest_errors["nan_feature_errors" if err_class == "nan_feature"
                               else "scoring_errors"] += 1
        jappend(self.decisions_path, rec)
        self.sink({"type": "ingest_error",
                   "error_class": err_class,
                   "error": str(exc)[:300],
                   "key": key,
                   "emitter": emitter,
                   "ts": rec["ts"],
                   "runtime_version": RUNTIME_VERSION})
        # correlation consumes EVERY decision (spec §7) — an errored
        # flow is still a real observed flow
        self.correlation.submit(rec)

    def merge_teacher(self, corr: dict, teacher_done_ts: float) -> int:
        """Delta 11: label-merge as a streaming rewrite of decisions.jsonl.
        The run's decision list no longer exists in memory, so this
        run's lines are read back from the bytes on disk: everything
        before self._decisions_start (previous runs, P0-1) is copied
        verbatim; a decision line whose canonical 5-tuple hits corr is
        labeled exactly as before and re-serialized; every other line
        is copied through with its ORIGINAL bytes. No labels => no
        rewrite at all (file stays byte-identical)."""
        if not corr:
            return 0
        p = self.decisions_path
        start = self._decisions_start
        # P0-1: this run must never resurrect or fabricate evidence. If
        # the file shrank below our start offset (external truncation or
        # deletion mid-run) there is nothing faithful to rewrite — skip
        # loudly instead of writing a file the run did not produce.
        if not p.is_file() or p.stat().st_size < start:
            if start:
                self.sink({"type": "teacher_merge_skipped",
                           "reason": "decisions.jsonl truncated"})
            return 0
        tmp = p.with_suffix(".tmp")
        n = 0
        lag_max = None
        with open(p, "rb") as fin, open(tmp, "wb") as fout:
            left = start
            while left:                    # previous runs: verbatim bytes
                chunk = fin.read(min(left, 1 << 20))
                if not chunk:
                    break
                fout.write(chunk)
                left -= len(chunk)
            for line in fin:               # this run's lines
                try:
                    r = json.loads(line)
                except ValueError:
                    fout.write(line)       # unparsable: copied verbatim
                    continue
                hit = None
                wall = None
                if isinstance(r, dict) and r.get("type") == "decision":
                    key = r.get("key")
                    wall = r.get("decision_wall_ts")
                    if key is not None:
                        hit = corr.get(str(key).rsplit("|", 1)[0])
                if hit and wall is not None:
                    r["teacher_label"] = hit["teacher_label"]
                    r["teacher_confidence"] = hit["confidence"]
                    r["teacher_label_age_ms"] = round(
                        (teacher_done_ts - wall) * 1000.0, 1)
                    lag = r["teacher_label_age_ms"]
                    if lag_max is None or lag > lag_max:
                        lag_max = lag
                    n += 1
                    fout.write(json.dumps(r).encode("utf-8") + b"\n")
                else:
                    fout.write(line)       # original bytes, unchanged
        if n == 0:
            tmp.unlink()                   # no labels: file untouched
            return 0
        with self._lock:                   # fold into the bounded budget
            if (self._teacher_lag_max is None
                    or lag_max > self._teacher_lag_max):
                self._teacher_lag_max = lag_max
        tmp.replace(p)                     # atomic: rewrite or nothing
        return n

    def enqueue_cases(self):
        """Escalated (uncertain) flows -> audit queue (no update executor).
        Delta 11: streams this run's section of decisions.jsonl (from the
        startup offset) instead of an in-memory decision list."""
        p = self.decisions_path
        if not p.is_file():
            return
        with open(p, "rb") as fh:
            fh.seek(self._decisions_start)
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(r, dict) or r.get("route") != "uncertain":
                    continue
                hit = self.corr.get(str(r["key"]).rsplit("|", 1)[0])
                self.worker.submit({
                    "corpus": f"live:{self.mode}",
                    "split": "live",
                    "label": "unknown",
                    "correction": hit["teacher_label"] if hit
                    else "unadjudicated",
                    "confidence": hit["confidence"] if hit else None,
                    "key": r["key"],
                    "fused": r["fused"],
                })

    def partial_snapshot(self, started_wall):
        """A2 (delta 14): partial-report body from the BOUNDED
        aggregates only. Copies happen under self._lock; the percentile
        math (_budget_summary) runs on the copied latency array outside
        it, so a checkpoint never holds the lock across heavy work.
        Never any per-decision list: this is O(1) state, always."""
        with self._lock:
            n = self.n_decisions
            route = dict(self._route_counts)
            emitter = dict(self._emitter_counts)
            lat = self._scoring_latencies[:]      # array copy, 8 B/flow
            teacher_lag_max = self._teacher_lag_max
            errors = dict(self.ingest_errors)
            duplicates = self.duplicates_suppressed
        worker = getattr(self, "worker", None)
        return {
            "version": RUNTIME_VERSION,
            "mode": self.mode,
            "final": False,
            "generated": datetime.now(timezone.utc).isoformat(
                timespec="seconds"),
            "uptime_s": round(max(time.time() - started_wall, 0.0), 1),
            "flows": n,
            "ingest_errors": errors,
            "duplicates_suppressed": duplicates,
            "route_counts": route,
            "emitter_counts": emitter,
            "budgets": _budget_summary(lat, teacher_lag_max, n),
            # bounded worker counter (delta 12; delta 19 dropped
            # n_trusted); 0 before the worker is wired (a checkpoint
            # can fire that early)
            "queue": {"n_cases": getattr(worker, "n_cases", 0)},
            "run_dir": str(self.out_dir),
        }

    def write_partial(self, started_wall):
        """A2 (delta 14): atomic partial-report checkpoint (tmp +
        replace). Never raises — a checkpoint failure must never kill
        the run or the capture thread; it is reported once to stderr
        and the previous partial file (if any) stays intact."""
        try:
            snap = self.partial_snapshot(started_wall)
            tmp = self.out_dir / "live_report.partial.json.tmp"
            tmp.write_text(json.dumps(snap, indent=2))
            tmp.replace(self.partial_report_path)
            log.debug("checkpoint written", extra=logsetup.ev(
                "checkpoint.written", path=str(self.partial_report_path)))
        except Exception as e:
            log.error("NIDS: partial report failed: %r", e)

    def run_common_tail(self, stats):
        # F2 (live validation 2026-09-20): drain the correlation channel
        # BEFORE the aggregator closes its incidents — an armed key with no
        # post-burst decision emits only here, and enrich_incident joins
        # events from the channel's emitted list at close time. Draining
        # first lets drain-emitted sweep events back-join the end_of_run
        # incidents; the reverse order orphaned them (measured: 3B
        # horizontal event referenced by 0 incidents, 3C joined 62/62).
        # Rule channel (delta 24): the teacher is already stopped —
        # consume the eve lines its last poll missed and the final Zeek
        # notices BEFORE the aggregator closes its incidents.
        if self.rules is not None:
            if hasattr(self.teacher, "drain"):
                self.teacher.drain()
            self.rules.stop()
        correlation = self.correlation.stop_flush()
        agg = self.aggregator.stop_flush()
        # B6 (delta 17): every close of the run (including the
        # end_of_run flushes above) is already on the sink's queue;
        # drain and stop it BOUNDED — a dead/hung syslog socket may
        # lose forwarding (counted) but must never hang the tail
        if self.syslog is not None:
            self.syslog.stop(timeout_s=SYSLOG_STOP_TIMEOUT_S)
        teacher_done = time.time()
        # Delta 11: no teacher in the tree consumes the flows argument
        # (LiveTeacher, _DegradedTeacher, test stubs ignore it) — pass an
        # empty tuple rather than materializing the run's decisions; the
        # merge below works from the on-disk log instead.
        self.corr = self.teacher.correlate(())
        n_labeled = self.merge_teacher(self.corr, teacher_done)
        self.enqueue_cases()
        self.worker.stop()
        self.worker.join()
        report = {
            "version": RUNTIME_VERSION,
            "mode": self.mode,
            "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "model_set": self.scorer.model_set,
            "load_info": self.scorer.load_info,
            "thresholds": self.scorer.tau,
            # Delta 11: report built from the bounded aggregates — values
            # identical to the decision-list derivation (guarded by
            # tests/test_p0_hardening.py)
            "flows": self.n_decisions,
            "ingest": {**stats,
                       "duplicates_suppressed": self.duplicates_suppressed},
            "ingest_errors": dict(self.ingest_errors),
            "route_counts": dict(self._route_counts),
            "emitter_counts": dict(self._emitter_counts),
            "budgets": _budget_summary(self._scoring_latencies,
                                       self._teacher_lag_max,
                                       self.n_decisions),
            "queue": {"n_cases": self.worker.n_cases},
            "drift": {"psi_fused": self.worker.psi_fused,
                      "n_live": self.worker.psi_n_live,
                      "threshold": PSI_THRESHOLD,
                      "exceeds": self.worker.psi_exceeds},
            "aggregation": agg,
            "correlation": correlation,
            "teacher": {
                "degraded": bool(getattr(self.teacher, "degraded", False)),
                "warning": getattr(self.teacher, "warning", None),
                "alerts": len(self.teacher.alerts),
                "labeled_flows": n_labeled,
                **getattr(self.teacher, "timings", {}),
            },
            "notes": [
                "V1.9: teacher is metadata/degraded-state support only, "
                "never a detector input",
                "V1.9: audit-only queue — a single PSI drift number is "
                "reported for owner review; there is no trigger, update, "
                "promotion or training path",
                "D28: fusion thresholds/weights loaded from the promoted "
                "d28_fusion.json artifact",
            ],
        }
        # B4 (delta 16): the `triage` block exists ONLY when the layer
        # is enabled — disabled runs keep today's exact report keys.
        if self.triage is not None:
            report["triage"] = self.triage.summary()
        # B6 (delta 17): same law as `triage` — the `alert_sink` block
        # exists ONLY when the sink is enabled.
        if self.syslog is not None:
            report["alert_sink"] = self.syslog.summary()
        # D37/D38 (delta 20): same law as `triage`/`alert_sink` — the
        # `incident_gate` block exists ONLY when the gate is enabled.
        if self.gate is not None:
            report["incident_gate"] = self.gate.summary()
        # XAI (delta 22): same law — the `explain` block exists ONLY
        # when the explainer is enabled. p50/p95 over the copied
        # latency array (None when no attack was explained); explained
        # counts successes, errors the error blocks (spec §5.4/§5.5).
        # Rule channel (delta 24): same law — the `rules` block exists
        # ONLY when the channel is enabled.
        if self.rules is not None:
            report["rules"] = self.rules.summary()
        if self.explainer is not None:
            lat = np.array(self._explain_latencies, dtype=np.float64)
            report["explain"] = {
                "enabled": True,
                "explained": self._n_explained,
                "errors": self._n_explain_errors,
                "latency_ms": {
                    "p50": round(float(np.percentile(lat, 50)), 4)
                    if len(lat) else None,
                    "p95": round(float(np.percentile(lat, 95)), 4)
                    if len(lat) else None,
                },
            }
        return report


class CheckpointThread(threading.Thread):
    """A2 (delta 14): rewrites live_report.partial.json every
    checkpoint_s until stopped. Daemon: a crash/power-off must never be
    blocked by this thread at interpreter exit. The wait-then-write
    loop does its file I/O strictly OUTSIDE self._lock (see
    Pipeline.partial_snapshot — copies under the lock, math and I/O
    outside). An interval of 0 (or less) disables writing entirely:
    wait(None) blocks until stop() instead of busy-looping."""

    def __init__(self, pipeline, started_wall, checkpoint_s):
        super().__init__(daemon=True)
        self.pipeline = pipeline
        self.started_wall = started_wall
        self.checkpoint_s = checkpoint_s
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        interval = self.checkpoint_s if self.checkpoint_s > 0 else None
        while not self._stop.wait(interval):
            self.pipeline.write_partial(self.started_wall)


class StatsThread(threading.Thread):
    """V1.11 (delta 23): DEBUG pipeline.stats tick every interval_s —
    a small flat set of counters from the bounded aggregates
    (Pipeline.partial_snapshot) plus the logsetup drop total. Daemon,
    mirroring CheckpointThread; started only when the runtime logger is
    at DEBUG, so an INFO run carries neither the thread nor any
    per-tick cost (spec §6/§8). An interval of 0 (or less) disables
    ticking entirely: wait(None) blocks until stop() instead of
    busy-looping."""

    def __init__(self, pipeline, started_wall, interval_s=10.0):
        super().__init__(daemon=True)
        self.pipeline = pipeline
        self.started_wall = started_wall
        self.interval_s = interval_s
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        interval = self.interval_s if self.interval_s > 0 else None
        while not self._stop.wait(interval):
            try:
                self._tick()
            except Exception:
                # one bad tick must not kill the thread through the
                # excepthook — log and keep the run's stats alive
                log.warning("stats tick failed", exc_info=True)

    def _tick(self):
        snap = self.pipeline.partial_snapshot(self.started_wall)
        counters = {
            "flows": snap["flows"],
            "duplicates_suppressed": snap["duplicates_suppressed"],
            "queue_n_cases": snap["queue"]["n_cases"],
            **snap["ingest_errors"],
            **{f"route_{k}": v
               for k, v in snap["route_counts"].items()},
        }
        counters["log_dropped"] = logsetup.dropped()
        log.debug("stats", extra=logsetup.ev("pipeline.stats",
                                             **counters))


def run_replay(pcaps, out_dir, scorer, teacher=None, known_resolvers=None,
               triage=None, syslog=None, gate=None, explain=False,
               rules=None):
    """Replay assembly (v13 run_replay; scorer/teacher injected). B3
    (delta 15): known_resolvers feeds the correlation channel's DNS
    detector (None = disabled). B4 (delta 16): triage (a TriageRules
    or None) runs post-detection; None keeps every output
    byte-identical and creates no triage.jsonl. B6 (delta 17): syslog
    (an IncidentSyslogSink or None) forwards every closed incident;
    None keeps every output byte-identical. D37/D38 (delta 20): gate
    (an IncidentGate or None) picks which attack decisions become
    incidents; None keeps every output byte-identical and creates no
    gate.jsonl. XAI (delta 22): explain=True attaches the live
    explainer — attack decisions gain an `explanation` block and the
    report an `explain` block; False (default) keeps every output
    byte-identical."""
    from .capture import run_replay_pcaps
    p = Pipeline("replay", scorer, out_dir, teacher=teacher,
                 known_resolvers=known_resolvers, triage=triage,
                 syslog=syslog, gate=gate, explain=explain, rules=rules)
    if p.teacher.degraded:
        p.sink({"type": "teacher_warning", "warning": p.teacher.warning})
    p.worker = AuditWorker(p.sink, p.out_dir)
    p.worker.attach_drift(scorer.ref_fused, p.fused_sample)
    p.worker.start()
    p.teacher.start()
    if rules is not None:
        rules.start()
    started = time.time()
    log.info("run started", extra=logsetup.ev(
        "run.started", mode="replay", out_dir=str(p.out_dir)))
    stats_thread = None
    if log.isEnabledFor(logging.DEBUG):   # V1.11 (delta 23): DEBUG only
        stats_thread = StatsThread(p, started)
        stats_thread.start()
    stats = run_replay_pcaps(pcaps, p.handle_flow)
    if stats_thread is not None:
        stats_thread.stop()
        stats_thread.join(timeout=5.0)
    p.teacher.stop()
    if hasattr(p.teacher, "join"):
        p.teacher.join(timeout=60)
    report = p.run_common_tail(stats)
    report["replay"] = {"pcaps": [str(x) for x in pcaps]}
    report["run_dir"] = str(p.out_dir)
    log.info("run stopped", extra=logsetup.ev(
        "run.stopped", mode="replay", flows=report["flows"],
        elapsed_s=round(time.time() - started, 3)))
    # P0-1: each run owns its directory — the report is written fresh,
    # never merged with a previous run's report
    p.report_path.write_text(json.dumps(report, indent=2))
    print(json.dumps({k: report[k] for k in
                      ("mode", "flows", "route_counts", "budgets", "queue")},
                     indent=2))
    return report


def run_live_mode(iface, pcap_stream, out_dir, scorer, eve_path,
                  teacher=None, record_features=False,
                  capture_file=None, capture_err_log=None,
                  stop_event=None, checkpoint_s=60, known_resolvers=None,
                  triage=None, syslog=None, gate=None, iface_meta=None,
                  explain=False, rules=None):
    """Live assembly (v13 run_live_mode; scorer/paths injected). F3:
    capture_file selects the no-drop file-tail producer instead of the
    dumpcap stdout pipe. stop_event (SIGTERM-race fix): when the caller
    armed a stop Event BEFORE the scorer load (cmd_live), that SAME
    event is reused here — the handlers below set it and run_live
    watches it, so a stop arriving between the caller's post-load check
    and this function's handler installation can no longer be lost on
    an event nobody reads. A pre-set event ends the run promptly (the
    run_live watchdog + loop check it). A2 (delta 14): checkpoint_s > 0
    starts the partial-report daemon thread with the run (interval in
    seconds; 0 = off); it is stopped and joined BEFORE run_common_tail,
    so the final report never races a partial write. B4 (delta 16):
    triage (a TriageRules or None) runs post-detection; None keeps
    every output byte-identical and creates no triage.jsonl. B6
    (delta 17): syslog (an IncidentSyslogSink or None) forwards every
    closed incident; None keeps every output byte-identical. D37/D38
    (delta 20): gate (an IncidentGate or None) picks which attack
    decisions become incidents; None keeps every output byte-identical
    and creates no gate.jsonl. V1.10 (delta 21): iface_meta
    ({"iface", "mode": "auto"|"explicit", "follow_s"} or None) — cmd_live
    passes it for both -i modes; it emits the iface_selected loop event
    at run start and, under auto with follow_s > 0, runs the debounced
    default-route follow watcher whose confirmed switch stops the run
    cleanly and lands in the report's `capture` block (switched_to);
    None keeps every existing caller byte-identical. XAI (delta 22):
    explain=True attaches the live explainer — attack decisions gain
    an `explanation` block and the report an `explain` block; False
    (default) keeps every output byte-identical."""
    from .capture import run_live
    p = Pipeline("live", scorer, out_dir, teacher=teacher,
                 record_features=record_features,
                 known_resolvers=known_resolvers, triage=triage,
                 syslog=syslog, gate=gate, explain=explain, rules=rules)
    if p.teacher.degraded:
        p.sink({"type": "teacher_warning", "warning": p.teacher.warning})
        print(f"WARNING: {p.teacher.warning}")
        log.warning("degraded teacher: %s", p.teacher.warning,
                    extra=logsetup.ev("teacher.degraded"))
    p.teacher.start()
    if rules is not None:
        rules.start()
    p.worker = AuditWorker(p.sink, p.out_dir)
    p.worker.attach_drift(scorer.ref_fused, p.fused_sample)
    p.worker.start()
    started = time.time()
    ckpt = None
    if checkpoint_s > 0:          # A2 (delta 14): 0 disables
        ckpt = CheckpointThread(p, started, checkpoint_s)
        ckpt.start()
    stats_thread = None
    if log.isEnabledFor(logging.DEBUG):   # V1.11 (delta 23): DEBUG only
        stats_thread = StatsThread(p, started)
        stats_thread.start()
    stop = stop_event if stop_event is not None else threading.Event()
    # V1.10 (delta 21): capture-interface evidence + the -i auto
    # follow watcher. The iface_selected loop event is written at run
    # start for BOTH -i modes; only an auto run with follow_s > 0
    # starts the watcher — its confirmed switch sets the RUN's stop
    # event so shutdown takes the normal clean path (report written,
    # pointer finished) and cmd_live turns switched_to into exit 75.
    watcher = None
    if iface_meta is not None:
        p.sink({"type": "iface_selected",
                "iface": iface_meta.get("iface"),
                "mode": iface_meta.get("mode"),
                "runtime_version": RUNTIME_VERSION})
        follow_s = float(iface_meta.get("follow_s") or 0)
        if iface_meta.get("mode") == "auto" and follow_s > 0:
            from .netiface import IfaceFollowWatcher
            watcher = IfaceFollowWatcher(
                iface_meta.get("iface"), follow_s, stop, p.sink,
                RUNTIME_VERSION)
            watcher.start()

    def bye(signum, frame):
        stop.set()

    import signal
    signal.signal(signal.SIGINT, bye)
    signal.signal(signal.SIGTERM, bye)
    print(f"live on {iface} via "
          f"{'FIFO ' + str(pcap_stream) if pcap_stream else 'dumpcap'} — "
          f"Ctrl-C to stop")
    log.info("run started", extra=logsetup.ev(
        "run.started", mode="live", iface=iface, out_dir=str(p.out_dir)))
    stats = run_live(iface, pcap_stream, p.handle_flow, stop,
                     capture_file=capture_file,
                     err_log=capture_err_log)
    if watcher is not None:       # V1.10: a switch already stopped the
        watcher.stop()            # RUN; stop the watcher itself bounded
        watcher.join(timeout=5.0)
    if ckpt is not None:          # A2: stop BEFORE the tail — the final
        ckpt.stop()               # report must never race a partial write
        ckpt.join(timeout=5.0)
    if stats_thread is not None:  # V1.11: same bounded stop as the ckpt
        stats_thread.stop()
        stats_thread.join(timeout=5.0)
    p.teacher.stop()
    report = p.run_common_tail(stats)
    report["run_dir"] = str(p.out_dir)
    log.info("run stopped", extra=logsetup.ev(
        "run.stopped", mode="live", flows=report["flows"],
        elapsed_s=round(time.time() - started, 3)))
    # V1.10 (delta 21): the `capture` block exists ONLY for -i auto
    # runs — an explicit -i keeps the report byte-identical (the same
    # law as `triage`/`alert_sink`/`incident_gate`).
    if iface_meta is not None and iface_meta.get("mode") == "auto":
        report["capture"] = {
            "iface": iface_meta.get("iface"),
            "mode": "auto",
            "follow_s": float(iface_meta.get("follow_s") or 0),
            "switched_to": (watcher.switched_to
                            if watcher is not None else None),
        }
    # P0-1: each run owns its directory — the report is written fresh,
    # never merged with a previous run's report
    p.report_path.write_text(json.dumps(report, indent=2))
    print(json.dumps({k: report[k] for k in
                      ("mode", "flows", "route_counts", "budgets", "queue")},
                     indent=2))
    return report


def status(out_dir):
    """Report summary (v13 status; model_set pointer logic removed).
    P0-1: resolves through the latest.json run pointer when out_dir is
    a runs root (no live_report.json beside the pointer). Monitoring:
    an ACTIVE run (pointer present, report not yet written) reports
    running identity + live decision count instead of 'no report yet';
    A2 (delta 14) adds the last live_report.partial.json checkpoint
    when one exists (best effort, never a gate input)."""
    run_dir, run_id = resolve_run_dir(out_dir)
    rep = Path(run_dir) / "live_report.json"
    if rep.is_file():
        r = json.loads(rep.read_text())
        out = {k: r.get(k) for k in
               ("version", "mode", "flows", "route_counts",
                "budgets", "queue")}
        out["run_id"] = run_id or r.get("run_id")
        print(json.dumps(out, indent=2))
        return
    ptr = Path(out_dir) / "latest.json"
    if ptr.is_file():
        try:
            p = json.loads(ptr.read_text())
            n = 0
            dec = Path(run_dir) / "decisions.jsonl"
            if dec.is_file():
                with open(dec, "rb") as fh:
                    n = sum(1 for _ in fh)
            out = {
                "status": "running",
                "run_id": p.get("run_id"),
                "run_dir": str(run_dir),
                "mode": p.get("mode"),
                "started_utc": p.get("started_utc"),
                "flows_so_far": n,
            }
            # A2 (delta 14): surface the last partial-report checkpoint
            # while the run is active — best effort only: a truncated /
            # corrupt partial file must never crash status and is
            # required by no gate.
            partial = Path(run_dir) / "live_report.partial.json"
            if partial.is_file():
                try:
                    pr = json.loads(partial.read_text())
                    if isinstance(pr, dict):
                        out["partial_report"] = {
                            k: pr.get(k) for k in
                            ("generated", "uptime_s", "flows",
                             "route_counts")}
                except (OSError, ValueError):
                    pass
            print(json.dumps(out, indent=2))
            return
        except (OSError, ValueError):
            pass
    print(json.dumps({"status": "no report yet", "out_dir": str(out_dir)}))
