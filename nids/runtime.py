"""V1.9 runtime — pipeline assembly: capture -> D28 scoring -> audit trail.

Provenance
# origin:   v13-live-inline/scripts/live_pipeline.py (Pipeline, route_counts,
#           emitter_counts, budget_summary, run_replay/run_live_mode/status)
#           v13-live-inline/scripts/feedback.py (FeedbackWorker -> AuditWorker)
#           v13-live-inline/scripts/common.py (flow_key, jappend, T_TRUST,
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
"""
import json
import os
import queue as queue_mod
import secrets
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from .aggregation import AlertAggregator
from .correlation import CorrelationChannel
from .alerts import canon
from .features import build_vector

T_TRUST = 0.80        # D2 trusted flag (audit classification only)
TRIGGER_POOL = 50     # D7 (audit signal only — never executed)
PSI_THRESHOLD = 0.2   # D7 (audit signal only)
PSI_MIN_SAMPLE = 200  # live PSI guard

RUNTIME_VERSION = "V1.9"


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


def budget_summary(decisions):
    lat = np.array([d["scoring_latency_ms"] for d in decisions],
                   dtype=np.float64)
    tl = [d["teacher_latency_ms"] for d in decisions
          if d["teacher_latency_ms"] is not None]
    return {
        "n": len(decisions),
        "scoring_p50_ms": round(float(np.percentile(lat, 50)), 2) if len(lat) else None,
        "scoring_p99_ms": round(float(np.percentile(lat, 99)), 2) if len(lat) else None,
        "scoring_max_ms": round(float(lat.max()), 2) if len(lat) else None,
        "teacher_max_lag_ms": round(max(tl), 1) if tl else None,
        "budget_scoring_ms": 5000,
        "budget_teacher_ms": 60000,
    }


class AuditWorker(threading.Thread):
    """Audit-only feedback mirror (V1.9). Cases are mirrored to
    feedback_queue.jsonl; at drain end the D7/PSI trigger is EVALUATED AND
    LOGGED — never executed. On fire: {"type": "update_denied"}.

    Provenance: v13 feedback.py FeedbackWorker; delta (1) update executor
    removed (update_bridge/run_update not carried — no promotion path);
    (2) mirror path parameterized; (3) PSI carried from v06.
    """

    def __init__(self, sink, out_dir):
        super().__init__(daemon=True)
        self.q = queue_mod.Queue()
        self.sink = sink
        self.out_dir = Path(out_dir)
        self.cases = []
        self.update_result = {"denied": "V1.9 audit-only — no update path"}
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
        mirror = self.out_dir / "feedback_queue.jsonl"
        while not (self._stop.is_set() and self.q.empty()):
            try:
                case = self.q.get(timeout=0.5)
            except queue_mod.Empty:
                continue
            self.cases.append(case)
            jappend(mirror, case)
        self._final_trigger()

    def _final_trigger(self):
        trusted = sum(1 for c in self.cases if c.get("trusted"))
        ev = {"type": "d7_trigger", "queue_trusted": trusted,
              "n_cases": len(self.cases)}
        fire = trusted >= TRIGGER_POOL
        if self.live_fused is not None:
            sample = [float(x) for x in self.live_fused]
            if self.ref_fused is not None and len(sample) >= PSI_MIN_SAMPLE:
                psi_val = psi(self.ref_fused,
                              np.asarray(sample, dtype=np.float64))
                ev["psi"] = {"psi_fused": round(float(psi_val), 4),
                             "n_live": len(sample),
                             "threshold": PSI_THRESHOLD}
                fire = fire or psi_val > PSI_THRESHOLD
        ev["fires"] = bool(fire)
        self.sink(ev)
        if fire:
            self.sink({"type": "update_denied",
                       "reason": "V1.9 has no update/promotion path; "
                                 "trigger recorded for owner review only"})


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
                 record_features=False):
        self.mode = mode
        self.scorer = scorer
        self.teacher = teacher if teacher is not None else _DegradedTeacher()
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.decisions_path = self.out_dir / "decisions.jsonl"
        self.events_path = self.out_dir / "loop_events.jsonl"
        self.report_path = self.out_dir / "live_report.json"
        # P0-1: NO unlink here — evidence from a previous run in this
        # directory is preserved; run isolation is the caller's duty
        # (allocate_run_dir / CLI run-id directories).
        self.decisions = []
        self.fused_sample = deque(maxlen=5000)
        self.record_features = record_features
        self.corr = {}
        self.ingest_errors = {"ingest_errors_total": 0,
                              "nan_feature_errors": 0,
                              "scoring_errors": 0}
        self._lock = threading.Lock()
        self.correlation = CorrelationChannel(
            self.out_dir / "correlation.jsonl",
            runtime_version=RUNTIME_VERSION)
        self.aggregator = AlertAggregator(
            self.out_dir / "incidents.jsonl",
            runtime_version=RUNTIME_VERSION,
            enrich=self.correlation.enrich_incident)

    def sink(self, event: dict):
        jappend(self.events_path, event)

    def handle_flow(self, data: dict, emitter: str):
        """The scoring path: feature vector -> scorer -> one decision line.
        No teacher/audit/update call here; the post-detection aggregator
        (delta 7) consumes the emitted decision without altering it.
        P0-2: feature validation / scoring failures are isolated — the
        flow yields a structured error decision + ingest_error event and
        ingestion continues (never hidden, never scored as normal)."""
        t0 = time.perf_counter()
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
        rec = self._base_record(data, emitter, flow_key(data))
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
        if self.record_features:
            rec["x_raw"] = [_num(v) for v in x]
        with self._lock:
            self.decisions.append(rec)
        self.fused_sample.append(s["fused"])
        jappend(self.decisions_path, rec)
        # Post-detection layer (delta 7): consumes the emitted decision;
        # the raw log above is already on disk and is never altered.
        if rec["verdict"] == "attack":
            self.aggregator.submit(rec)
        # Post-detection correlation channel (Step 3, delta 8): consumes
        # EVERY decision (attack + normal + uncertain); additive only.
        self.correlation.submit(rec)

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
            "teacher_latency_ms": None,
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
                print(f"NIDS: ingest-error handler failed: {e2!r}; "
                      f"original error: {exc!r}", file=sys.stderr)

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
            self.decisions.append(rec)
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
        n = 0
        with self._lock:
            for r in self.decisions:
                hit = corr.get(r["key"].rsplit("|", 1)[0])
                if hit:
                    r["teacher_label"] = hit["teacher_label"]
                    r["teacher_confidence"] = hit["confidence"]
                    r["teacher_latency_ms"] = round(
                        (teacher_done_ts - r["decision_wall_ts"]) * 1000.0, 1)
                    n += 1
            lines = list(self.decisions)
        # P0-1: the label-merge rewrite persists THIS run's lines only —
        # it must never truncate evidence appended by previous runs.
        # No labels => no rewrite at all (file stays byte-identical).
        # Corner: if the file somehow holds FEWER lines than this run
        # produced (external truncation mid-run), keep=[] is the safe
        # choice — this run's labeled lines are never dropped.
        if n == 0:
            return n
        p = self.decisions_path
        existing = p.read_text().splitlines() if p.is_file() else []
        keep = existing[:-len(lines)] if len(existing) >= len(lines) else []
        tmp = p.with_suffix(".tmp")
        with open(tmp, "w") as f:
            for l in keep:
                f.write(l + "\n")
            for r in lines:
                f.write(json.dumps(r) + "\n")
        tmp.replace(p)
        return n

    def enqueue_cases(self):
        """Escalated (uncertain) flows -> audit queue (no update executor)."""
        for r in list(self.decisions):
            if r["route"] != "uncertain":
                continue
            hit = self.corr.get(r["key"].rsplit("|", 1)[0])
            trusted = bool(hit and hit["confidence"] >= T_TRUST)
            self.worker.submit({
                "corpus": f"live:{self.mode}",
                "split": "live",
                "label": "unknown",
                "correction": hit["teacher_label"] if hit else "unadjudicated",
                "confidence": hit["confidence"] if hit else None,
                "trusted": trusted,
                "key": r["key"],
                "fused": r["fused"],
            })

    def run_common_tail(self, stats):
        # F2 (live validation 2026-09-20): drain the correlation channel
        # BEFORE the aggregator closes its incidents — an armed key with no
        # post-burst decision emits only here, and enrich_incident joins
        # events from the channel's emitted list at close time. Draining
        # first lets drain-emitted sweep events back-join the end_of_run
        # incidents; the reverse order orphaned them (measured: 3B
        # horizontal event referenced by 0 incidents, 3C joined 62/62).
        correlation = self.correlation.stop_flush()
        agg = self.aggregator.stop_flush()
        teacher_done = time.time()
        self.corr = self.teacher.correlate(self.decisions)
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
            "flows": len(self.decisions),
            "ingest": stats,
            "ingest_errors": dict(self.ingest_errors),
            "route_counts": route_counts(self.decisions),
            "emitter_counts": emitter_counts(self.decisions),
            "budgets": budget_summary(self.decisions),
            "queue": {"n_cases": len(self.worker.cases),
                      "update": self.worker.update_result},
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
                "V1.9: audit-only queue — D7/PSI trigger logged, never "
                "executed; no update/promotion/training path exists",
                "D28: fusion thresholds/weights loaded from the promoted "
                "d28_fusion.json artifact",
            ],
        }
        return report


def run_replay(pcaps, out_dir, scorer, teacher=None):
    """Replay assembly (v13 run_replay; scorer/teacher injected)."""
    from .capture import run_replay_pcaps
    p = Pipeline("replay", scorer, out_dir, teacher=teacher)
    if p.teacher.degraded:
        p.sink({"type": "teacher_warning", "warning": p.teacher.warning})
    p.worker = AuditWorker(p.sink, p.out_dir)
    p.worker.attach_drift(scorer.ref_fused, p.fused_sample)
    p.worker.start()
    p.teacher.start()
    stats = run_replay_pcaps(pcaps, p.handle_flow)
    p.teacher.stop()
    if hasattr(p.teacher, "join"):
        p.teacher.join(timeout=60)
    report = p.run_common_tail(stats)
    report["replay"] = {"pcaps": [str(x) for x in pcaps]}
    report["run_dir"] = str(p.out_dir)
    # P0-1: each run owns its directory — the report is written fresh,
    # never merged with a previous run's report
    p.report_path.write_text(json.dumps(report, indent=2))
    print(json.dumps({k: report[k] for k in
                      ("mode", "flows", "route_counts", "budgets", "queue")},
                     indent=2))
    return report


def run_live_mode(iface, pcap_stream, out_dir, scorer, eve_path,
                  teacher=None, record_features=False,
                  capture_file=None, capture_err_log=None):
    """Live assembly (v13 run_live_mode; scorer/paths injected). F3:
    capture_file selects the no-drop file-tail producer instead of the
    dumpcap stdout pipe."""
    from .capture import run_live
    p = Pipeline("live", scorer, out_dir, teacher=teacher,
                 record_features=record_features)
    if p.teacher.degraded:
        p.sink({"type": "teacher_warning", "warning": p.teacher.warning})
        print(f"WARNING: {p.teacher.warning}")
    p.teacher.start()
    p.worker = AuditWorker(p.sink, p.out_dir)
    p.worker.attach_drift(scorer.ref_fused, p.fused_sample)
    p.worker.start()
    stop = threading.Event()

    def bye(signum, frame):
        stop.set()

    import signal
    signal.signal(signal.SIGINT, bye)
    signal.signal(signal.SIGTERM, bye)
    print(f"live on {iface} via "
          f"{'FIFO ' + str(pcap_stream) if pcap_stream else 'dumpcap'} — "
          f"Ctrl-C to stop")
    stats = run_live(iface, pcap_stream, p.handle_flow, stop,
                     capture_file=capture_file,
                     err_log=capture_err_log)
    p.teacher.stop()
    report = p.run_common_tail(stats)
    report["run_dir"] = str(p.out_dir)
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
    running identity + live decision count instead of 'no report yet'."""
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
            print(json.dumps({
                "status": "running",
                "run_id": p.get("run_id"),
                "run_dir": str(run_dir),
                "mode": p.get("mode"),
                "started_utc": p.get("started_utc"),
                "flows_so_far": n,
            }, indent=2))
            return
        except (OSError, ValueError):
            pass
    print(json.dumps({"status": "no report yet", "out_dir": str(out_dir)}))
