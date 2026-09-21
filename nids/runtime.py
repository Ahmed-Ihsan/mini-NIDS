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
"""
import json
import queue as queue_mod
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from .aggregation import AlertAggregator
from .correlation import CorrelationChannel
from .alerts import canon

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
        self.decisions_path.unlink(missing_ok=True)
        self.events_path.unlink(missing_ok=True)
        self.decisions = []
        self.fused_sample = deque(maxlen=5000)
        self.record_features = record_features
        self.corr = {}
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
        (delta 7) consumes the emitted decision without altering it."""
        from .features import build_vector
        x = build_vector(data, self.scorer.features)
        s = self.scorer.score_row(x)
        degraded = bool(getattr(self.teacher, "degraded", False))
        rec = {
            "type": "decision",
            "key": flow_key(data),
            "ts": str(data["timestamp"]),
            "mode": self.mode,
            "emitter": emitter,
            "detector_context": s["pcts"],
            "fused": s["fused"],
            "fusion_pred": s["fusion_pred"],
            "core_alert": s["core_alert"],
            "specialist_alarms": s["spec_alarms"],
            "route": "uncertain" if degraded else s["route"],
            "verdict": "attack" if s["fusion_pred"] else "normal",
            "degraded": degraded,
            "gray": s["gray"],
            "dispersion": s["dispersion"],
            "ood_frac": s["ood_frac"],
            "reason": _decide_reason(s) if not degraded else "degraded_escalation",
            "scoring_latency_ms": s["scoring_latency_ms"],
            "decision_wall_ts": time.time(),
            "runtime_version": RUNTIME_VERSION,
            "provenance": {
                "model_sha256": self.scorer.model_set["payload_sha256"],
                "fusion_sha256": self.scorer.model_set.get("fusion_artifact_sha256"),
                "manifest_ref": "PRODUCT_MANIFEST.json",
            },
            "teacher_label": None,
            "teacher_confidence": None,
            "teacher_latency_ms": None,
            "flow": {
                "dur_s": _num(data.get("flow_duration")),
                "bytes": _num((data.get("totlen_fwd_pkts") or 0)
                              + (data.get("totlen_bwd_pkts") or 0))
                if data.get("totlen_fwd_pkts") is not None
                or data.get("totlen_bwd_pkts") is not None else None,
                "pkts": _num((data.get("tot_fwd_pkts") or 0)
                             + (data.get("tot_bwd_pkts") or 0))
                if data.get("tot_fwd_pkts") is not None
                or data.get("tot_bwd_pkts") is not None else None,
            },
            "attrs": {k: str(data.get(k)) for k in
                      ("src_ip", "src_port", "dst_ip", "dst_port", "protocol")},
        }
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
        tmp = self.decisions_path.with_suffix(".tmp")
        with open(tmp, "w") as f:
            for r in lines:
                f.write(json.dumps(r) + "\n")
        tmp.replace(self.decisions_path)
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
    merged = {}
    if p.report_path.exists():
        merged = json.loads(p.report_path.read_text())
    merged.update(report)
    p.report_path.write_text(json.dumps(merged, indent=2))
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
    merged = {}
    if p.report_path.exists():
        merged = json.loads(p.report_path.read_text())
    merged.update(report)
    p.report_path.write_text(json.dumps(merged, indent=2))
    print(json.dumps({k: report[k] for k in
                      ("mode", "flows", "route_counts", "budgets", "queue")},
                     indent=2))
    return report


def status(out_dir):
    """Report summary (v13 status; model_set pointer logic removed)."""
    out_dir = Path(out_dir)
    rep = out_dir / "live_report.json"
    if rep.exists():
        r = json.loads(rep.read_text())
        print(json.dumps({k: r.get(k) for k in
                          ("version", "mode", "flows", "route_counts",
                           "budgets", "queue")}, indent=2))
    else:
        print(json.dumps({"status": "no report yet", "out_dir": str(out_dir)}))
