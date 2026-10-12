"""V1.9 aggregation — post-detection Alert Aggregator (incident layer).

Provenance
# origin:   new — V1.9 post-detection layer (no research equivalent)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. Sessionizes emitted attack decisions
#           (verdict == "attack") into incidents on EVENT TIME. The
#           frozen detector/fusion/thresholds are NOT touched: this
#           layer consumes emitted decisions and never alters a
#           verdict, a route, or the raw decision log. Window close
#           rule: watermark - last_seen >= gap, or lifetime cap, or
#           end-of-run flush. Wall-clock is never a time source.
#           Spec: docs/superpowers/specs/2026-09-19-alert-aggregation-design.md
#           Incident schema: PRODUCT_CONTRACTS.md section 5.
#           V1.9 Step 3: optional enrich callback (default None) is
#           called with the closed record BEFORE the line is written;
#           its returned dict is merged additively. Absent => the
#           record is byte-identical to Step 1 (correlation spec
#           section 5).
#           V1.9 P0-1 hardening: startup no longer deletes
#           incidents.jsonl — evidence is never destroyed; run
#           isolation is the caller's duty (run-id directories).
#           V1.10 B6 (2026-10-03): optional on_close callback (default
#           None) — called with the closed record AFTER the line is on
#           disk in incidents.jsonl (incident syslog sink,
#           nids.sink). Its exceptions are swallowed: the aggregator
#           must never fail because of the sink. With on_close unset
#           the record — and every byte of incidents.jsonl — is
#           identical to the pre-B6 law.
#           V1.9 XAI Task 3 (2026-10-07, spec
#           docs/superpowers/specs/2026-10-07-xai-design.md §5.3):
#           decision "explanation" blocks (attack decisions, --explain
#           only) are folded into a per-incident explain.IncidentRollup
#           and closed incidents carry "explanation" — a block HARD-
#           capped at 600 serialized bytes (the syslog sink forwards the
#           whole record) — between runtime_version and anything enrich
#           adds. Error blocks are never rolled up. Decisions without an
#           explanation roll up nothing: the record — and every byte of
#           incidents.jsonl — is identical to the pre-XAI law.
#           V1.11 logging (2026-10-11, application logging spec):
#           incident.opened / incident.closed at DEBUG (sims reuse
#           this aggregator and stay quiet at INFO); a failing on_close
#           sink is still swallowed but now logged at WARNING with its
#           traceback. Records and incidents.jsonl are unchanged.
"""
import json
import logging
import math
import threading
from datetime import datetime
from pathlib import Path

from . import logsetup
from .explain import IncidentRollup

log = logging.getLogger(__name__)

INACTIVITY_GAP_S = 60.0      # operational sessionization parameter —
MAX_LIFETIME_S = 900.0       # NOT a detection threshold, not a frozen artifact
MAX_PORTS_EVIDENCE = 64
MAX_KEYS_EVIDENCE = 256


def canonical_token(v):
    """Canonical identity token: str(v).strip().lower(). Formatting and
    casing differences must never split one logical cluster (spec §4)."""
    return str(v).strip().lower()


def parse_ts(ts, fallback=None):
    """Decision ts -> event-time epoch float. The live/replay decision
    carries str(float epoch); ISO-8601 is accepted defensively."""
    try:
        return float(ts)
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(ts)).timestamp()
    except (TypeError, ValueError):
        return fallback


def group_key_for(rec):
    """Incident grouping identity: (src_ip, dst_ip, canonical reason,
    canonical protocol). Score, route, specialist alarms, ports and
    timestamps are NEVER part of the identity (spec §4)."""
    a = rec.get("attrs") or {}
    return "|".join((
        str(a.get("src_ip")), str(a.get("dst_ip")),
        canonical_token(rec.get("reason", "")),
        canonical_token(a.get("protocol", ""))))


def _p95(sorted_vals):
    """Nearest-rank 95th percentile over ascending values."""
    n = len(sorted_vals)
    if not n:
        return None
    return sorted_vals[max(0, math.ceil(0.95 * n) - 1)]


def _sorted_ports(ports):
    """Numeric-ish sort for evidence display ('80' < '443' < '8080')."""
    def sk(s):
        return (0, int(s), "") if s.isdigit() else (1, 0, s)
    return sorted(ports, key=sk)


class AlertAggregator:
    """Event-time sessionizer: attack decisions -> incidents.

    O(1) per submit. Closes happen (a) opportunistically inside
    submit() — event-driven, deterministic in replay — and (b) in
    stop_flush() with close_reason="end_of_run" (idempotent). Thread-
    safe: submit may be called from the capture thread.
    """

    def __init__(self, incidents_path, gap_s=INACTIVITY_GAP_S,
                 max_lifetime_s=MAX_LIFETIME_S, runtime_version="V1.9",
                 enrich=None, on_close=None):
        self.path = Path(incidents_path)
        self.gap_s = float(gap_s)
        self.max_lifetime_s = float(max_lifetime_s)
        self.runtime_version = str(runtime_version)
        self.enrich = enrich                  # Step 3: additive incident
        self.on_close = on_close              # B6: additive incident sink
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # P0-1 hardening: NO unlink — evidence is never deleted at
        # startup; run isolation is the caller's duty (run-id dirs)
        self._lock = threading.Lock()
        self._open = {}            # group_key -> incident state
        self._watermark = None     # max event ts seen (event-time only)
        self._seq = 0
        self._n_attack = 0
        self._n_incidents = 0      # closed count
        self._by_signature = {}
        self._stopped = False

    # -- ingestion ----------------------------------------------------
    def submit(self, rec):
        if rec.get("verdict") != "attack":
            return
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        gk = group_key_for(rec)
        with self._lock:
            if self._stopped:
                return
            self._n_attack += 1
            if self._watermark is None or ts > self._watermark:
                self._watermark = ts
            inc = self._open.get(gk)
            if inc is not None:
                if ts - inc["last_seen"] >= self.gap_s:
                    self._close_locked(gk, inc, "inactivity")
                    inc = None
                elif ts - inc["first_seen"] >= self.max_lifetime_s:
                    self._close_locked(gk, inc, "max_lifetime")
                    inc = None
            if inc is None:
                self._seq += 1
                a = rec.get("attrs") or {}
                inc = {
                    "incident_id": "INC-%06d" % self._seq,
                    "src_ip": str(a.get("src_ip")),
                    "dst_ip": str(a.get("dst_ip")),
                    "protocol": canonical_token(a.get("protocol", "")),
                    "signature": canonical_token(rec.get("reason", "")),
                    "first_seen": ts, "last_seen": ts,
                    "n": 0, "fused": [], "keys": set(), "key_list": [],
                    "ports": set(), "routes": {}, "specs": {},
                    "degraded": False,
                }
                self._open[gk] = inc
                log.debug("incident opened", extra=logsetup.ev(
                    "incident.opened", incident_id=inc["incident_id"],
                    signature=inc["signature"]))
            self._add_locked(inc, rec, ts)
            self._sweep_locked()

    def _add_locked(self, inc, rec, ts):
        inc["n"] += 1
        if ts > inc["last_seen"]:
            inc["last_seen"] = ts
        try:
            inc["fused"].append(float(rec.get("fused")))
        except (TypeError, ValueError):
            pass
        k = rec.get("key")
        if k is not None and k not in inc["keys"]:
            inc["keys"].add(k)
            if len(inc["key_list"]) < MAX_KEYS_EVIDENCE:
                inc["key_list"].append(k)
        a = rec.get("attrs") or {}
        p = str(a.get("dst_port"))
        if p:
            inc["ports"].add(p)
        r = str(rec.get("route"))
        inc["routes"][r] = inc["routes"].get(r, 0) + 1
        for name, fired in (rec.get("specialist_alarms") or {}).items():
            if fired:
                inc["specs"][name] = inc["specs"].get(name, 0) + 1
        if rec.get("degraded"):
            inc["degraded"] = True
        # XAI §5.3: fold the decision's explanation block into the
        # per-incident roll-up. Error blocks ({...,"error": ...}) are
        # NEVER rolled up; decisions without an explanation roll up
        # nothing (bounded state exists only when explanations arrive).
        e = rec.get("explanation")
        if isinstance(e, dict) and "error" not in e:
            x = inc.get("xai")
            if x is None:
                x = inc["xai"] = IncidentRollup()
            x.add(e)

    # -- closing ------------------------------------------------------
    def sweep(self):
        """Event-time sweep: close incidents quiet relative to the
        watermark. Public for tests; submit() calls this too."""
        with self._lock:
            self._sweep_locked()

    def _sweep_locked(self):
        if self._watermark is None:
            return
        expired = [gk for gk, inc in self._open.items()
                   if self._watermark - inc["last_seen"] >= self.gap_s]
        for gk in expired:
            self._close_locked(gk, self._open[gk], "inactivity")

    def _close_locked(self, gk, inc, reason):
        del self._open[gk]
        vals = sorted(inc["fused"])
        out = {
            "type": "incident",
            "incident_id": inc["incident_id"],
            "group_key": gk,
            "src_ip": inc["src_ip"],
            "dst_ip": inc["dst_ip"],
            "protocol": inc["protocol"],
            "signature": inc["signature"],
            "first_seen": inc["first_seen"],
            "last_seen": inc["last_seen"],
            "duration_s": round(inc["last_seen"] - inc["first_seen"], 6),
            "n_decisions": inc["n"],
            "n_flows_unique": len(inc["keys"]),
            "score": {
                "max": vals[-1] if vals else None,
                "mean": round(sum(vals) / len(vals), 6) if vals else None,
                "p95": _p95(vals),
            },
            "routes": inc["routes"],
            "specialist_alarms": inc["specs"],
            "dst_ports_seen": _sorted_ports(inc["ports"])[:MAX_PORTS_EVIDENCE],
            "ports_truncated": len(inc["ports"]) > MAX_PORTS_EVIDENCE,
            "decision_keys": inc["key_list"],
            "keys_truncated": len(inc["keys"]) > MAX_KEYS_EVIDENCE,
            "degraded": inc["degraded"],
            "close_reason": reason,
            "runtime_version": self.runtime_version,
        }
        # XAI §5.3: the roll-up block goes in BEFORE enrich runs, so the
        # key order is ...runtime_version, explanation, correlation.
        # An incident whose decisions had no (non-error) explanation
        # gets NO explanation key — byte-identical to the pre-XAI law.
        x = inc.get("xai")
        if x is not None:
            e = x.to_dict()
            if e is not None:
                out["explanation"] = e
        if self.enrich is not None:
            extra = self.enrich(out)
            if extra:
                out.update(extra)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as f:
            f.write(json.dumps(out) + "\n")
        self._n_incidents += 1
        sig = inc["signature"]
        self._by_signature[sig] = self._by_signature.get(sig, 0) + 1
        log.debug("incident closed", extra=logsetup.ev(
            "incident.closed", incident_id=inc["incident_id"],
            signature=sig, reason=reason, n_decisions=inc["n"]))
        # B6 (2026-10-03): the line above is already on disk; the sink
        # gets the SAME record. The aggregator must never fail because
        # of the sink: any exception is swallowed here. With on_close
        # unset nothing changes (byte-identical record and file).
        if self.on_close is not None:
            try:
                self.on_close(out)
            except Exception:
                log.warning("on_close failed", exc_info=True,
                            extra=logsetup.ev("aggregation.on_close_failed",
                                              incident_id=out["incident_id"]))

    # -- shutdown / metrics -------------------------------------------
    def stop_flush(self):
        """Stop accepting, close every open incident as end_of_run,
        return the run summary. Idempotent."""
        with self._lock:
            self._stopped = True
            for gk, inc in list(self._open.items()):
                self._close_locked(gk, inc, "end_of_run")
        return self.summary()

    def summary(self):
        with self._lock:
            n, m = self._n_attack, self._n_incidents
            return {
                "raw_attack_decisions": n,
                "incidents": m,
                "reduction_ratio": (round(1.0 - m / n, 6) if n else None),
                "open_at_end": len(self._open),
                "gap_s": self.gap_s,
                "max_lifetime_s": self.max_lifetime_s,
                "by_signature": dict(self._by_signature),
            }
