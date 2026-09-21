"""V1.9 correlation — post-detection temporal/event correlation channel.

Provenance
# origin:   new — V1.9 post-detection correlation layer (no research
#           equivalent)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. SweepCorrelator (D29) consumes EVERY emitted
#           decision (attack + normal + uncertain); BackgroundTagger
#           (D30, CorrelationChannel.enrich_incident) consumes CLOSED
#           incidents via the aggregator's optional enrich callback.
#           Produces additive correlation.jsonl records and the additive
#           incident "correlation" object ONLY: no verdict is created,
#           altered, or suppressed; decisions.jsonl and incidents.jsonl
#           remain complete evidence streams. All window math is
#           event-time on decision ts; wall-clock is never a source of
#           truth; per-decision work is O(1) amortized (deque prune +
#           set insert). Window and emission triggers run in the KEY's
#           OWN event time (per-key quiet/period), never a global
#           arrival-order watermark: measured replay files carry large
#           backward ts jumps that would prune a late burst before it
#           could arm. Thread-free by design: decision submits run
#           under the channel's lock; incident closes run under the
#           AGGREGATOR's lock and reach the channel only through
#           enrich_incident (lock order: aggregator -> channel).
#           Spec: docs/superpowers/specs/2026-09-19-temporal-correlation-design.md
#           Schema: PRODUCT_CONTRACTS.md section 7.
#           V1.9 P0-1 hardening: startup no longer deletes
#           correlation.jsonl — evidence is never destroyed; run
#           isolation is the caller's duty (run-id directories).
"""
import heapq
import json
import threading
from collections import deque
from pathlib import Path

from .aggregation import canonical_token, parse_ts

T_V_S = 60.0               # vertical sweep window (spec section 8)
T_H_S = 60.0               # horizontal sweep window
K_V = 50                   # distinct dst ports that arm a vertical key
K_H = 50                   # distinct dst IPs that arm a horizontal key
N_BG = 5                   # closed incidents inside W_BG => burst_repeat
W_BG_S = 600.0             # burst_repeat lookback window
L_BG_S = 1800.0            # long_persistent persistence bound
QUIET_S = 5.0              # burst quiescence before an armed key emits
MAX_KEYS_EVIDENCE = 256    # decision_keys cap (aggregator parity)
MAX_PORTS_SAMPLE = 64      # sample cap on the counted dimension


class _SweepKey:
    """One sweep-tracking key. Event-time only — the KEY's own event
    time, never a global arrival-order watermark: a sliding window of
    (ts, value) stamps lazily pruned at ts < key_decision_ts - window,
    with per-value reference counts so distinct-count maintenance is
    amortized O(1) per decision."""
    __slots__ = ("kind", "window", "threshold", "meta", "stamps",
                 "counts", "vals", "samples", "n_decisions", "verdict_mix",
                 "keys", "key_list", "first_ts", "last_ts",
                 "armed_since", "cooldown_until")

    def __init__(self, kind, window_s, threshold, meta):
        self.kind = kind             # "sweep_vertical"|"sweep_horizontal"
        self.window = float(window_s)
        self.threshold = int(threshold)
        self.meta = meta             # {"src_ip", "dst_ip", "protocol"}
        self.stamps = deque()        # (ts, val), oldest first
        self.counts = {}             # val -> occurrences in window
        self.vals = set()            # distinct values in window
        self.samples = []            # first-seen order, capped (evidence)
        self.n_decisions = 0
        self.verdict_mix = {"attack": 0, "normal": 0, "uncertain": 0}
        self.keys = set()
        self.key_list = []           # capped evidence copy
        self.first_ts = None         # first decision of this episode
        self.last_ts = None
        self.armed_since = None      # ts the threshold was crossed
        self.cooldown_until = None   # ts before which re-arming is off

    def observe(self, ts, val, rec):
        self.stamps.append((ts, val))
        self.counts[val] = self.counts.get(val, 0) + 1
        if val not in self.vals:
            self.vals.add(val)
            if len(self.samples) < MAX_PORTS_SAMPLE:
                self.samples.append(val)
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts     # episode truth: earliest decision
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts      # episode truth: latest decision
        self.n_decisions += 1
        if rec.get("verdict") == "attack":
            self.verdict_mix["attack"] += 1
        elif rec.get("route") == "uncertain":
            self.verdict_mix["uncertain"] += 1
        else:
            self.verdict_mix["normal"] += 1
        k = rec.get("key")
        if k is not None and k not in self.keys:
            self.keys.add(k)
            if len(self.key_list) < MAX_KEYS_EVIDENCE:
                self.key_list.append(k)

    def prune(self, horizon):
        """Lazy prune at the given event-time horizon (the calling
        decision's ts minus the window)."""
        while self.stamps and self.stamps[0][0] < horizon:
            _, val = self.stamps.popleft()
            c = self.counts.get(val, 0) - 1
            if c > 0:
                self.counts[val] = c
            else:
                self.counts.pop(val, None)
                self.vals.discard(val)

    def reset_episode(self):
        """Fresh accumulator for the next episode (the evidence of the
        emitted episode is already in its record)."""
        self.stamps.clear()
        self.counts.clear()
        self.vals.clear()
        self.samples = []
        self.n_decisions = 0
        self.verdict_mix = {"attack": 0, "normal": 0, "uncertain": 0}
        self.keys = set()
        self.key_list = []
        self.first_ts = None
        self.last_ts = None
        self.armed_since = None


class SweepCorrelator:
    """D29 — consumes EVERY decision record (attack + normal +
    uncertain; spec section 4). Vertical key (src_ip, dst_ip, protocol)
    counts DISTINCT dst_port in T_V; horizontal key (src_ip) counts
    DISTINCT dst_ip in T_H. A key whose distinct count reaches its
    threshold ARMS and emits ONE sweep_event when IT goes quiet for
    QUIET_S of its own event time (a later decision of the same key
    arrives >= QUIET_S after its last) or when its emission period
    (T_V/T_H) expires while still armed — checked opportunistically on
    every decision and in drain(). After emitting, the key is silent
    for its window period (cooldown, event-time from the emit); the
    next threshold crossing after cooldown arms a NEW episode.
    Per-key event time (never a global arrival-order watermark) keeps
    bursts visible under out-of-order arrival — measured replay files
    carry large backward ts jumps, and a global watermark prunes a late
    burst before it can arm. O(1) amortized per submit."""

    def __init__(self, runtime_version="V1.9"):
        self.runtime_version = str(runtime_version)
        self._vert = {}      # (src, dst, proto) -> _SweepKey
        self._horiz = {}     # (src,) -> _SweepKey
        self._due = []       # heap of (due_ts, kind, keyid, armed_since):
                             # armed keys awaiting proof of quiet/period
                             # in event time (live-mode liveness)
        self._seq = 0

    def submit(self, rec, emit):
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        a = rec.get("attrs") or {}
        src = str(a.get("src_ip"))
        dst = str(a.get("dst_ip"))
        proto = canonical_token(a.get("protocol", ""))
        self._feed(emit, self._vert, "sweep_vertical",
                   (src, dst, proto), T_V_S, K_V, ts,
                   str(a.get("dst_port")), rec,
                   {"src_ip": src, "dst_ip": dst, "protocol": proto})
        self._feed(emit, self._horiz, "sweep_horizontal",
                   (src,), T_H_S, K_H, ts, dst, rec,
                   {"src_ip": src, "dst_ip": None, "protocol": None})
        self._emit_due(emit, ts)

    def _feed(self, emit, table, kind, keyid, window_s, threshold, ts,
              val, rec, meta):
        # Placeholder values (missing attrs) are not ports or peers and
        # must never count toward a distinct threshold.
        if val in ("", "None"):
            return
        sk = table.get(keyid)
        if sk is None:
            sk = table[keyid] = _SweepKey(kind, window_s, threshold, meta)
        # Episode triggers (spec section 4) run BEFORE the incoming
        # decision joins the accumulator: the completed episode emits
        # with its full evidence, then the decision starts/continues
        # the next episode fresh.
        if sk.armed_since is not None and (
                ts - sk.last_ts >= QUIET_S
                or ts - sk.armed_since >= sk.window):
            emit(self._record(sk, kind))
            sk.cooldown_until = ts + sk.window  # event-time from emit
            sk.reset_episode()
        if sk.armed_since is None and sk.first_ts is not None \
                and ts - sk.first_ts > sk.window:
            # Unarmed accumulator gone stale: its span exceeded the
            # window without ever crossing the threshold — reset so a
            # later burst arms into a fresh episode instead of
            # inheriting ancient evidence (and pushing that episode's
            # keys past the evidence cap).
            sk.reset_episode()
        sk.prune(ts - sk.window)
        sk.observe(ts, val, rec)
        if sk.armed_since is None and len(sk.vals) >= sk.threshold and (
                sk.cooldown_until is None or ts >= sk.cooldown_until):
            sk.armed_since = ts
            heapq.heappush(self._due,
                           (min(sk.last_ts + QUIET_S,
                                sk.armed_since + sk.window),
                            kind, keyid, ts))

    def _emit_due(self, emit, ts):
        """Pop armed keys whose quiet/period is proven by ANY decision
        at event time ts (live-mode liveness; stale entries — keys
        emitted/reset/re-armed since — are skipped by identity)."""
        while self._due and self._due[0][0] <= ts:
            _, kind, keyid, since = heapq.heappop(self._due)
            table = self._vert if kind == "sweep_vertical" else self._horiz
            sk = table.get(keyid)
            if sk is None or sk.armed_since != since:
                continue
            emit(self._record(sk, kind))
            sk.cooldown_until = ts + sk.window  # event-time from emit
            sk.reset_episode()

    def _record(self, sk, kind):
        self._seq += 1
        vertical = kind == "sweep_vertical"
        return {
            "type": "sweep_event",
            "event_id": "COR-%06d" % self._seq,
            "kind": kind,
            "src_ip": sk.meta["src_ip"],
            "dst_ip": sk.meta["dst_ip"],
            "protocol": sk.meta["protocol"],
            "first_ts": sk.first_ts,
            "last_ts": sk.last_ts,
            "n_distinct_ports": len(sk.vals) if vertical else None,
            "n_distinct_ips": None if vertical else len(sk.vals),
            "sample_ports": list(sk.samples),
            "n_decisions": sk.n_decisions,
            "verdict_mix": dict(sk.verdict_mix),
            "decision_keys": list(sk.key_list),
            "keys_truncated": len(sk.keys) > MAX_KEYS_EVIDENCE,
            "runtime_version": self.runtime_version,
        }

    def drain(self, emit):
        """End-of-run flush: every still-armed key emits (end_of_run
        semantics, mirroring the aggregator's stop_flush). Idempotent:
        armed state and the due heap are cleared on emit."""
        for table, kind in ((self._vert, "sweep_vertical"),
                            (self._horiz, "sweep_horizontal")):
            for sk in table.values():
                if sk.armed_since is not None:
                    emit(self._record(sk, kind))
                    sk.cooldown_until = None
                    sk.reset_episode()
        self._due = []


class CorrelationChannel:
    """Owns correlation.jsonl, the COR-/TAG- id sequences, and a
    threading.Lock around file appends (spec section 3). Sweep submits
    run under the channel's lock; incident closes run under the
    AGGREGATOR's lock and reach the channel only through
    enrich_incident, which takes the channel lock (lock order:
    aggregator -> channel; the channel never calls back into the
    aggregator). Event-driven and event-time: no sweeper thread,
    byte-deterministic replay."""

    def __init__(self, path, runtime_version="V1.9"):
        self.path = Path(path)
        self.runtime_version = str(runtime_version)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # P0-1 hardening: NO unlink — evidence is never deleted at
        # startup; run isolation is the caller's duty (run-id dirs)
        self.path.touch(exist_ok=True)  # exists even with 0 records, so
        # a wired run's empty file is distinguishable from a pre-Step-3
        # run's absent file (evaluation harness null-section rule)
        self._lock = threading.Lock()
        self._corr = SweepCorrelator(runtime_version)
        self._tag_seq = 0
        self._n_events = 0
        self._n_tags = 0
        self._events = []          # emitted sweep events (enrich joins)
        self._bg = {}              # group_key -> {"last_seens","first_seen"}
        self._stopped = False

    def submit(self, rec):
        """Feed one decision record (EVERY decision, spec section 7)."""
        with self._lock:
            if self._stopped:
                return
            self._corr.submit(rec, self._emit_locked)

    def _emit_locked(self, event):
        self._append_locked(event)
        self._events.append(event)
        self._n_events += 1

    def _append_locked(self, obj):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as f:
            f.write(json.dumps(obj) + "\n")

    # -- D30 BackgroundTagger -----------------------------------------
    def enrich_incident(self, incident):
        """Called by AlertAggregator BEFORE the incident line is written;
        the returned dict is merged into the record (additive). Two v1
        rules per group_key; the FIRST match records the tag (spec
        section 5):
        1. burst_repeat — >= N_BG incidents of the group closed with
           last_seen inside [t - W_BG, t] (t = this close's last_seen);
        2. long_persistent — t - first_incident_first_seen >= L_BG.
        The "correlation" object is returned for EVERY incident closed
        while the channel is wired (uniform shape; background_suspect
        true iff a rule matched)."""
        with self._lock:
            sweep_ids = [e["event_id"] for e in self._events
                         if e["src_ip"] == incident["src_ip"]
                         and e["first_ts"] <= incident["last_seen"]
                         and incident["first_seen"] <= e["last_ts"]]
            st = self._bg.setdefault(incident["group_key"],
                                     {"last_seens": [],
                                      "first_seen": incident["first_seen"]})
            st["first_seen"] = min(st["first_seen"],
                                   incident["first_seen"])
            t = incident["last_seen"]
            st["last_seens"] = [x for x in st["last_seens"]
                                if x >= t - W_BG_S]
            st["last_seens"].append(t)
            rule = None
            if len(st["last_seens"]) >= N_BG:
                rule = "burst_repeat"
            elif t - st["first_seen"] >= L_BG_S:
                rule = "long_persistent"
            suspect = rule is not None
            if suspect:
                self._tag_seq += 1
                self._n_tags += 1
                self._append_locked({
                    "type": "background_tag",
                    "tag_id": "TAG-%06d" % self._tag_seq,
                    "incident_id": incident["incident_id"],
                    "group_key": incident["group_key"],
                    "rule": rule,
                    "ts": t,
                })
            return {"correlation": {"background_suspect": suspect,
                                    "rule": rule,
                                    "sweep_event_ids": sweep_ids}}

    def stop_flush(self):
        """Idempotent: drain armed sweeps (end_of_run), stop accepting,
        return the live_report summary block (spec section 6)."""
        with self._lock:
            if not self._stopped:
                self._corr.drain(self._emit_locked)
                self._stopped = True
            return {"sweep_events": self._n_events,
                    "background_tags": self._n_tags,
                    "params": {"T_V_s": T_V_S, "T_H_s": T_H_S,
                               "K_V": K_V, "K_H": K_H,
                               "N_BG": N_BG, "W_BG_s": W_BG_S,
                               "L_BG_s": L_BG_S, "QUIET_s": QUIET_S}}
