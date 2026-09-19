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
#           set insert). Thread-free by design: decision submits run
#           under the channel's lock; incident closes run under the
#           AGGREGATOR's lock and reach the channel only through
#           enrich_incident (lock order: aggregator -> channel).
#           Spec: docs/superpowers/specs/2026-09-19-temporal-correlation-design.md
#           Schema: PRODUCT_CONTRACTS.md section 7.
"""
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
    """One sweep-tracking key. Event-time only: a sliding window of
    (ts, value) stamps lazily pruned at ts < watermark - window, with
    per-value reference counts so distinct-count maintenance is
    amortized O(1) per decision."""
    __slots__ = ("window", "threshold", "meta", "stamps", "counts",
                 "vals", "samples", "n_decisions", "verdict_mix",
                 "keys", "key_list", "first_ts", "last_ts",
                 "armed_since", "cooldown_until")

    def __init__(self, window_s, threshold, meta):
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
        if self.first_ts is None:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts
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

    def prune(self, watermark):
        horizon = watermark - self.window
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
    counts DISTINCT dst_port in T_V. A key whose distinct count reaches
    K_V ARMS and emits ONE sweep_event when it goes quiet for QUIET_S
    (event-time: watermark - last_ts) or when its emission period (T_V)
    expires while still armed — checked on every submit and in drain().
    After emitting, the key is silent for its window period (cooldown,
    event-time from the emit); the next threshold crossing after
    cooldown arms a NEW episode. O(1) amortized per submit."""

    def __init__(self, runtime_version="V1.9"):
        self.runtime_version = str(runtime_version)
        self._vert = {}      # (src, dst, proto) -> _SweepKey
        self._horiz = {}     # (src,) -> _SweepKey
        self._watermark = None
        self._seq = 0

    def submit(self, rec, emit):
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        if self._watermark is None or ts > self._watermark:
            self._watermark = ts
        a = rec.get("attrs") or {}
        src = str(a.get("src_ip"))
        dst = str(a.get("dst_ip"))
        proto = canonical_token(a.get("protocol", ""))
        self._feed(self._vert, (src, dst, proto), T_V_S, K_V, ts,
                   str(a.get("dst_port")), rec,
                   {"src_ip": src, "dst_ip": dst, "protocol": proto})
        self._feed(self._horiz, (src,), T_H_S, K_H, ts, dst, rec,
                   {"src_ip": src, "dst_ip": None, "protocol": None})
        self._emit_due(emit)

    def _feed(self, table, keyid, window_s, threshold, ts, val, rec, meta):
        # Placeholder values (missing attrs) are not ports or peers and
        # must never count toward a distinct threshold.
        if val in ("", "None"):
            return
        sk = table.get(keyid)
        if sk is None:
            sk = table[keyid] = _SweepKey(window_s, threshold, meta)
        sk.prune(self._watermark)
        sk.observe(ts, val, rec)
        if sk.armed_since is None and len(sk.vals) >= sk.threshold and (
                sk.cooldown_until is None or ts >= sk.cooldown_until):
            sk.armed_since = ts

    def _emit_due(self, emit, final=False):
        w = self._watermark
        if w is None:
            return
        for table, kind, window_s in (
                (self._vert, "sweep_vertical", T_V_S),
                (self._horiz, "sweep_horizontal", T_H_S)):
            for sk in table.values():
                if sk.armed_since is None:
                    continue
                if (final or w - sk.last_ts >= QUIET_S
                        or w - sk.armed_since >= window_s):
                    emit(self._record(sk, kind))
                    sk.cooldown_until = w + window_s   # event-time emit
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
        armed state is cleared on emit."""
        self._emit_due(emit, final=True)
