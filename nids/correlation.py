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
#           V1.9 GC hardening: event-time garbage collection keeps the
#           channel's memory bounded in long live runs (tables grew one
#           _SweepKey per key forever; _events kept every emitted sweep
#           event and enrich_incident scanned it linearly). Provably
#           inert keys are dropped on a submit-count cadence and the
#           in-memory enrich join list is pruned at GC_HORIZON_S.
#           MEMORY-ONLY by construction: GC runs AFTER a submit's
#           detection work, reads no spec §8 parameter, and changes no
#           emitted record, counter, or verdict — runs whose event-time
#           span is under the horizon are byte-identical.
#           2026-09-28 V1.10 B1/B2: additive BeaconCorrelator beside
#           the sweep correlator — a PAIR-STABILITY score channel that
#           emits beacon_pair records (BCN- ids) when one (client,
#           server, service_port, protocol) pair holds a stable
#           near-threshold fused median (the dnscat2 gray-zone shape
#           the frozen per-flow detector scores just under its
#           threshold). CorrelationChannel feeds it every decision and
#           enrich_incident gains the additive "beacon_event_ids"
#           join; background tagger rules and sweep_event_ids are
#           untouched. The constants are score heuristics pinned in
#           THIS module — never read from or written to the model
#           artifacts, never detector thresholds. No verdict, route,
#           or decisions.jsonl line is created, altered, or
#           suppressed; experimental: derived from ONE attack sample
#           (dnscat2, default settings). Strictly additive B2: the
#           incident "beacon_event_ids" key appears ONLY on a match —
#           beacon-less incident lines are byte-identical.
#           2026-09-28 V1.10 B3: additive DnsServerCorrelator beside
#           the sweep/beacon correlators — DNS traffic whose SERVICE
#           port is 53 (tcp/udp, same lower-port identity law as B1)
#           toward a server OUTSIDE the operator-configured known-
#           resolver list emits dns_unexpected_server records (DNS-
#           ids) per (client_ip, server_ip) pair: ONE on first sight,
#           then at most once per 900 s of event time (each record
#           carrying exactly the flows since the previous emit), plus
#           ONE end-of-run flush of the pending window, so every
#           qualifying flow is counted in exactly one record. With NO
#           configured list the detector is DISABLED (it must never
#           guess what normal is). No verdict, route, incident join,
#           or decisions.jsonl line is touched: the records go to
#           correlation.jsonl and their own counter only.
#           Spec: docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md
#           2026-10-06 corroboration amendment (owner-approved, D30):
#           enrich_incident NEVER tags an incident corroborated by the
#           channel's OWN attack evidence: a matching sweep event
#           (existing join law), or a beacon_pair / dns_unexpected_server
#           event of the same direction-agnostic pair and protocol whose
#           span reaches the incident (first_ts <= incident last_seen,
#           last_ts >= incident first_seen - CORROBORATION_HORIZON_S).
#           Measured motivation: on run-20260927T212229Z-30de1c the
#           tagger demoted 5/8 incidents of a REAL dnscat2 DNS tunnel
#           the beacon correlator fires on. Group bookkeeping
#           (first_seen / last_seens) is updated exactly as before —
#           only the tag decision changes; an exempt incident carries
#           the additive "corroborated_by" key ONLY when a rule was
#           suppressed, and the summary gains "corroborated_exempt"
#           ONLY when > 0 (byte-identical otherwise; the emitted dns
#           events are now retained for the join, pruned on the same
#           GC beat as the other join lists).
#           Spec: docs/superpowers/specs/2026-09-19-temporal-correlation-design.md
#           2026-10-10 fix (sweep quiet law): _emit_due re-schedules an
#           armed key whose last_ts advanced past its arming-time due
#           instead of emitting it — a continuing scan was emitted
#           mid-scan (measured: 75/200 ports) and its remaining
#           decisions fell into the cooldown, joining no event. Quiet is
#           now proven against the key's CURRENT last_ts, as the D29
#           docstring always stated; the period bound and every spec
#           section 8 parameter are unchanged.
#           2026-10-11 (application logging): each GC beat logs
#           correlation.gc at DEBUG with the channel's table sizes;
#           emission, windows and every parameter are unchanged.
#           2026-12-21 tagger amendment (owner-approved, D30): a group
#           silent for more than BG_IDLE_S starts a new episode (the
#           old first_seen demoted every later incident of the group
#           for the rest of the run), and rule-channel incidents are
#           never demoted.
"""
import heapq
import ipaddress
import json
import logging
import statistics
import threading
from collections import OrderedDict, deque
from pathlib import Path

from . import logsetup
from .aggregation import canonical_token, parse_ts

log = logging.getLogger(__name__)

T_V_S = 60.0               # vertical sweep window (spec section 8)
T_H_S = 60.0               # horizontal sweep window
K_V = 50                   # distinct dst ports that arm a vertical key
K_H = 50                   # distinct dst IPs that arm a horizontal key
N_BG = 5                   # closed incidents inside W_BG => burst_repeat
W_BG_S = 600.0             # burst_repeat lookback window
L_BG_S = 1800.0            # long_persistent persistence bound
BG_IDLE_S = 1800.0         # silence that ends a group's episode
# Rule-channel incident signatures (nids.rules): never demoted.
RULE_SIGNATURE_PREFIXES = ("suricata:", "zeek:")
QUIET_S = 5.0              # burst quiescence before an armed key emits
MAX_KEYS_EVIDENCE = 256    # decision_keys cap (aggregator parity)
MAX_PORTS_SAMPLE = 64      # sample cap on the counted dimension
GC_HORIZON_S = 3600.0      # event-time GC horizon: MEMORY bound only,
                           # NOT a spec section 8 parameter — must stay
                           # >> T_V_S/T_H_S, W_BG_S and the aggregator's
                           # MAX_LIFETIME_S + gap, so a collected key (or
                           # a pruned join event) could not have
                           # influenced any detection, emission, or
                           # enrich join near the GC watermark
GC_EVERY = 1024            # GC cadence: submits between GC passes
MIN_FLOWS_BEACON = 20      # B1: minimum scored samples before a pair may fire
BEACON_BAND_LO = 0.980     # B1: median fused band low (just below att)
BEACON_BAND_HI = 0.990     # B1: median fused band high (exclusive)
BEACON_MAX_SD = 0.005      # B1: max population sd of fused inside the band
BEACON_WINDOW = 64         # B1: (ts, fused, key) samples kept per pair
BEACON_COOLDOWN_S = 900.0  # B1: per-pair event-time re-fire cooldown
MAX_BEACON_PAIRS = 20000   # B1: global pair-table cap (evict oldest touch)
DNS_UNEXPECTED_COOLDOWN_S = 900.0  # B3: per-pair event-time re-fire
                                   # cooldown (count window between emits)
# D30 corroboration exemption (2026-10-06, owner-approved): DERIVED,
# never tuned — a persisting beacon/dns pair re-fires at most once per
# its 900 s cooldown (BEACON_COOLDOWN_S == DNS_UNEXPECTED_COOLDOWN_S),
# so a pair still corroborating an incident ALWAYS has an emitted event
# within that horizon behind the incident's first_seen; a wider window
# could add nothing, a narrower one could drop a real re-fire gap.
CORROBORATION_HORIZON_S = BEACON_COOLDOWN_S
# The transports a dns_unexpected_server pair qualifies on (B3: TCP or
# UDP to :53) — the corroboration join accepts either for a dns event.
DNS_PROTOCOLS = ("6", "17")


def parse_known_resolvers(values):
    """Validate/normalize the operator-supplied resolver list (B3).
    Accepts an iterable of strings, each possibly a comma-separated
    list; whitespace is stripped; every entry must parse with
    ipaddress.ip_address (ValueError NAMING the bad value) and is
    normalized to its canonical string form. Empty input -> an empty
    frozenset (the detector stays disabled — it never guesses what
    normal is)."""
    out = set()
    if values is None:
        return frozenset()
    for v in values:
        for part in str(v).split(","):
            part = part.strip()
            if not part:
                continue
            try:
                out.add(str(ipaddress.ip_address(part)))
            except ValueError:
                raise ValueError(
                    "invalid known resolver IP: %r" % part) from None
    return frozenset(out)


class _SweepKey:
    """One sweep-tracking key. Event-time only — the KEY's own event
    time, never a global arrival-order watermark: a sliding window of
    (ts, value) stamps lazily pruned at ts < key_decision_ts - window,
    with per-value reference counts so distinct-count maintenance is
    amortized O(1) per decision."""
    __slots__ = ("kind", "window", "threshold", "meta", "stamps",
                 "counts", "vals", "samples", "n_decisions", "verdict_mix",
                 "keys", "key_list", "first_ts", "last_ts", "last_touch",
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
        self.last_touch = None       # GC stamp: max ts observed/emitted
        self.armed_since = None      # ts the threshold was crossed
        self.cooldown_until = None   # ts before which re-arming is off

    def touch(self, ts):
        """GC activity stamp: the max event ts this key observed or
        emitted at. Cross-episode by design (reset_episode keeps it):
        it is the GC's only notion of key staleness and never a
        detection input."""
        if self.last_touch is None or ts > self.last_touch:
            self.last_touch = ts

    def observe(self, ts, val, rec):
        self.touch(ts)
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
        self._max_ts = None  # max submit ts ever seen: the GC clock ONLY
                             # — per-key event-time detection semantics
                             # never read it
        self._submits = 0    # GC cadence counter (GC_EVERY)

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
        # Event-time GC clock: advanced and checked AFTER this submit's
        # detection work — a collected key is provably inert (see
        # _gc), so the cadence never changes what is emitted. Returns
        # whether a GC pass ran (the channel prunes its join list on
        # the same beat).
        self._max_ts = ts if self._max_ts is None else max(self._max_ts,
                                                           ts)
        self._submits += 1
        if self._submits % GC_EVERY == 0:
            self._gc()
            return True
        return False

    def _gc(self):
        """Event-time GC of PROVABLY inert keys (memory bound only —
        never a detection input). An entry is collected only when no
        future event time can distinguish it from a fresh key: it is
        not armed, its last activity (last_touch) is older than
        GC_HORIZON_S behind the GC clock, and any cooldown it holds
        has expired past that horizon. The horizon is >> every window
        (T_V/T_H, W_BG, MAX_LIFETIME + gap), so a key this stale would
        be reset (episode span law) or lazily pruned before it could
        arm — dropping it cannot change any emission. An armed key is
        NEVER collected. Stale heap entries of collected keys are
        already skipped by identity in _emit_due (table.get -> None);
        entries not yet popped are popped as soon as any submit
        reaches their due ts, so the heap cannot grow either."""
        horizon = self._max_ts - GC_HORIZON_S
        for table in (self._vert, self._horiz):
            dead = [keyid for keyid, sk in table.items()
                    if sk.armed_since is None
                    and sk.last_touch is not None
                    and sk.last_touch < horizon
                    and (sk.cooldown_until is None
                         or sk.cooldown_until < horizon)]
            for keyid in dead:
                del table[keyid]
        log.debug("sweep gc", extra=logsetup.ev(
            "correlation.gc", channel="sweep", vert=len(self._vert),
            horiz=len(self._horiz)))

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
            sk.touch(ts)               # an emit is activity (GC stamp)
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
            # The due was computed from last_ts AT ARMING; a key that
            # kept receiving decisions has not proven its quiet yet
            # (2026-10-10 fix: a continuing scan was emitted early and
            # its remaining decisions fell into the cooldown, joined no
            # event). Re-schedule at the key's CURRENT due; the period
            # bound (armed_since + window) is unchanged.
            due = min(sk.last_ts + QUIET_S, sk.armed_since + sk.window)
            if due > ts:
                heapq.heappush(self._due, (due, kind, keyid, since))
                continue
            sk.touch(ts)               # an emit is activity (GC stamp)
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
                    sk.touch(sk.last_ts)   # an emit is activity (GC)
                    emit(self._record(sk, kind))
                    sk.cooldown_until = None
                    sk.reset_episode()
        self._due = []


def _pair_identity(attrs, proto):
    """Module-level pair identity (client_ip, server_ip, service_port,
    protocol) shared by the beacon (B1) and DNS (B3) correlators: the
    service side is the endpoint with the LOWER numeric port (tie or
    non-numeric port => dst), so a request flow and its response merge
    into ONE pair. None for placeholder ports (mirrors the sweep
    placeholder law: missing attrs are not peers and never count)."""
    src = str(attrs.get("src_ip"))
    dst = str(attrs.get("dst_ip"))
    sport = str(attrs.get("src_port"))
    dport = str(attrs.get("dst_port"))
    if sport in ("", "None") or dport in ("", "None"):
        return None
    try:
        ps = int(sport)
        pd = int(dport)
    except ValueError:
        return (src, dst, dport, proto)   # non-numeric => dst serves
    if ps < pd:                           # src holds the lower port
        return (dst, src, sport, proto)
    return (src, dst, dport, proto)       # tie or dst lower: dst
                                          # is the service side


class _BeaconPair:
    """One tracked pair's beacon state (B1). Event-time only: a
    bounded ring of the last BEACON_WINDOW (ts, fused, key) samples,
    the pair's own span stamps, and the emit watermark (the cooldown
    anchor). No verdict/score state: this channel never decides."""
    __slots__ = ("pairid", "samples", "first_ts", "last_ts",
                 "last_emit_ts")

    def __init__(self, pairid):
        self.pairid = pairid       # (client_ip, server_ip, port, proto)
        self.samples = deque(maxlen=BEACON_WINDOW)
        self.first_ts = None       # min ts ever observed for the pair
        self.last_ts = None        # max ts ever observed (GC stamp)
        self.last_emit_ts = None   # event time of the last emitted fire


class BeaconCorrelator:
    """B1 (V1.10) — pair-stability beacon channel. Consumes EVERY
    decision record and tracks one ring of the last BEACON_WINDOW
    (ts, fused, key) samples per (client_ip, server_ip, service_port,
    protocol) pair — the service side is the endpoint with the LOWER
    numeric port (tie or non-numeric port => dst), so a request flow
    and its response merge into ONE pair. A pair FIRES at submit time
    when its window holds >= MIN_FLOWS_BEACON scored samples whose
    median fused sits in [BEACON_BAND_LO, BEACON_BAND_HI) with
    population sd < BEACON_MAX_SD, and its cooldown has elapsed
    (event-time from the last emit). The frozen D28 detector scores
    this shape ~0.984 — under its 0.99 threshold — so per-flow verdicts
    scatter into gray_zone; the pair-level score STABILITY separates it
    from benign pairs (measured on recorded service runs). Additive
    only: a fire emits ONE beacon_pair record and never touches
    verdicts, routes, or decisions.jsonl. The constants are score
    heuristics pinned in THIS module (never model artifacts, never
    consulted by the scorer). EXPERIMENTAL: derived from one attack
    sample (dnscat2, default settings) — see the contract, section
    7.2. O(BEACON_WINDOW) per submit of a mature pair; fires at submit
    time only (no drain — end-of-run emits nothing for beacons)."""

    def __init__(self, runtime_version="V1.9"):
        self.runtime_version = str(runtime_version)
        self._pairs = OrderedDict()  # pid -> _BeaconPair, last-touch
                                     # order (cap evicts the front)
        self._seq = 0
        self._max_ts = None          # max submit ts ever seen: the GC
                                     # clock ONLY (same law as sweep)

    @staticmethod
    def _identity(attrs, proto):
        """Pair identity (client_ip, server_ip, service_port,
        protocol) — or None for placeholder ports. The law lives in
        the module-level _pair_identity (shared with B3)."""
        return _pair_identity(attrs, proto)

    def submit(self, rec, emit):
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        fused = rec.get("fused")
        if fused is None:              # error decisions carry no score
            return
        pid = self._identity(rec.get("attrs") or {},
                             canonical_token((rec.get("attrs") or {})
                                             .get("protocol", "")))
        if pid is None:
            return
        self._max_ts = ts if self._max_ts is None else max(self._max_ts,
                                                           ts)
        bp = self._pairs.get(pid)
        if bp is None:
            # Global cap first: a NEW pair beyond MAX_BEACON_PAIRS
            # evicts the least-recently-touched pair (front).
            if len(self._pairs) >= MAX_BEACON_PAIRS:
                self._pairs.popitem(last=False)
            bp = self._pairs[pid] = _BeaconPair(pid)
        elif bp.last_ts is not None and ts - bp.last_ts > GC_HORIZON_S:
            # A pair silent for longer than the GC horizon starts a NEW
            # episode: its old ring never mixes with fresh samples. This
            # is exactly what a GC eviction would have done, so whether
            # the GC beat happened to collect the pair changes nothing.
            bp = self._pairs[pid] = _BeaconPair(pid)
        bp.samples.append((ts, float(fused), rec.get("key")))
        if bp.first_ts is None or ts < bp.first_ts:
            bp.first_ts = ts
        if bp.last_ts is None or ts > bp.last_ts:
            bp.last_ts = ts
        self._pairs.move_to_end(pid)   # last-touch order for the cap
        if len(bp.samples) < MIN_FLOWS_BEACON:
            return
        fuseds = [s[1] for s in bp.samples]
        med = statistics.median(fuseds)
        if not BEACON_BAND_LO <= med < BEACON_BAND_HI:
            return
        if statistics.pstdev(fuseds) >= BEACON_MAX_SD:
            return
        if bp.last_emit_ts is not None \
                and ts - bp.last_emit_ts < BEACON_COOLDOWN_S:
            return
        bp.last_emit_ts = ts           # event time; wall clock never
        emit(self._record(bp, med))

    def gc(self):
        """Event-time GC of stale pairs (memory bound only — never a
        detection input), run by the channel on the SAME GC beat as
        the sweep table GC and the join-list prunes: a pair whose last
        activity is older than GC_HORIZON_S behind the GC clock would
        be reset by submit() on its next sample anyway (gap >
        GC_HORIZON_S starts a new episode, cooldown included — the
        cooldown is shorter than the horizon), so dropping it changes
        no emission. The ring and the cap bound memory even between
        beats."""
        if self._max_ts is None:
            return
        horizon = self._max_ts - GC_HORIZON_S
        dead = [pid for pid, bp in self._pairs.items()
                if bp.last_ts is not None and bp.last_ts < horizon]
        for pid in dead:
            del self._pairs[pid]
        log.debug("beacon gc", extra=logsetup.ev(
            "correlation.gc", channel="beacon", collected=len(dead),
            pairs=len(self._pairs)))

    def _record(self, bp, med):
        self._seq += 1
        fuseds = [s[1] for s in bp.samples]
        return {
            "type": "beacon_pair",
            "event_id": "BCN-%06d" % self._seq,
            "client_ip": bp.pairid[0],
            "server_ip": bp.pairid[1],
            "service_port": bp.pairid[2],
            "protocol": bp.pairid[3],
            "n": len(bp.samples),
            "median_fused": round(med, 6),
            "sd_fused": round(statistics.pstdev(fuseds), 6),
            "first_ts": min(s[0] for s in bp.samples),
            "last_ts": max(s[0] for s in bp.samples),
            "decision_keys": [s[2] for s in bp.samples],
            "experimental": True,
            "runtime_version": self.runtime_version,
        }


class _DnsPair:
    """One tracked pair's B3 state. Event-time only: the COUNTS SINCE
    THE PREVIOUS EMIT (n, first/last ts, first MAX_KEYS_EVIDENCE
    decision keys, the window's protocol token), the emit watermark
    (the cooldown anchor), and a persistent GC stamp. No verdict/score
    state: this channel never decides."""
    __slots__ = ("pairid", "protocol", "n", "first_ts", "last_ts",
                 "last_emit_ts", "last_flow_ts", "keys")

    def __init__(self, pairid):
        self.pairid = pairid       # (client_ip, server_ip)
        self.protocol = None       # window's first qualifying flow
        self.n = 0                 # flows since the previous emit
        self.first_ts = None       # window min ts
        self.last_ts = None        # window max ts (record evidence)
        self.last_emit_ts = None   # event time of the last emitted fire
        self.last_flow_ts = None   # max ts EVER observed (GC stamp —
                                   # survives the emit reset, like the
                                   # beacon pair's last_ts)
        self.keys = []             # first MAX_KEYS_EVIDENCE, arrival


class DnsServerCorrelator:
    """B3 (V1.10) — unexpected-DNS-server channel. Consumes EVERY
    decision record and qualifies a decision when its SERVICE port is
    53 (same lower-port identity law as B1, so a request flow and its
    response merge into ONE (client_ip, server_ip) pair) and its
    protocol token is "6" or "17". Exclusions: the server is a
    CONFIGURED known resolver (the operator's list — never guessed),
    either endpoint is loopback, or the server is multicast; records
    with an unparseable ts, placeholder ports or unparseable IPs are
    ignored (mDNS never qualifies — :5353 is not :53). A qualifying
    pair emits ONE dns_unexpected_server record when FIRST seen, then
    at most once per DNS_UNEXPECTED_COOLDOWN_S of event time — each
    emit carrying exactly the flows since the previous emit — plus one
    END-OF-RUN flush of the pending window (drain), so every
    qualifying flow is counted in exactly one record. DISABLED unless
    the caller passes a non-empty known_resolvers frozenset (validated
    by parse_known_resolvers): the detector must never guess what
    normal is. Additive only: never touches verdicts, routes, incident
    joins, or decisions.jsonl. Bounded memory: OrderedDict pair table
    capped at MAX_BEACON_PAIRS (evicts least-recently-touched); GC on
    the channel's existing GC beat drops pairs idle beyond
    GC_HORIZON_S; a pair whose next flow arrives > GC_HORIZON_S after
    its last starts a FRESH episode (same episode law as the beacon
    correlator — a collected pair behaves exactly as an uncollected
    one). O(1) per submit."""

    def __init__(self, known_resolvers=None, runtime_version="V1.9"):
        self.runtime_version = str(runtime_version)
        self._known = frozenset(known_resolvers or ())
        self.enabled = bool(self._known)
        self.resolver_list = sorted(self._known)   # record/params form
        self._pairs = OrderedDict()  # pid -> _DnsPair, last-touch
                                     # order (cap evicts the front)
        self._seq = 0
        self._max_ts = None          # max submit ts ever seen: the GC
                                     # clock ONLY (same law as sweep)

    def submit(self, rec, emit):
        if not self.enabled:
            return
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        a = rec.get("attrs") or {}
        proto = canonical_token(a.get("protocol", ""))
        if proto not in DNS_PROTOCOLS:
            return
        ident = _pair_identity(a, proto)
        if ident is None or ident[2] != "53":
            return                  # not :53 service traffic
        try:
            cip = ipaddress.ip_address(ident[0])
            sip = ipaddress.ip_address(ident[1])
        except ValueError:
            return                  # unparseable IPs are ignored
        if str(sip) in self._known:
            return                  # configured resolver: expected
        if sip.is_multicast or cip.is_loopback or sip.is_loopback:
            return                  # loopback/multicast: outside the rule
        # Event-time GC clock (same law as sweep/beacon): advanced by
        # every qualifying decision, read by gc() ONLY.
        self._max_ts = ts if self._max_ts is None else max(self._max_ts,
                                                           ts)
        key = rec.get("key")
        pid = (ident[0], ident[1])
        dp = self._pairs.get(pid)
        if dp is None:
            # Global cap first: a NEW pair beyond MAX_BEACON_PAIRS
            # evicts the least-recently-touched pair (front).
            if len(self._pairs) >= MAX_BEACON_PAIRS:
                _, evicted = self._pairs.popitem(last=False)
                self._flush(evicted, emit)   # never lose pending flows
            dp = self._pairs[pid] = _DnsPair(pid)
        elif dp.last_flow_ts is not None \
                and ts - dp.last_flow_ts > GC_HORIZON_S:
            # A pair silent for longer than the GC horizon starts a NEW
            # episode — exactly what a GC eviction would have done, so
            # whether the GC beat collected it changes nothing. Its
            # pending window is flushed first (as the GC would).
            self._flush(dp, emit)
            dp = self._pairs[pid] = _DnsPair(pid)
        self._pairs.move_to_end(pid)   # last-touch order for the cap
        if dp.n == 0:                  # fresh window anchors the token
            dp.protocol = proto
        dp.n += 1
        if dp.first_ts is None or ts < dp.first_ts:
            dp.first_ts = ts
        if dp.last_ts is None or ts > dp.last_ts:
            dp.last_ts = ts
        if dp.last_flow_ts is None or ts > dp.last_flow_ts:
            dp.last_flow_ts = ts
        if key is not None and len(dp.keys) < MAX_KEYS_EVIDENCE:
            dp.keys.append(key)
        if dp.last_emit_ts is not None \
                and ts - dp.last_emit_ts < DNS_UNEXPECTED_COOLDOWN_S:
            return
        dp.last_emit_ts = ts           # event time; wall clock never
        emit(self._record(dp))
        dp.n = 0                       # the record carried this window;
        dp.first_ts = None             # counting restarts after it
        dp.last_ts = None
        dp.keys = []

    def gc(self, emit):
        """Event-time GC of stale pairs (memory bound only — never a
        detection input), run by the channel on the SAME GC beat as
        the sweep table GC and the beacon/join-list prunes: a pair
        whose last activity is older than GC_HORIZON_S behind the GC
        clock would be reset by submit() on its next flow anyway (gap
        > GC_HORIZON_S starts a new episode — the cooldown is shorter
        than the horizon), so dropping it changes which records exist
        only by flushing its pending window now instead of on its next
        flow or at end of run — every flow is still counted once.
        The cap bounds the table even between beats."""
        if self._max_ts is None:
            return
        horizon = self._max_ts - GC_HORIZON_S
        dead = [pid for pid, dp in self._pairs.items()
                if dp.last_flow_ts is not None
                and dp.last_flow_ts < horizon]
        for pid in dead:
            self._flush(self._pairs.pop(pid), emit)
        log.debug("dns gc", extra=logsetup.ev(
            "correlation.gc", channel="dns", collected=len(dead),
            pairs=len(self._pairs)))

    def _flush(self, dp, emit):
        """Emit a pair's PENDING (unemitted) window, if any, and clear
        it. Called before a pair's state is dropped or reset, so no
        qualifying flow is ever lost (count conservation)."""
        if dp.n > 0:
            emit(self._record(dp))
            dp.n = 0
            dp.first_ts = None
            dp.last_ts = None
            dp.keys = []

    def drain(self, emit):
        """End-of-run flush (end_of_run semantics, mirroring the sweep
        correlator's drain): every pair with a PENDING (unemitted)
        window emits one final record, so counts conserve across the
        run — every qualifying flow lands in exactly one record.
        Idempotent: windows are cleared on emit."""
        for dp in self._pairs.values():
            self._flush(dp, emit)

    def _record(self, dp):
        self._seq += 1
        return {
            "type": "dns_unexpected_server",
            "event_id": "DNS-%06d" % self._seq,
            "client_ip": dp.pairid[0],
            "server_ip": dp.pairid[1],
            "protocol": dp.protocol,
            "n": dp.n,
            "first_ts": dp.first_ts,
            "last_ts": dp.last_ts,
            "decision_keys": list(dp.keys),
            "known_resolvers": self.resolver_list,
            "runtime_version": self.runtime_version,
        }


class CorrelationChannel:
    """Owns correlation.jsonl, the COR-/TAG- id sequences, and a
    threading.Lock around file appends (spec section 3). Sweep submits
    run under the channel's lock; incident closes run under the
    AGGREGATOR's lock and reach the channel only through
    enrich_incident, which takes the channel lock (lock order:
    aggregator -> channel; the channel never calls back into the
    aggregator). Event-driven and event-time: no sweeper thread,
    byte-deterministic replay."""

    def __init__(self, path, runtime_version="V1.9",
                 known_resolvers=None):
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
        self._beacon = BeaconCorrelator(runtime_version)  # B1 (V1.10)
        # B3 (V1.10): the frozenset is caller-validated
        # (parse_known_resolvers); empty/None disables the detector
        self._dns = DnsServerCorrelator(known_resolvers, runtime_version)
        self._tag_seq = 0
        self._n_events = 0
        self._n_beacons = 0
        self._n_tags = 0
        self._n_dns_unexpected = 0
        self._n_corroborated_exempt = 0
        self._events = []          # emitted sweep events (enrich joins)
        self._beacon_events = []   # emitted beacon events (B2 joins)
        # 2026-10-06 corroboration amendment: emitted dns events join
        # the exemption decision (bounded exactly like the two lists
        # above — pruned on the GC beat; correlation.jsonl and the
        # counter keep everything)
        self._dns_events = []
        self._bg = {}              # group_key -> current episode state
        self._stopped = False

    def submit(self, rec):
        """Feed one decision record (EVERY decision, spec section 7)."""
        with self._lock:
            if self._stopped:
                return
            gc_ran = self._corr.submit(rec, self._emit_locked)
            # B1: the beacon correlator consumes the same decision
            # stream under the same lock. Its events go to their OWN
            # join list and counter — never self._events, whose
            # contents define sweep_event_ids of existing incidents
            # (those must stay byte-identical).
            self._beacon.submit(rec, self._emit_beacon_locked)
            # B3: same stream, own counter, NO join list (no incident
            # join for this record type — contract section 7.3).
            self._dns.submit(rec, self._emit_dns_locked)
            if gc_ran:
                # GC pass ran: shrink the in-memory enrich join lists
                # on the same beat. Events whose last_ts is older than
                # the horizon cannot overlap an incident closing near
                # the watermark (incident lifetime <= MAX_LIFETIME_S <<
                # GC_HORIZON_S). MEMORY-ONLY: _n_events, _n_beacons and
                # correlation.jsonl keep every event — evidence is
                # never deleted, only the linear-scan join lists.
                cut = self._corr._max_ts - GC_HORIZON_S
                self._events = [e for e in self._events
                                if e["last_ts"] >= cut]
                self._beacon_events = [e for e in self._beacon_events
                                       if e["last_ts"] >= cut]
                self._dns_events = [e for e in self._dns_events
                                    if e["last_ts"] >= cut]
                self._beacon.gc()
                self._dns.gc(self._emit_dns_locked)

    def _emit_locked(self, event):
        self._append_locked(event)
        self._events.append(event)
        self._n_events += 1

    def _emit_beacon_locked(self, event):
        self._append_locked(event)
        self._beacon_events.append(event)
        self._n_beacons += 1

    def _emit_dns_locked(self, event):
        self._append_locked(event)
        self._dns_events.append(event)   # corroboration join list
        self._n_dns_unexpected += 1

    def _append_locked(self, obj):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as f:
            f.write(json.dumps(obj) + "\n")

    # -- D30 BackgroundTagger -----------------------------------------
    def _match_rule_locked(self, incident):
        """Advance the group's episode with this close and return the
        first matching tagger rule, or None."""
        first, last = incident["first_seen"], incident["last_seen"]
        st = self._bg.get(incident["group_key"])
        if st is None or first - st["last_seen"] > BG_IDLE_S:
            st = self._bg[incident["group_key"]] = {
                "last_seens": [], "first_seen": first, "last_seen": last}
        st["first_seen"] = min(st["first_seen"], first)
        st["last_seen"] = max(st["last_seen"], last)
        st["last_seens"] = [x for x in st["last_seens"]
                            if x >= last - W_BG_S]
        st["last_seens"].append(last)
        if len(st["last_seens"]) >= N_BG:
            return "burst_repeat"
        if last - st["first_seen"] >= L_BG_S:
            return "long_persistent"
        return None

    def enrich_incident(self, incident):
        """Called by AlertAggregator BEFORE the incident line is written;
        the returned dict is merged into the record (additive). Two v1
        rules per group_key; the FIRST match records the tag (spec
        section 5):
        1. burst_repeat — >= N_BG incidents of the group closed with
           last_seen inside [t - W_BG, t] (t = this close's last_seen);
        2. long_persistent — t - first_incident_first_seen >= L_BG.
        2026-10-06 corroboration amendment (owner-approved): an
        incident corroborated by the channel's OWN attack evidence is
        NEVER tagged — the group bookkeeping below advances exactly as
        before, only the tag decision changes. Corroboration: a
        matching sweep event (existing join law), or a beacon_pair /
        dns_unexpected_server event of the same direction-agnostic
        pair ({client, server} == {src, dst}) and protocol (dns: any
        TCP/UDP incident — the pair merges both transports) whose span
        satisfies e.first_ts <= t AND e.last_ts >= first_seen -
        CORROBORATION_HORIZON_S (a persisting pair re-fires at most
        once per its 900 s cooldown, so the horizon always holds its
        latest event). An exempt close adds the additive
        "corroborated_by" key (sorted event ids, capped at 16) ONLY
        when a rule was suppressed; with no corroborating events every
        returned dict is byte-identical to the pre-amendment law.
        2026-12-21 amendment (owner-approved): long_persistent counts
        from the start of the group's current EPISODE — a gap longer
        than BG_IDLE_S between the previous last_seen and this
        first_seen starts a new one. Rule-channel incidents (signature
        "suricata:..." / "zeek:...") skip both rules.
        The "correlation" object is returned for EVERY incident closed
        while the channel is wired (uniform shape; background_suspect
        true iff a rule matched un-exempted) — with the V1.10
        "beacon_event_ids" key present ONLY on a strict-join beacon
        match (unchanged; contract section 7.2)."""
        with self._lock:
            sweep_ids = [e["event_id"] for e in self._events
                         if e["src_ip"] == incident["src_ip"]
                         and e["first_ts"] <= incident["last_seen"]
                         and incident["first_seen"] <= e["last_ts"]]
            # B2 (V1.10): additive beacon join — pair identity is
            # DIRECTION-AGNOSTIC ({client, server} == {src, dst}) and
            # the time law mirrors the sweep join. STRICTLY ADDITIVE:
            # the "beacon_event_ids" key is added ONLY when at least
            # one beacon event matches — with no match the returned
            # dict (and the incident line) is byte-identical to
            # pre-V1.10, so runs without beacons change nothing.
            # Tagger rules and sweep_event_ids semantics are untouched.
            beacon_ids = [e["event_id"] for e in self._beacon_events
                          if {e["client_ip"], e["server_ip"]} ==
                          {incident["src_ip"], incident["dst_ip"]}
                          and e["protocol"] == incident["protocol"]
                          and e["first_ts"] <= incident["last_seen"]
                          and incident["first_seen"] <= e["last_ts"]]
            t = incident["last_seen"]
            rule = None
            if not str(incident.get("signature", "")).startswith(
                    RULE_SIGNATURE_PREFIXES):
                rule = self._match_rule_locked(incident)
            exempt_ids = None
            if rule is not None:
                # Corroboration exemption (2026-10-06): the channel's
                # own attack evidence shields the incident. Sweep law =
                # the strict join above; beacon/dns law = the horizon
                # window (wider than the join: a short 1–2-flow
                # incident between two fires must still be shielded).
                horizon = incident["first_seen"] - CORROBORATION_HORIZON_S
                # .get(): a lean enrich dict (tests) carries no
                # dst_ip/protocol — no event can match None, so the
                # law degrades to "no corroboration", never a crash
                pair = {incident.get("src_ip"), incident.get("dst_ip")}
                proto = incident.get("protocol")
                bcn = [e["event_id"] for e in self._beacon_events
                       if {e["client_ip"], e["server_ip"]} == pair
                       and e["protocol"] == proto
                       and e["first_ts"] <= t
                       and e["last_ts"] >= horizon]
                # dns law is transport-agnostic over TCP/UDP: a dns pair
                # is keyed by (client, server) only and merges both
                # transports, while its record's protocol is just the
                # window's FIRST flow — so a TCP/53 incident must match
                # a record stamped "17" (2026-10-07 review fix)
                dns = [e["event_id"] for e in self._dns_events
                       if {e["client_ip"], e["server_ip"]} == pair
                       and proto in DNS_PROTOCOLS
                       and e["first_ts"] <= t
                       and e["last_ts"] >= horizon]
                if sweep_ids or bcn or dns:
                    exempt_ids = sorted(sweep_ids + bcn + dns)[:16]
            suspect = rule is not None
            if suspect and exempt_ids is not None:
                # Exempt: no tag record, no demotion — the audit trail
                # lives on the incident itself ("corroborated_by").
                rule = None
                suspect = False
                self._n_corroborated_exempt += 1
            elif suspect:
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
            corr = {"background_suspect": suspect,
                    "rule": rule,
                    "sweep_event_ids": sweep_ids}
            if beacon_ids:
                corr["beacon_event_ids"] = beacon_ids  # match ONLY
            if exempt_ids is not None:
                corr["corroborated_by"] = exempt_ids   # exempted tags ONLY
            return {"correlation": corr}

    def stop_flush(self):
        """Idempotent: drain armed sweeps and pending B3 pair windows
        (end_of_run), stop accepting, return the live_report summary
        block (spec section 6). Beacons drain nothing (they fire at
        submit time only) — the counter is final once submits stop."""
        with self._lock:
            if not self._stopped:
                self._corr.drain(self._emit_locked)
                self._dns.drain(self._emit_dns_locked)   # B3: pending
                self._stopped = True
            return {"sweep_events": self._n_events,
                    "background_tags": self._n_tags,
                    "beacon_events": self._n_beacons,
                    "dns_unexpected_events": self._n_dns_unexpected,
                    # 2026-10-06 amendment: present ONLY when > 0 — a
                    # run without exemptions keeps the pre-amendment
                    # summary byte-identical
                    **({"corroborated_exempt":
                        self._n_corroborated_exempt}
                       if self._n_corroborated_exempt else {}),
                    "params": {"T_V_s": T_V_S, "T_H_s": T_H_S,
                               "K_V": K_V, "K_H": K_H,
                               "N_BG": N_BG, "W_BG_s": W_BG_S,
                               "L_BG_s": L_BG_S, "BG_IDLE_s": BG_IDLE_S,
                               "QUIET_s": QUIET_S,
                               "beacon": {
                                   "MIN_FLOWS": MIN_FLOWS_BEACON,
                                   "BAND_LO": BEACON_BAND_LO,
                                   "BAND_HI": BEACON_BAND_HI,
                                   "MAX_SD": BEACON_MAX_SD,
                                   "WINDOW": BEACON_WINDOW,
                                   "COOLDOWN_S": BEACON_COOLDOWN_S},
                               "dns_unexpected": {
                                   "enabled": self._dns.enabled,
                                   "known_resolvers":
                                       self._dns.resolver_list,
                                   "COOLDOWN_S":
                                       DNS_UNEXPECTED_COOLDOWN_S}}}
