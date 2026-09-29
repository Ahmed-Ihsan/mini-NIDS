"""V1.10 analyst queue — collapse a run's `uncertain` decisions into a
ranked, evidence-annotated list of service endpoints (B5).

Provenance
# origin:   new — V1.10 analyst tooling
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-09-29, spec B5). 43% of all decisions are
#           route `uncertain` (tens of thousands per day — nobody
#           reviews them line by line), yet 88% of a recorded dnscat2
#           tunnel sat exactly there. build_queue() is a READ-ONLY
#           offline report over ONE run: it streams decisions.jsonl
#           line by line (a .gz-only archived form is read
#           transparently; unparsable lines are counted and skipped),
#           deduplicates flow keys first-line-wins (older runs contain
#           duplicate emissions, spec §4 A1) and groups the
#           route == "uncertain" decisions by pair identity (client_ip,
#           server_ip, service_port, protocol) via
#           nids.correlation._pair_identity — a request flow and its
#           response merge into ONE endpoint. Decisions without a
#           parsable identity share one ("?", "?", "?", proto) bucket
#           per protocol. Per group, bounded state only: flow/verdict/
#           reason counts, fused count/sum/min/max, an ONLINE Welford
#           mean+variance (never a per-flow score list), first/last
#           event-time ts and the first 5 decision keys. MEMORY (the
#           one deliberate O(decisions) structure): the run's seen-key
#           set — acceptable for ONE run (~24k keys per 4 h measured,
#           a few MB); everything else is bounded by the number of
#           service endpoints. The triage join keeps key -> group ONLY
#           for keys that appear in triage.jsonl, which is read FIRST
#           into a small key -> (kind, tag) dict (one line per CHANGED
#           flow by design). Annotations are joined from the run's own
#           files — each streamed, .gz transparent, missing files
#           fine: beacon_pair event ids onto the identical pair,
#           dns_unexpected_server event ids onto the same
#           (client_ip, server_ip) with service port 53, sweep_event
#           COUNTS onto every group of that client (ids are not kept —
#           sweeps are wide), triage kind/tag counts per key. Ranking
#           (descending): beacon/DNS-annotated first, then IOC-
#           triaged, then rounded mean fused, then flows; groups the
#           triage layer converted ENTIRELY to confident_normal are
#           kept but ranked last and marked triaged_benign. min_fused
#           drops groups whose fused_max is below it; top truncates.
#           The command WRITES NOTHING: decisions.jsonl is never
#           rewritten or filtered (P0-1) — this is a lens over the
#           evidence, not a verdict. Standard library only. Spec:
#           docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md §5 B5.
#           Contract context: PRODUCT_CONTRACTS.md sections 1, 7.2,
#           7.3, 8.
"""
import gzip
import json
import math
from pathlib import Path

from .aggregation import canonical_token, parse_ts
from .correlation import _pair_identity

TOP_DEFAULT = 50            # rows shown when --top is not given
SAMPLE_KEYS_CAP = 5         # first decision keys kept per group
UNK = "?"                   # identity placeholder (placeholder ports)


def _open_stream(path):
    """Text stream of a JSONL evidence file; transparently opens the
    .gz sibling when only the archived form exists (A4 layout). None
    when neither exists — annotations are optional, decisions are
    not (the caller refuses)."""
    path = Path(path)
    if path.is_file():
        return path.open("r", encoding="utf-8", errors="replace")
    gz = path.parent / (path.name + ".gz")
    if gz.is_file():
        return gzip.open(gz, "rt", encoding="utf-8", errors="replace")
    return None


class _Group:
    """One service endpoint's bounded accumulator. No per-flow list:
    fused statistics are maintained online (sum/min/max + Welford
    mean/variance), verdicts/reasons/triage as counters, keys capped."""

    __slots__ = ("ident", "flows", "verdicts", "reasons", "n_fused",
                 "sum_fused", "min_fused", "max_fused", "mean", "m2",
                 "first_ts", "last_ts", "sample_keys", "triage",
                 "beacon_event_ids", "dns_unexpected_event_ids",
                 "sweep_events")

    def __init__(self, ident):
        self.ident = ident          # (client, server, port, proto)
        self.flows = 0
        self.verdicts = {}          # verdict -> count
        self.reasons = {}           # reason -> count
        self.n_fused = 0
        self.sum_fused = 0.0
        self.min_fused = None
        self.max_fused = None
        self.mean = 0.0             # Welford online mean
        self.m2 = 0.0               # Welford sum of squared deviations
        self.first_ts = None        # event-time epoch (parse_ts)
        self.last_ts = None
        self.sample_keys = []       # first SAMPLE_KEYS_CAP, arrival
        self.triage = {}            # kind-or-tag -> count
        self.beacon_event_ids = []
        self.dns_unexpected_event_ids = []
        self.sweep_events = 0

    def observe(self, rec, ts):
        self.flows += 1
        v = rec.get("verdict")
        if v is not None:
            self.verdicts[v] = self.verdicts.get(v, 0) + 1
        r = rec.get("reason")
        if r is not None:
            self.reasons[r] = self.reasons.get(r, 0) + 1
        fused = rec.get("fused")    # error decisions carry no score
        if fused is not None:
            try:
                x = float(fused)
            except (TypeError, ValueError):
                x = None
            if x is not None:
                self.n_fused += 1
                self.sum_fused += x
                if self.min_fused is None or x < self.min_fused:
                    self.min_fused = x
                if self.max_fused is None or x > self.max_fused:
                    self.max_fused = x
                d = x - self.mean           # Welford (population sd)
                self.mean += d / self.n_fused
                self.m2 += d * (x - self.mean)
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts
        k = rec.get("key")
        if k is not None and len(self.sample_keys) < SAMPLE_KEYS_CAP:
            self.sample_keys.append(k)


def _load_triage_info(run_dir):
    """triage.jsonl is small BY DESIGN (one line per CHANGED flow):
    read it whole into key -> (kind, tag) BEFORE the decisions pass,
    so the pass only has to remember key -> group for these keys."""
    info = {}
    fh = _open_stream(run_dir / "triage.jsonl")
    if fh is None:
        return info
    with fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict) or rec.get("type") != "triage":
                continue
            k = rec.get("key")
            kind = rec.get("kind")
            if k is None or kind is None or k in info:
                continue            # first line wins (A1 law)
            info[k] = (kind, rec.get("tag"))
    return info


def build_queue(run_dir, top=TOP_DEFAULT, min_fused=None):
    """Read-only B5 report over ONE run's `uncertain` decisions.

    Streams <run_dir>/decisions.jsonl(.gz) in constant per-line
    memory (the seen-key set is O(unique decisions of the run —
    acceptable for one run, documented in the module header)),
    groups them by (client_ip, server_ip, service_port, protocol),
    attaches the run's correlation/triage annotations and returns
    {"run_dir", "decisions", "duplicates_skipped",
    "unparsable_lines", "uncertain", "groups", "rows"} with the
    top-N ranked rows. Raises FileNotFoundError when the run has no
    decisions file. Never writes anything.
    """
    run_dir = Path(run_dir)
    triage_info = _load_triage_info(run_dir)
    fh = _open_stream(run_dir / "decisions.jsonl")
    if fh is None:
        raise FileNotFoundError(
            "no decisions.jsonl(.gz) in run dir: %s" % run_dir)
    seen = set()        # unique flow keys of THIS run (memory law:
                        # first-line-wins dedup, one run at a time)
    key_group = {}      # ONLY keys triage.jsonl mentions (bounded)
    groups = {}         # ident -> _Group (bounded by endpoints)
    n_dec = n_dup = n_bad = n_unc = 0
    with fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                n_bad += 1
                continue
            if not isinstance(rec, dict):
                n_bad += 1
                continue
            k = rec.get("key")
            if k in seen:       # first emission wins (spec §4 A1)
                n_dup += 1
                continue
            seen.add(k)
            n_dec += 1
            if rec.get("route") != "uncertain":
                continue        # verdicts attack/normal/error INSIDE
                                # uncertain ARE counted (each verdict)
            n_unc += 1
            attrs = rec.get("attrs") or {}
            proto = canonical_token(attrs.get("protocol", ""))
            ident = _pair_identity(attrs, proto) or (UNK, UNK, UNK,
                                                     proto)
            g = groups.get(ident)
            if g is None:
                g = groups[ident] = _Group(ident)
            g.observe(rec, parse_ts(rec.get("ts"),
                                    fallback=rec.get("decision_wall_ts")))
            if k in triage_info:
                key_group[k] = ident

    # Triage join: counts by kind/tag per group. A plain allow
    # conversion counts under "allow"; an allowlisted_attack under
    # its tag; an ioc under "ioc".
    for k, ident in key_group.items():
        kind, tag = triage_info[k]
        label = tag if tag else kind
        g = groups[ident]
        g.triage[label] = g.triage.get(label, 0) + 1

    # Correlation annotations: correlation.jsonl streamed once; the
    # lookup tables are references to existing groups only.
    by_pair = {g.ident: g for g in groups.values()}
    by_dns = {}
    by_client = {}
    for g in groups.values():
        if g.ident[2] == "53":
            by_dns.setdefault((g.ident[0], g.ident[1]), []).append(g)
        by_client.setdefault(g.ident[0], []).append(g)
    fh = _open_stream(run_dir / "correlation.jsonl")
    if fh is not None:
        with fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue
                t = rec.get("type")
                if t == "beacon_pair":
                    g = by_pair.get((rec.get("client_ip"),
                                     rec.get("server_ip"),
                                     rec.get("service_port"),
                                     rec.get("protocol")))
                    if g is not None and rec.get("event_id") is not None:
                        g.beacon_event_ids.append(rec["event_id"])
                elif t == "dns_unexpected_server":
                    for g in by_dns.get((rec.get("client_ip"),
                                         rec.get("server_ip")), ()):
                        if rec.get("event_id") is not None:
                            g.dns_unexpected_event_ids.append(
                                rec["event_id"])
                elif t == "sweep_event":
                    for g in by_client.get(rec.get("src_ip"), ()):
                        g.sweep_events += 1     # count only: wide

    rows = []
    for g in groups.values():
        fused_mean = g.sum_fused / g.n_fused if g.n_fused else None
        fused_sd = (math.sqrt(g.m2 / g.n_fused)
                    if g.n_fused else None)
        rows.append({
            "client_ip": g.ident[0], "server_ip": g.ident[1],
            "service_port": g.ident[2], "protocol": g.ident[3],
            "flows": g.flows, "verdicts": g.verdicts,
            "reasons": g.reasons,
            "fused_mean": fused_mean, "fused_sd": fused_sd,
            "fused_max": g.max_fused,
            "first_ts": g.first_ts, "last_ts": g.last_ts,
            "sample_keys": list(g.sample_keys),
            "beacon_event_ids": g.beacon_event_ids,
            "dns_unexpected_event_ids": g.dns_unexpected_event_ids,
            "sweep_events": g.sweep_events,
            "triage": g.triage,
            "triaged_benign": g.triage.get("allow", 0) == g.flows,
        })

    def _rank(r):
        # Descending: beacon/DNS first, then IOC, then mean fused
        # (3 decimals), then flows. Fully allow-triaged groups sink
        # to the very end (they are already handled as benign).
        m = r["fused_mean"]
        return (0 if r["triaged_benign"] else 1,
                1 if (r["beacon_event_ids"]
                      or r["dns_unexpected_event_ids"]) else 0,
                1 if r["triage"].get("ioc") else 0,
                round(m, 3) if m is not None else 0.0,
                r["flows"])

    rows.sort(key=_rank, reverse=True)
    if min_fused is not None:
        rows = [r for r in rows
                if r["fused_max"] is not None
                and r["fused_max"] >= float(min_fused)]
    rows = rows[:max(0, int(top))]
    return {"run_dir": str(run_dir), "decisions": n_dec,
            "duplicates_skipped": n_dup, "unparsable_lines": n_bad,
            "uncertain": n_unc, "groups": len(groups), "rows": rows}
