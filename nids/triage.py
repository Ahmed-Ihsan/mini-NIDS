"""V1.10 triage — post-detection allow/IOC triage layer (B4).

Provenance
# origin:   new — V1.10 post-detection triage
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-09-28, spec B4). Two SEPARATE, strictly
#           controlled mechanisms applied AFTER detection, both
#           additive: ALLOW moves `uncertain`+`normal` decisions of
#           known-benign destinations to triage_route
#           `confident_normal`; IOC marks any scored decision touching
#           a known-bad indicator triage_route `confident_attack` and
#           forms an incident via a copied record. The frozen detector,
#           the decision stream and every existing output are never
#           touched: evaluate() CONSUMES an already-emitted decision
#           record and returns a change description (or None); the
#           caller (Pipeline) writes triage.jsonl lines and — for IOC
#           on a non-attack verdict — submits a SHALLOW COPY to the
#           aggregator. decisions.jsonl is never rewritten. Match law:
#           an entry matches when its `remote` network contains EITHER
#           endpoint IP, AND the entry's port (if any) equals the
#           decision's SERVICE port (lower numeric port side — the
#           same identity law as the correlators, nids.correlation
#           ._pair_identity), AND the protocol matches (tcp=6, udp=17,
#           "any" wildcards). IOC is evaluated FIRST (known-bad wins
#           over known-good). An `attack` verdict on an allow entry is
#           never converted: it keeps its route and gains the
#           allowlisted_attack tag (stays visible). Expiry is checked
#           per decision against the decision's own UTC date; an
#           expired entry is ignored (never applied) and warned once.
#           Load time REFUSES (TriageConfigError, message names the
#           entry): unknown version; missing/duplicate id; bad kind;
#           missing reason/owner/added/expires; expired or unparsable
#           expires; missing/unparsable remote; allow on port 53 (DNS
#           tunnels ride the legitimate resolver); allow networks
#           broader than /24 (v4) or /64 (v6); ioc networks broader
#           than /16 (v4) or /48 (v6); 0.0.0.0/0-style everything;
#           more than 200 allow entries; unknown keys anywhere (a
#           typo must never silently widen a rule). Standard library
#           only; bounded state (entries <= 200 allow + ioc, counters
#           one int per entry). Spec:
#           docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md §5 B4.
#           Contract: PRODUCT_CONTRACTS.md section 8.
#           2026-10-11 (application logging): load_triage logs
#           triage.rules_loaded at DEBUG (path, allow/ioc counts);
#           parsing, refusals and matching are unchanged.
"""
import ipaddress
import json
import logging
from datetime import date, datetime, timezone
from pathlib import Path

from . import logsetup
from .aggregation import canonical_token
from .correlation import _pair_identity

log = logging.getLogger(__name__)

MAX_ALLOW_ENTRIES = 200          # precision tool, not a volume reducer
PROTO_TOKENS = {"tcp": "6", "udp": "17"}
TOP_KEYS = frozenset(("version", "entries"))
ENTRY_KEYS = frozenset(("id", "kind", "match", "reason", "owner",
                        "added", "expires"))
MATCH_KEYS = frozenset(("remote", "port", "proto"))
_MIN_PREFIX = {                  # widest legal network per kind/family
    "allow": {4: 24, 6: 64},
    "ioc": {4: 16, 6: 48},
}


class TriageConfigError(ValueError):
    """The operator's triage file is refused (startup fails loudly)."""


def _refuse(eid, why):
    raise TriageConfigError("triage entry %s: %s" % (eid, why))


class _Entry:
    """One parsed triage entry. Immutable after load; matching is pure
    (no state) — expiry is the caller's per-decision check."""

    __slots__ = ("id", "kind", "network", "port", "proto", "expires",
                 "reason", "owner", "added")

    def __init__(self, eid, kind, network, port, proto, expires,
                 reason, owner, added):
        self.id = eid
        self.kind = kind                 # "allow" | "ioc"
        self.network = network           # ipaddress.IPv4/6Network
        self.port = port                 # int | None
        self.proto = proto               # "tcp" | "udp" | None (=any)
        self.expires = expires           # datetime.date
        self.reason = reason
        self.owner = owner
        self.added = added

    def _endpoint_in(self, attrs):
        """True when EITHER endpoint IP of the decision falls inside
        the entry's network. Unparseable/placeholder endpoints never
        match (mirrors the correlators' placeholder law)."""
        for k in ("src_ip", "dst_ip"):
            try:
                ip = ipaddress.ip_address(str(attrs.get(k, "")))
            except ValueError:
                continue
            if ip in self.network:
                return True
        return False

    def matches(self, attrs):
        """Match law (contract section 8): network contains either
        endpoint AND (no port OR the decision's SERVICE port equals
        it) AND the protocol matches. The service side is the lower
        numeric port (_pair_identity), so a request flow and its
        response match the same entry."""
        if not self._endpoint_in(attrs):
            return False
        token = canonical_token(attrs.get("protocol", ""))
        if self.proto is not None \
                and token not in (self.proto, PROTO_TOKENS[self.proto]):
            return False
        if self.port is not None:
            ident = _pair_identity(attrs, token)
            if ident is None:            # placeholder ports: no service
                return False
            try:
                if int(ident[2]) != self.port:
                    return False
            except (TypeError, ValueError):
                return False
        return True


def _parse_date(eid, value, field):
    if not isinstance(value, str):
        _refuse(eid, "%s must be an ISO date string" % field)
    try:
        return date.fromisoformat(value)
    except ValueError:
        _refuse(eid, "%s is not an ISO date: %r" % (field, value))


def _parse_entry(raw, idx, seen_ids, today):
    eid = raw.get("id") if isinstance(raw, dict) else None
    label = eid if isinstance(eid, str) and eid else " #%d" % idx
    if not isinstance(raw, dict):
        _refuse(label, "entry must be a JSON object")
    if not isinstance(eid, str) or not eid:
        _refuse(label, "missing or empty id")
    if eid in seen_ids:
        _refuse(eid, "duplicate id")
    seen_ids.add(eid)
    unknown = set(raw) - ENTRY_KEYS
    if unknown:
        _refuse(eid, "unknown key(s): %s" % ", ".join(sorted(unknown)))
    kind = raw.get("kind")
    if kind not in ("allow", "ioc"):
        _refuse(eid, "kind must be 'allow' or 'ioc', got %r" % (kind,))
    for field in ("reason", "owner", "added"):
        v = raw.get(field)
        if not isinstance(v, str) or not v:
            _refuse(eid, "missing or empty %s" % field)
    expires = raw.get("expires")
    if expires is None:
        _refuse(eid, "missing expires (every entry must expire)")
    exp_date = _parse_date(eid, expires, "expires")
    if exp_date < today:
        _refuse(eid, "expires %s is already past (%s)"
                % (expires, today.isoformat()))
    m = raw.get("match")
    if not isinstance(m, dict):
        _refuse(eid, "missing or invalid match object")
    unknown = set(m) - MATCH_KEYS
    if unknown:
        _refuse(eid, "unknown match key(s): %s"
                % ", ".join(sorted(unknown)))
    remote = m.get("remote")
    if remote is None:
        _refuse(eid, "match.remote is required (port-only entries are "
                     "refused)")
    if not isinstance(remote, str):
        _refuse(eid, "match.remote must be an IP or CIDR string")
    try:
        network = ipaddress.ip_network(remote)
    except ValueError:
        _refuse(eid, "match.remote is not a parseable IP/CIDR: %r"
                % remote)
    floor = _MIN_PREFIX[kind][network.version]
    if network.prefixlen == 0:
        _refuse(eid, "network %s covers everything (0.0.0.0/0-style "
                     "entries are refused)" % network)
    if network.prefixlen < floor:
        _refuse(eid, "%s network %s is broader than /%d"
                % (kind, network, floor))
    port = m.get("port")
    if port is not None:
        if isinstance(port, bool) or not isinstance(port, int) \
                or not 1 <= port <= 65535:
            _refuse(eid, "match.port must be an integer 1-65535")
        if kind == "allow" and port == 53:
            _refuse(eid, "port 53 is never allow-listable (DNS "
                         "tunnels ride the legitimate resolver)")
    proto = m.get("proto")
    if proto is None:
        proto_token = None              # default "any"
    elif proto in ("tcp", "udp", "any"):
        proto_token = None if proto == "any" else proto
    else:
        _refuse(eid, "match.proto must be tcp|udp|any, got %r" % (proto,))
    return _Entry(eid, kind, network, port, proto_token, exp_date,
                  raw["reason"], raw["owner"], raw["added"])


def load_triage(path, today=None):
    """Load and validate the operator's triage file. today defaults to
    the current UTC date. Raises TriageConfigError (a ValueError) on
    ANY deviation — an invalid file must refuse startup, never widen a
    rule (see module header for the full refusal list)."""
    if today is None:
        today = datetime.now(timezone.utc).date()
    try:
        doc = json.loads(Path(path).read_text())
    except ValueError as e:
        raise TriageConfigError("invalid JSON: %s" % e) from e
    if not isinstance(doc, dict):
        raise TriageConfigError("triage file must be a JSON object")
    version = doc.get("version")
    if isinstance(version, bool) or version != 1:
        raise TriageConfigError("unknown triage file version: %r "
                                "(expected 1)" % (version,))
    unknown = set(doc) - TOP_KEYS
    if unknown:
        raise TriageConfigError(
            "unknown top-level key(s): %s" % ", ".join(sorted(unknown)))
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise TriageConfigError("triage entries must be a list")
    seen_ids = set()
    entries = [_parse_entry(raw, i, seen_ids, today)
               for i, raw in enumerate(raw_entries)]
    n_allow = sum(1 for e in entries if e.kind == "allow")
    if n_allow > MAX_ALLOW_ENTRIES:
        raise TriageConfigError(
            "too many allow entries: %d (cap %d)" % (n_allow,
                                                     MAX_ALLOW_ENTRIES))
    log.debug("triage rules loaded", extra=logsetup.ev(
        "triage.rules_loaded", path=str(path), allow=n_allow,
        ioc=len(entries) - n_allow))
    return TriageRules(tuple(entries), today)


class TriageRules:
    """Validated triage rule set. evaluate() is called ONCE per
    emitted decision (after detection, never instead of it) and
    returns a change description dict — or None when nothing may
    change. Counters stay bounded: one int per entry."""

    def __init__(self, entries, load_today):
        self.entries = entries           # tuple[_Entry], file order
        self.load_today = load_today     # expiry fallback (sim only)
        self._allow = tuple(e for e in entries if e.kind == "allow")
        self._ioc = tuple(e for e in entries if e.kind == "ioc")
        self.expired_warned = set()      # rule ids ignored (once each)
        self.hits = {}                   # rule id -> applied count
        self.allowlisted_attack = 0

    def _match_first(self, entries, rec, today):
        """First (file order) non-expired entry matching the record.
        Expired entries are skipped and recorded once — never applied."""
        for e in entries:
            if e.expires < today:
                self.expired_warned.add(e.id)
                continue
            if e.matches(rec.get("attrs") or {}):
                return e
        return None

    def evaluate(self, rec, today):
        """One decision record -> change dict | None. IOC first
        (known-bad wins); allow never converts an attack verdict (it
        tags allowlisted_attack and keeps the route); allow on
        uncertain+normal converts to confident_normal; anything else
        is a no-op. Error/unscored decisions are skipped entirely."""
        if rec.get("verdict") == "error" or rec.get("fused") is None:
            return None
        e = self._match_first(self._ioc, rec, today)
        if e is not None:
            self.hits[e.id] = self.hits.get(e.id, 0) + 1
            return {"rule_id": e.id, "kind": "ioc",
                    "triage_route": "confident_attack"}
        e = self._match_first(self._allow, rec, today)
        if e is None:
            return None
        if rec.get("verdict") == "attack":
            self.hits[e.id] = self.hits.get(e.id, 0) + 1
            self.allowlisted_attack += 1
            return {"rule_id": e.id, "kind": "allow",
                    "tag": "allowlisted_attack",
                    "triage_route": rec["route"]}
        if rec.get("route") == "uncertain" \
                and rec.get("verdict") == "normal":
            self.hits[e.id] = self.hits.get(e.id, 0) + 1
            return {"rule_id": e.id, "kind": "allow",
                    "triage_route": "confident_normal"}
        return None

    def summary(self):
        """live_report.json `triage` block (present only when the
        layer is enabled)."""
        return {
            "enabled": True,
            "entries": len(self.entries),
            "allow_entries": len(self._allow),
            "ioc_entries": len(self._ioc),
            "hits": dict(self.hits),
            "allowlisted_attack": self.allowlisted_attack,
            "expired_ignored": sorted(self.expired_warned),
        }
