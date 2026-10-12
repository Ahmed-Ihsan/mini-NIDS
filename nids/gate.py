"""V1.10 incident gate — post-detection would-drop rules D37/D38.

Provenance
# origin:   new — V1.10 post-detection incident gate
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-10-06, spec D37/D38). Two post-detection
#           rules that decide which ALREADY-EMITTED attack decisions
#           are turned into incidents; they never change a score, a
#           verdict, a route or a line of decisions.jsonl. D37
#           (mm_floor): a multimodz-ONLY decision — defined from the
#           scorer signals (fusion_pred true AND core_alert false), so
#           a degraded-teacher run whose reason becomes
#           "degraded_escalation" behaves identically — whose fused
#           score is below the corroboration floor is not submitted to
#           the aggregator; the floor is operator-set (owner decision
#           D37: 0.90) with a HARD CEILING of 0.97 (benchmark S1
#           W12:DoS-Slowloris survives as a single multimodz-only
#           decision at 0.987; live dnscat2 reaches 0.9747). D38
#           (mcast): an attack decision whose attrs dst_ip parses as
#           IPv4 multicast (224.0.0.0/4), IPv6 multicast (ff00::/8) or
#           the limited broadcast 255.255.255.255 is not submitted;
#           unparsable/missing dst_ip never matches, and the directed-
#           broadcast x.x.x.255 heuristic is deliberately NOT included
#           (owner decision D38; spec §4). Known-bad ALWAYS bypasses:
#           evaluate() never matches a triage IOC copy (reason
#           "ioc_match") nor a decision the caller flags known_bad
#           (an ioc-matched attack decision; 2026-10-07 review fix —
#           the Pipeline runs triage BEFORE the gate for this). When BOTH rules match, D38 (mcast) is
#           reported — the address-class rule wins; the order is fixed
#           and deterministic. Stateless rules, bounded state (per-
#           rule int counters are the ONLY state); evaluate() is pure
#           and applies ONLY to verdict=="attack" decisions; the
#           Pipeline serializes evaluate+record+the gate.jsonl append
#           under its gate lock exactly like triage (handle_flow runs
#           on the capture AND sweeper threads). Construction REFUSES
#           (GateConfigError, a ValueError): a non-finite or out-of-
#           range mm_floor (0 < mm_floor <= 0.97); a mode other than
#           shadow|enforce; a gate with NO rule enabled. Shadow mode
#           (the default) changes nothing but the gate's own evidence;
#           enforce mode withholds matched decisions from the
#           aggregator ONLY. Spec:
#           docs/superpowers/specs/2026-10-06-incident-gate-proposals.md §3-§5.
#           Contract: PRODUCT_CONTRACTS.md section 8.2.
#           V1.11 logging (2026-10-11, application logging spec):
#           gate.config at construction and gate.evaluated per
#           evaluated attack decision, both DEBUG (gate-sim reuses the
#           gate and stays quiet at INFO). evaluate() returns exactly
#           what it returned before; the rule logic moved verbatim
#           into _match() so the result is logged in one place.
"""
import ipaddress
import logging
import math

from . import logsetup

log = logging.getLogger(__name__)

MM_FLOOR_CEILING = 0.97   # spec §3 hard ceiling — the floor never
                          # goes above this (Slowloris S1 W12 at
                          # 0.987; live dnscat2 at 0.9747)
MCAST_V4 = ipaddress.ip_network("224.0.0.0/4")     # D38 IPv4 multicast
MCAST_V6 = ipaddress.ip_network("ff00::/8")        # D38 IPv6 multicast
LIMITED_BROADCAST = ipaddress.ip_address("255.255.255.255")
RULES = ("mm_floor", "mcast")   # fixed evaluation/report order
MODES = ("shadow", "enforce")


class GateConfigError(ValueError):
    """The operator's gate options are refused (startup fails loudly)."""


def _is_mcast_dst(dst_ip):
    """D38 match law: attrs dst_ip parses as IPv4 multicast
    (224.0.0.0/4), IPv6 multicast (ff00::/8) or the limited broadcast
    255.255.255.255. Unparsable/missing dst_ip never matches (and a
    directed broadcast x.x.x.255 is a valid host — never matched)."""
    if dst_ip is None:
        return False
    try:
        ip = ipaddress.ip_address(str(dst_ip))
    except ValueError:
        return False
    if ip == LIMITED_BROADCAST:
        return True
    return ip in (MCAST_V4 if ip.version == 4 else MCAST_V6)


class IncidentGate:
    """Post-detection incident gate (D37 multimodz corroboration
    floor, D38 multicast/broadcast destinations). evaluate() is called
    ONCE per emitted decision (after detection, never instead of it)
    and returns a match description dict — or None when the decision
    is submitted as usual. Counters are the ONLY state."""

    def __init__(self, mm_floor=None, mcast=False, mode="shadow"):
        if mode not in MODES:
            raise GateConfigError(
                "mode must be 'shadow' or 'enforce', got %r" % (mode,))
        floor = None
        if mm_floor is not None:
            try:
                floor = float(mm_floor)
            except (TypeError, ValueError):
                floor = None
            if floor is None or not math.isfinite(floor) \
                    or not 0.0 < floor <= MM_FLOOR_CEILING:
                raise GateConfigError(
                    "mm_floor must be a finite float with "
                    "0 < mm_floor <= %s, got %r"
                    % (MM_FLOOR_CEILING, mm_floor))
        if floor is None and not mcast:
            raise GateConfigError(
                "at least one rule must be enabled (mm_floor or mcast)")
        self.mm_floor = floor        # None = D37 disabled
        self.mcast = bool(mcast)     # False = D38 disabled
        self.mode = mode
        self.hits = {"mm_floor": 0, "mcast": 0}
        self.evaluated_attacks = 0
        log.debug("gate config", extra=logsetup.ev(
            "gate.config", mode=mode, mm_floor=floor, mcast=self.mcast))

    def evaluate(self, rec, known_bad=False):
        """One decision record -> match dict | None (see _match). The
        outcome of every attack decision is logged at DEBUG."""
        res = self._match(rec, known_bad)
        if rec.get("verdict") == "attack" and log.isEnabledFor(logging.DEBUG):
            log.debug("gate evaluated", extra=logsetup.ev(
                "gate.evaluated", key=rec.get("key"),
                outcome="match" if res else "none",
                rule=res["rule"] if res else None))
        return res

    def _match(self, rec, known_bad):
        """One decision record -> match dict | None. Applies ONLY to
        verdict=="attack"; known-bad ALWAYS bypasses: a triage IOC
        copy (reason "ioc_match") and any decision the caller reports
        as known_bad (triage matched an ioc entry on it — 2026-10-07
        review fix: an ioc-matched ATTACK decision gets no copy, so
        withholding it would leave a known-bad flow with no
        incident). D38 is evaluated first: when
        both rules match, the address-class rule (mcast) is reported —
        a fixed, deterministic order."""
        if rec.get("verdict") != "attack":
            return None
        if known_bad or rec.get("reason") == "ioc_match":
            return None
        if self.mcast and _is_mcast_dst(
                (rec.get("attrs") or {}).get("dst_ip")):
            return {"rule": "mcast",
                    "reason": "multicast/broadcast destination"}
        if self.mm_floor is not None \
                and rec.get("fusion_pred") and not rec.get("core_alert"):
            fused = rec.get("fused")
            try:
                below = float(fused) < self.mm_floor
            except (TypeError, ValueError):
                below = False
            if below:
                return {"rule": "mm_floor",
                        "reason": "multimodz-only fused below "
                                  "corroboration floor"}
        return None

    def record(self, res):
        """Fold one evaluate() result into the counters. res None = an
        evaluated attack decision with no match (counts in
        evaluated_attacks only); a match also counts in its rule.
        Caller (Pipeline) serializes under the gate lock."""
        self.evaluated_attacks += 1
        if res is not None:
            self.hits[res["rule"]] += 1

    def summary(self):
        """live_report.json `incident_gate` block (present only when
        the gate is enabled). The counter key names the mode:
        would_drop (shadow — incidents unchanged) or dropped
        (enforce)."""
        return {
            "mode": self.mode,
            "rules": {"mm_floor": self.mm_floor, "mcast": self.mcast},
            ("would_drop" if self.mode == "shadow" else "dropped"):
                dict(self.hits),
            "evaluated_attacks": self.evaluated_attacks,
        }
