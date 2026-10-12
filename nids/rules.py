"""V1.12 rule channel — Suricata + Zeek alerts become incidents; D28 ranks.

Provenance
# origin:   new — product change list items 2-5 (2026-10-13)
# source:   n/a (policy from MazeGame/test 10/v33-integration-measure and
#           v34-tri-integration; dnscat2 rules docs/dnscat2-detection-rules.md)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. The rule channel turns signature/notice alerts into
#           incidents through the existing AlertAggregator:
#           - Suricata (item 3): an eve alert passes when its severity is
#             <= SURICATA_MAX_SEVERITY (2), its sid is not in
#             SURICATA_DISABLED_SIDS (.to TLD 2027757, SimpleHTTP banner
#             2034636), its signature is not an ET INFO / ET POLICY /
#             engine (SURICATA ...) event and its category is not the
#             policy-violation class. The dnscat2 local SIDs 9000001-
#             9000003 (item 4) are severity 1 and pass on the same law.
#           - Zeek (item 5): a notice.log (JSON) record passes when its
#             note is in ZEEK_NOTES (scan + ssh/ftp brute force).
#           - D28 (item 2) is advisory when the Pipeline runs with
#             d28_role="advisory": its decisions are still written but no
#             longer submitted to the aggregator; each rule incident gets
#             a `d28_advisory` block (max fused of D28 decisions for the
#             same pair/host around the incident, and a priority).
#           Alerts older than the channel start (minus STALE_SLACK_S) are
#           dropped in live mode, so the existing eve.json backlog never
#           re-opens incidents. Bounded state: counters, a capped LRU of
#           recent D28 scores, one msg per signature.
"""
import json
import logging
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path

from . import logsetup
from .aggregation import parse_ts
from .alerts import PROTO_NUM

log = logging.getLogger(__name__)

# --- Suricata policy (item 3). Measured basis: 2026-10-12 home eve —
# 4,970 sev-3 alerts + 3 sev-2 (.to TLD); v33: sev <= 2 with .to TLD
# off = 3.6 incidents/day; every lab detection is sev 1-2.
SURICATA_MAX_SEVERITY = 2
SURICATA_DISABLED_SIDS = frozenset({
    2027757,    # ET DNS Query for .to TLD (only sev-2 home alert)
    2034636,    # ET INFO Python SimpleHTTP ServerBanner (lab benign noise)
})
SURICATA_EXCLUDED_PREFIXES = ("ET INFO ", "ET POLICY ", "SURICATA ")
SURICATA_EXCLUDED_CATEGORIES = frozenset({
    "potential corporate privacy violation",     # classtype policy-violation
})

# --- Zeek notices (item 5) -------------------------------------------
ZEEK_NOTES = frozenset({
    "Scan::Address_Scan", "Scan::Port_Scan",
    "SSH::Password_Guessing", "FTP::Bruteforcing",
})

STALE_SLACK_S = 300.0          # live: accept alerts this old at start
ADVISORY_WINDOW_S = 120.0      # D28 decisions this far around an incident
ADVISORY_MAX_KEYS = 8192       # LRU cap (pairs + hosts)
ADVISORY_PER_KEY = 16          # recent (ts, fused) kept per key
SIG_MSG_MAX = 4096             # signature -> msg map cap
D28_ROLES = ("alerting", "advisory")


def _proto(p):
    """Protocol token as the decision log writes it ("6"/"17"/"1")."""
    p = str(p or "").strip().lower()
    return str(PROTO_NUM.get(p, p))


def suricata_reject_reason(alert):
    """None when the alert passes the product policy, else the reason
    counter name (severity | disabled_sid | info_policy)."""
    try:
        sev = int(alert.get("sev", 3))
    except (TypeError, ValueError):
        sev = 3
    if sev > SURICATA_MAX_SEVERITY:
        return "severity"
    try:
        sid = int(alert.get("sid"))
    except (TypeError, ValueError):
        sid = None
    if sid in SURICATA_DISABLED_SIDS:
        return "disabled_sid"
    msg = str(alert.get("msg") or "")
    if msg.startswith(SURICATA_EXCLUDED_PREFIXES) \
            or str(alert.get("cls") or "").strip().lower() \
            in SURICATA_EXCLUDED_CATEGORIES:
        return "info_policy"
    return None


def zeek_reject_reason(notice):
    return None if notice.get("note") in ZEEK_NOTES else "note"


def suricata_record(alert):
    """An accepted eve alert -> an aggregator-shaped attack record."""
    sid = alert.get("sid")
    return {
        "type": "rule_alert",
        "key": "suricata|%s|%s|%s|%s|%s|%s" % (
            sid, alert.get("src_ip"), alert.get("src_port"),
            alert.get("dst_ip"), alert.get("dst_port"), alert.get("ts")),
        "ts": str(alert.get("ts")),
        "verdict": "attack",
        "route": "confident_attack",
        "reason": "suricata:%s" % sid,
        "fused": None,
        "attrs": {"src_ip": str(alert.get("src_ip")),
                  "src_port": str(alert.get("src_port")),
                  "dst_ip": str(alert.get("dst_ip")),
                  "dst_port": str(alert.get("dst_port")),
                  "protocol": _proto(alert.get("proto"))},
        "rule": {"engine": "suricata", "id": sid,
                 "msg": alert.get("msg"), "severity": alert.get("sev"),
                 "category": alert.get("cls")},
    }


def zeek_record(notice):
    """An accepted notice -> an aggregator-shaped attack record. Address
    scans carry no dst: the dst is "*" (one incident per scanner)."""
    note = notice.get("note")
    dst = notice.get("dst") or "*"
    port = notice.get("p")
    proto = notice.get("proto")
    if not proto and isinstance(port, str) and "/" in port:
        proto = port.rsplit("/", 1)[1]
    return {
        "type": "rule_alert",
        "key": "zeek|%s|%s|%s|%s" % (note, notice.get("src"), dst,
                                     notice.get("ts")),
        "ts": str(notice.get("ts")),
        "verdict": "attack",
        "route": "confident_attack",
        "reason": "zeek:%s" % note,
        "fused": None,
        "attrs": {"src_ip": str(notice.get("src")),
                  "src_port": "None",
                  "dst_ip": str(dst),
                  "dst_port": str(port),
                  "protocol": _proto(proto)},
        "rule": {"engine": "zeek", "id": note, "msg": notice.get("msg"),
                 "severity": None, "category": "notice"},
    }


class NoticeTail(threading.Thread):
    """Tail a Zeek JSON notice.log by path (the path may be a symlink the
    notice service flips on restart). A new inode or a shrink restarts at
    0; only complete lines are consumed; a bad line is skipped. The file
    existing at start is read from its END (old notices never re-open
    incidents) unless from_start=True (replay/tests)."""

    def __init__(self, path, on_notice, poll_s=1.0, from_start=False):
        super().__init__(daemon=True, name="zeek-notice-tail")
        self.path = Path(path)
        self.on_notice = on_notice
        self.poll_s = float(poll_s)
        self._stop = threading.Event()
        self._ino = None
        self._pos = 0
        self.errors = 0
        if not from_start:
            try:
                st = self.path.stat()
                self._ino, self._pos = st.st_ino, st.st_size
            except OSError:
                pass

    def poll_once(self):
        try:
            st = self.path.stat()
        except OSError:
            return
        if st.st_ino != self._ino or st.st_size < self._pos:
            self._ino, self._pos = st.st_ino, 0
        if st.st_size <= self._pos:
            return
        try:
            with open(self.path, "rb") as f:
                f.seek(self._pos)
                chunk = f.read()
        except OSError:
            return
        cut = chunk.rfind(b"\n")
        if cut < 0:
            return
        for raw in chunk[:cut].split(b"\n"):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                self.errors += 1
                continue
            if isinstance(rec, dict):
                self.on_notice(rec)
        self._pos += cut + 1

    def run(self):
        while not self._stop.wait(self.poll_s):
            try:
                self.poll_once()
            except Exception:       # never kill the channel thread
                self.errors += 1
                log.warning("notice tail poll failed", exc_info=True,
                            extra=logsetup.ev("rules.notice_tail_error"))

    def stop(self):
        self._stop.set()


class RuleChannel:
    """Suricata/Zeek alerts -> rule_alerts.jsonl + aggregator records,
    and the D28 advisory index. bind() is called by the Pipeline."""

    def __init__(self, zeek_notice=None, d28_role="alerting",
                 min_ts=None, tau_att=0.99, tau_norm=0.95,
                 notice_from_start=False, notice_poll_s=1.0):
        if d28_role not in D28_ROLES:
            raise ValueError("d28_role must be one of %s, got %r"
                             % (D28_ROLES, d28_role))
        self.d28_role = d28_role
        self.zeek_notice = Path(zeek_notice) if zeek_notice else None
        self.min_ts = min_ts            # None = accept every alert (replay)
        self.tau_att = float(tau_att)
        self.tau_norm = float(tau_norm)
        self._notice_from_start = notice_from_start
        self._notice_poll_s = notice_poll_s
        self._submit = None
        self._path = None
        self._tail = None
        self._lock = threading.Lock()
        self._adv = OrderedDict()       # key -> deque[(ts, fused)]
        self._sig_msg = {}
        self.counts = {
            "suricata": {"seen": 0, "accepted": 0,
                         "rejected": {"severity": 0, "disabled_sid": 0,
                                      "info_policy": 0, "stale": 0}},
            "zeek": {"seen": 0, "accepted": 0,
                     "rejected": {"note": 0, "stale": 0}},
        }

    # -- wiring --------------------------------------------------------
    def bind(self, submit, out_dir):
        self._submit = submit
        self._path = Path(out_dir) / "rule_alerts.jsonl"

    def start(self):
        if self.zeek_notice is not None:
            self._tail = NoticeTail(self.zeek_notice, self.on_zeek_notice,
                                    poll_s=self._notice_poll_s,
                                    from_start=self._notice_from_start)
            self._tail.start()

    def stop(self):
        if self._tail is not None:
            self._tail.poll_once()      # last complete lines
            self._tail.stop()
            self._tail.join(timeout=5.0)

    # -- ingestion -----------------------------------------------------
    def _stale(self, ts):
        if self.min_ts is None:
            return False
        try:
            return float(ts) < self.min_ts - STALE_SLACK_S
        except (TypeError, ValueError):
            return True

    def on_suricata_alert(self, alert):
        """LiveTeacher on_alert hook (teacher thread)."""
        why = suricata_reject_reason(alert)
        if why is None and self._stale(alert.get("ts")):
            why = "stale"
        self._accept("suricata", why,
                     None if why else suricata_record(alert))

    def on_zeek_notice(self, notice):
        """NoticeTail callback (tail thread)."""
        why = zeek_reject_reason(notice)
        if why is None and self._stale(notice.get("ts")):
            why = "stale"
        self._accept("zeek", why, None if why else zeek_record(notice))

    def _accept(self, engine, why, rec):
        with self._lock:
            c = self.counts[engine]
            c["seen"] += 1
            if why is not None:
                c["rejected"][why] += 1
                return
            c["accepted"] += 1
            sig = rec["reason"].strip().lower()
            if sig in self._sig_msg or len(self._sig_msg) < SIG_MSG_MAX:
                self._sig_msg[sig] = rec["rule"]
            if self._path is not None:
                with open(self._path, "a") as f:
                    f.write(json.dumps(rec) + "\n")
        log.debug("rule alert", extra=logsetup.ev(
            "rules.alert", engine=engine, reason=rec["reason"],
            src_ip=rec["attrs"]["src_ip"], dst_ip=rec["attrs"]["dst_ip"]))
        if self._submit is not None:
            self._submit(rec)

    # -- D28 advisory ----------------------------------------------------
    def observe_decision(self, rec):
        """Index a D28 decision whose fused reaches tau_norm (bounded)."""
        try:
            fused = float(rec.get("fused"))
        except (TypeError, ValueError):
            return
        # decision ts is the flow start as the capture wrote it (a local
        # "YYYY-mm-dd HH:MM:SS" string live/replay, or an epoch) — the
        # aggregator's event-time parser handles both
        ts = parse_ts(rec.get("ts"))
        if ts is None:
            return
        if fused < self.tau_norm:
            return
        a = rec.get("attrs") or {}
        src, dst = str(a.get("src_ip")), str(a.get("dst_ip"))
        with self._lock:
            for k in (_pair(src, dst), "h|" + src, "h|" + dst):
                d = self._adv.get(k)
                if d is None:
                    d = self._adv[k] = deque(maxlen=ADVISORY_PER_KEY)
                else:
                    self._adv.move_to_end(k)
                d.append((ts, fused))
            while len(self._adv) > ADVISORY_MAX_KEYS:
                self._adv.popitem(last=False)

    def enrich(self, incident):
        """Aggregator enrich hook for rule incidents: the rule identity
        and the D28 advisory block. {} for any other incident."""
        sig = str(incident.get("signature") or "")
        if not sig.startswith(("suricata:", "zeek:")):
            return {}
        src, dst = incident.get("src_ip"), incident.get("dst_ip")
        key = _pair(src, dst) if dst not in (None, "*", "None") \
            else "h|" + str(src)
        lo = incident["first_seen"] - ADVISORY_WINDOW_S
        hi = incident["last_seen"] + ADVISORY_WINDOW_S
        with self._lock:
            rule = self._sig_msg.get(sig)
            vals = [f for t, f in self._adv.get(key, ()) if lo <= t <= hi]
        best = max(vals) if vals else None
        priority = ("none" if best is None else
                    "high" if best >= self.tau_att else "medium")
        out = {"d28_advisory": {
            "role": self.d28_role, "priority": priority,
            "max_fused": best, "n_scored": len(vals),
            "lookup": "host" if key.startswith("h|") else "pair"}}
        if rule is not None:
            out["rule"] = rule
        return out

    def summary(self):
        with self._lock:
            out = json.loads(json.dumps(self.counts))
        out["d28_role"] = self.d28_role
        out["zeek_notice"] = (str(self.zeek_notice)
                              if self.zeek_notice else None)
        out["zeek_tail_errors"] = self._tail.errors if self._tail else 0
        out["policy"] = {
            "suricata_max_severity": SURICATA_MAX_SEVERITY,
            "suricata_disabled_sids": sorted(SURICATA_DISABLED_SIDS),
            "zeek_notes": sorted(ZEEK_NOTES)}
        return out


def _pair(a, b):
    a, b = sorted((str(a), str(b)))
    return "p|%s|%s" % (a, b)


def live_min_ts():
    """Live channels drop alerts that predate the run (eve backlog)."""
    return time.time()
