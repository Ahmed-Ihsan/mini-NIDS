"""V1.9 alerts — Suricata eve.json tail + alert/flow correlation (D20).

Provenance
# origin:   v13-live-inline/scripts/teacher.py (_correlate, LiveTeacher)
#           v02-teacher/scripts/teacher_label.py (canon, verdict, load_suricata)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    (1) ReplayTeacher and ALL Snort machinery (load_snort, SNORT_BIN,
#               LD_LIBRARY_PATH handling) EXCLUDED — replay teacher is
#               research-only per the V1.9 boundary; the product correlates
#               Suricata eve.json only;
#            (2) degraded mode carried verbatim (every flow escalated, never
#               silently normal — D20);
#            (3) the teacher remains metadata/correlation support — it is
#               never a detector input (PRODUCT_CONTRACTS.md §3);
#            (4) tail hardening (defect round): the eve tail consumes only
#               complete lines (a partial write is never parsed early nor
#               skipped forever), pos never advances to a stale stat()
#               size (no duplicate re-read), truncation/rotation restarts
#               at 0 (ingestion never stalls permanently) and a malformed
#               record is isolated instead of killing the daemon thread
#               (load_suricata gets the same per-record robustness);
#            (5) application logging (2026-10-11): teacher.eve_opened and
#               teacher.eve_rotated at DEBUG; the degraded warning itself
#               is logged by the runtime (teacher.degraded). Correlation,
#               tail position logic and degraded mode are unchanged.
#            (6) rule channel (2026-10-13, change list items 2-4): an
#               optional on_alert callback receives every parsed alert
#               dict as it is tailed (nids.rules.RuleChannel filters it
#               into incidents). None (default) changes nothing; a
#               failing callback is logged and never stops the tail.
"""
import json
import logging
import threading
from datetime import datetime
from pathlib import Path

from . import logsetup

log = logging.getLogger(__name__)

PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1}
UNCLASSIFIED = {"", "none", "unknown"}  # D14: not a competing class


def canon(src_ip, src_port, dst_ip, dst_port, proto):
    """Bidirectional canonical 5-tuple key (D1); protocol normalized to number.
    Verbatim from v02 teacher_label.py."""
    p = str(proto).lower()
    p = str(PROTO_NUM.get(p, p))
    a, b = sorted([(str(src_ip), int(src_port or 0)),
                   (str(dst_ip), int(dst_port or 0))])
    return (a[0], a[1], b[0], b[1], p)


def load_suricata(path):
    """v02 teacher_label.py loader (Snort loader not carried), hardened:
    one malformed record (missing key, bad timestamp, undecodable bytes)
    is skipped — never fatal to the batch; alert dict shape unchanged."""
    alerts = []
    p = Path(path)
    if not p.exists():
        return alerts
    for raw in p.read_bytes().split(b"\n"):
        line = raw.decode("utf-8", "replace")
        if '"event_type"' not in line or "alert" not in line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("event_type") != "alert":
            continue
        try:
            al = rec["alert"]
            alerts.append({
                "engine": "suricata",
                "ts": datetime.fromisoformat(rec["timestamp"]).timestamp(),
                "src_ip": rec["src_ip"], "src_port": rec.get("src_port") or 0,
                "dst_ip": rec["dest_ip"], "dst_port": rec.get("dest_port") or 0,
                "proto": rec.get("proto", ""),
                "sid": al.get("signature_id"), "msg": al.get("signature", ""),
                "cls": (al.get("category") or "unknown").strip().lower(),
                "sev": int(al.get("severity", 3)),
            })
        except (KeyError, ValueError, TypeError, AttributeError):
            continue            # one bad record never kills the loader
    return alerts


def verdict(hits):
    """D2/D3 (+D14): union policy + evidence-weighted confidence. Verbatim
    from v02 teacher_label.py."""
    if not hits:
        return "normal", 0.60, False
    engines = {h["engine"] for h in hits}
    per_engine = {}
    for h in hits:
        if h["cls"] not in UNCLASSIFIED:
            per_engine.setdefault(h["engine"], set()).add(h["cls"])
    concrete = [s for s in per_engine.values() if s]
    conflict = len(engines) == 2 and len(concrete) == 2 \
        and not (concrete[0] & concrete[1])
    if len(engines) == 2:
        conf = 0.75 if conflict else 0.90
    else:
        conf = 0.65
    if len(hits) >= 3 and not conflict:
        conf = min(0.95, conf + 0.05)
    return "attack", conf, conflict


def _correlate(alerts):
    """Bucket alerts by canonical 5-tuple; verdict per bucket. Verbatim from
    v13 teacher.py."""
    by_canon = {}
    for a in alerts:
        by_canon.setdefault(
            canon(a["src_ip"], a["src_port"], a["dst_ip"], a["dst_port"],
                  a["proto"]), []).append(a)
    out = {}
    for key5, hits in by_canon.items():
        label, conf, conflict = verdict(hits)
        out["|".join(str(x) for x in key5)] = {
            "teacher_label": label, "confidence": conf, "conflict": conflict}
    return out


class LiveTeacher:
    """Suricata-only eve.json tail (D20); degraded when unavailable.
    Verbatim from v13 teacher.py (eve_path now injected)."""

    def __init__(self, eve_path):
        self.eve = Path(eve_path)
        self.degraded = False
        self.warning = None
        self.alerts = []
        self.on_alert = None        # rule channel hook (delta 6)
        self._pos = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        try:
            with open(self.eve, "r") as probe:
                probe.readline()
        except OSError as e:
            self.degraded = True
            self.warning = (f"Suricata eve.json unavailable ({e}); degraded "
                            "mode: every flow escalated, never silently "
                            "normal (D20)")
        else:
            log.debug("eve opened", extra=logsetup.ev(
                "teacher.eve_opened", path=str(self.eve)))

    def start(self):
        self._thread.start()

    def _parse(self, line):
        if '"event_type"' not in line or "alert" not in line:
            return None
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return None
        if rec.get("event_type") != "alert":
            return None
        al = rec["alert"]
        return {
            "engine": "suricata",
            "ts": datetime.fromisoformat(rec["timestamp"]).timestamp(),
            "src_ip": rec["src_ip"], "src_port": rec.get("src_port") or 0,
            "dst_ip": rec["dest_ip"], "dst_port": rec.get("dest_port") or 0,
            "proto": rec.get("proto", ""),
            "sid": al.get("signature_id"), "msg": al.get("signature", ""),
            "cls": (al.get("category") or "unknown").strip().lower(),
            "sev": int(al.get("severity", 3)),
        }

    def _poll_once(self, pos):
        """One deterministic tail step: consume every COMPLETE line past
        pos and return the advanced position. Hardening (delta (4)):
        - pos advances only through the last b"\\n" actually read, never
          to a pre-read stat() size — bytes appended between stat and
          read are ingested exactly once, not now AND again next poll;
        - a partially written line waits for its b"\\n" (parsing it
          early would fail JSON and lose the record forever);
        - truncation/rotation (size < pos) restarts at 0 instead of
          stalling ingestion permanently;
        - a malformed record is skipped — never fatal to the thread."""
        try:
            size = self.eve.stat().st_size
        except OSError:
            return pos
        if size < pos:                  # truncated/rotated log
            log.debug("eve truncated or rotated", extra=logsetup.ev(
                "teacher.eve_rotated", path=str(self.eve), size=size,
                pos=pos))
            pos = 0
        if size <= pos:                 # nothing new to read
            return pos
        try:
            with open(self.eve, "rb") as f:
                f.seek(pos)
                chunk = f.read()
        except OSError:
            return pos
        cut = chunk.rfind(b"\n")
        if cut < 0:                     # no complete line yet
            return pos
        for raw in chunk[:cut].split(b"\n"):
            try:
                a = self._parse(raw.decode("utf-8", "replace"))
            except (KeyError, ValueError, TypeError, AttributeError):
                continue                # one bad record never kills
            if a:                       # the metadata tail
                self.alerts.append(a)
                if self.on_alert is not None:
                    try:
                        self.on_alert(a)
                    except Exception:
                        log.warning("on_alert failed", exc_info=True,
                                    extra=logsetup.ev(
                                        "teacher.on_alert_failed"))
        return pos + cut + 1

    def _run(self):
        while not self._stop.wait(1.0):
            self._pos = self._poll_once(self._pos)

    def drain(self):
        """One last poll after stop() (delta 6): a replay can end before
        the tail's first 1 s tick. Call only once the thread is joined."""
        self._pos = self._poll_once(self._pos)

    def correlate(self, flows):
        if self.degraded:
            return {}
        return _correlate(self.alerts)

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=5)
