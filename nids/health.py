"""V1.9 health — doctor/status reporting (CONTRACTS §2 schema).

Provenance
# origin:   new module (V1.9 product health; Phase 1 gates P16, G-schema §2)
# source:   n/a — defined by PRODUCT_CONTRACTS.md §2 + PRODUCT_MANIFEST.json
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    n/a (no research equivalent; v13 embedded health signals in the
#           pipeline report — the product exposes a standalone contract);
#           V1.10 (2026-10-06): optional teacher/interface consistency
#           item — when --out AND --eve are both given and the active
#           run carries an iface_selected loop event, the LAST ~2,000
#           eve.json records (seek from the end, bounded memory) are
#           counted per in_iface: PASS when the dominant interface
#           equals the run's capture iface AND the newest eve event is
#           younger than EVE_STALE_S (120 s), WARN otherwise (the
#           observed interfaces and the age are reported). Report-only:
#           no existing item, the degraded_reasons and
#           runtime_readiness are unchanged; a run without the event
#           (pre-V1.10) or an unreadable eve adds NO item;
#           2026-10-11 (application logging): health_report logs the
#           resulting state as health.report at DEBUG, or at WARNING
#           with the degraded reasons when the state is not healthy.
#           The returned report and doctor output are unchanged.

Health is a REPORT only. Validated performance budgets appear strictly as
recorded evidence from PRODUCT_MANIFEST.evidence — never as runtime
configuration, never as automatic limits.
"""
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from . import logsetup

log = logging.getLogger(__name__)

# V1.10 teacher/interface consistency item: bounded eve tail + staleness.
EVE_TAIL_LINES = 2000       # last ~2,000 records decide the dominant iface
EVE_TAIL_BYTES = 4 << 20    # never read more than 4 MiB from the end
                            # (~2,000 realistic eve records fit; the line
                            # cap above is the real limit)
EVE_STALE_S = 120.0         # newest eve event must be younger than this


def _last_decision_age(decisions_path):
    p = Path(decisions_path)
    if not p.is_file():
        return None, "no decisions yet"
    try:
        with open(p, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 65536))
            lines = [l for l in fh.read().decode("utf-8", "replace").splitlines()
                     if l.strip()]
        rec = json.loads(lines[-1])
        if rec.get("type") != "decision":
            return None, "last event is not a decision"
        age = time.time() - float(rec["decision_wall_ts"])
        return round(age, 3), None
    except (ValueError, KeyError, IndexError, OSError) as e:
        return None, f"unreadable decisions log: {e}"


def _eve_ts_epoch(ts):
    """V1.10: a Suricata eve timestamp ("2026-10-06T12:34:56.789+0000")
    -> epoch seconds; None when absent/unparsable. Naive values are
    read as UTC."""
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _eve_iface_tail(eve_path, max_lines=EVE_TAIL_LINES):
    """V1.10: the LAST ~max_lines eve.json records WITHOUT reading the
    whole file (seek from the end, bounded by EVE_TAIL_BYTES) ->
    ({in_iface: count, ...}, newest-event epoch or None). Unreadable
    files and unparsable lines are skipped, never fatal."""
    counts = {}
    newest = None
    try:
        with open(eve_path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - EVE_TAIL_BYTES))
            tail = fh.read().decode("utf-8", "replace")
    except OSError:
        return counts, newest
    lines = [l for l in tail.splitlines() if l.strip()][-max_lines:]
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        iface = rec.get("in_iface")
        if iface:
            counts[str(iface)] = counts.get(str(iface), 0) + 1
        epoch = _eve_ts_epoch(rec.get("timestamp"))
        if epoch is not None and (newest is None or epoch > newest):
            newest = epoch
    return counts, newest


def _run_capture_iface(run_dir):
    """V1.10: the active run's capture interface from its
    iface_selected loop event (last one wins); None when the run
    predates the event or the log is unreadable — the doctor item is
    then simply NOT APPLICABLE (old runs keep today's output)."""
    p = Path(run_dir) / "loop_events.jsonl"
    if not p.is_file():
        return None
    iface = None
    try:
        with open(p, "r", errors="replace") as fh:
            for line in fh:
                if '"iface_selected"' not in line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) \
                        and rec.get("type") == "iface_selected":
                    iface = rec.get("iface")
    except OSError:
        return None
    return iface


def _teacher_iface_consistency(run_dir, eve_path):
    """V1.10: is the teacher (Suricata) watching the SAME interface the
    NIDS captures? Applicable only when the run declares its capture
    interface (iface_selected loop event) and eve.json is readable:
    PASS when the dominant in_iface of the eve tail equals the run's
    iface AND the newest eve event is younger than EVE_STALE_S; WARN
    otherwise (observed interfaces + age in the item). Returns the
    item dict or None when not applicable. Never raises."""
    try:
        run_iface = _run_capture_iface(run_dir)
        if not run_iface:
            return None
        if not Path(eve_path).is_file():
            return None
        counts, newest = _eve_iface_tail(eve_path)
        age = (time.time() - newest) if newest is not None else None
        dominant = (max(sorted(counts), key=lambda k: counts[k])
                    if counts else None)
        ok = (dominant == run_iface
              and age is not None and age < EVE_STALE_S)
        item = {
            "verdict": "PASS" if ok else "WARN",
            "run_iface": run_iface,
            "dominant_iface": dominant,
            "eve_interfaces": counts,
            "eve_age_s": round(age, 1) if age is not None else None,
        }
        if ok:
            return item
        reasons = []
        if dominant != run_iface:
            reasons.append("dominant in_iface %s != run iface %s"
                           % (dominant, run_iface))
        if age is None:
            reasons.append("no parsable eve timestamp")
        elif age >= EVE_STALE_S:
            reasons.append("newest eve event %.0fs old" % age)
        item["reason"] = "; ".join(reasons)
        return item
    except Exception:
        return None


def health_report(product_root=None, out_dir=None, eve_path=None) -> dict:
    """Build the §2 health contract report. Never raises: failures become
    the report (state=failed)."""
    root = Path(product_root) if product_root else \
        Path(__file__).resolve().parent.parent
    report = {
        "state": "failed",
        "artifact_integrity": "unverified",
        "feature_contract_state": "unverified",
        "last_decision_age_s": None,
        "degraded_reasons": [],
        "runtime_readiness": "not_ready",
        "evidence": {},
    }
    try:
        manifest = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
        report["evidence"] = manifest.get("evidence", {})
    except (OSError, json.JSONDecodeError) as e:
        report["degraded_reasons"].append(f"manifest unreadable: {e}")
        return report

    from .integrity import verify
    try:
        res = verify(root)
    except SystemExit as e:
        report["degraded_reasons"].append(f"integrity engine aborted: {e}")
        return report
    checks = {c["check"]: c["pass"] for c in res["checks"]}
    artifact_ok = (checks.get("P2 promoted payload == V1.8 record", False)
                   and checks.get("P3 fusion artifact sha == research == record", False))
    report["artifact_integrity"] = "verified" if artifact_ok else "mismatch"
    fc_ok = (checks.get("P5 feature contract: ordering == payload", False)
             and checks.get("P5 feature contract: ordering sha recomputes", False))
    report["feature_contract_state"] = "matched" if fc_ok else "FEATURE_CONTRACT_MISMATCH"
    if res["verdict"] != "PASS":
        for c in res["checks"]:
            if not c["pass"]:
                report["degraded_reasons"].append(f"integrity: {c['check']}")

    if out_dir is not None:
        # P0-1: out may be a runs root — resolve through latest.json
        from .runtime import resolve_run_dir
        run_dir, _ = resolve_run_dir(Path(out_dir))
        age, note = _last_decision_age(Path(run_dir) / "decisions.jsonl")
        report["last_decision_age_s"] = age
        if note and "no decisions" not in note:
            report["degraded_reasons"].append(note)
        if eve_path is not None:
            # V1.10: teacher/interface consistency — applicable only
            # when the active run declares its capture interface and
            # eve.json exists; anything else adds NO item (existing
            # doctor output stays byte-identical)
            item = _teacher_iface_consistency(run_dir, eve_path)
            if item is not None:
                report["teacher_iface_consistency"] = item

    if eve_path is not None:
        try:
            with open(eve_path, "r") as probe:
                probe.readline()
        except OSError as e:
            report["degraded_reasons"].append(
                f"teacher eve.json unavailable ({e}); degraded mode: every "
                "flow escalated, never silently normal (D20)")

    report["runtime_readiness"] = ("ready" if
                                   report["artifact_integrity"] == "verified"
                                   and report["feature_contract_state"] == "matched"
                                   else "not_ready")
    report["state"] = ("failed" if report["runtime_readiness"] == "not_ready"
                       else "degraded" if report["degraded_reasons"]
                       else "healthy")
    level = logging.DEBUG if report["state"] == "healthy" else logging.WARNING
    log.log(level, "health %s", report["state"], extra=logsetup.ev(
        "health.report", state=report["state"],
        readiness=report["runtime_readiness"],
        degraded_reasons=report["degraded_reasons"]))
    return report


def format_health(report: dict) -> str:
    lines = [
        f"state:               {report['state']}",
        f"artifact_integrity:  {report['artifact_integrity']}",
        f"feature_contract:    {report['feature_contract_state']}",
        f"last_decision_age_s: {report['last_decision_age_s']}",
        f"runtime_readiness:   {report['runtime_readiness']}",
    ]
    for r in report["degraded_reasons"]:
        lines.append(f"degraded:            {r}")
    tici = report.get("teacher_iface_consistency")
    if tici:
        age = ("%.1f" % tici["eve_age_s"]
               if tici["eve_age_s"] is not None else "unknown")
        lines.append(
            "teacher_iface:       %s (run iface %s, eve dominant %s, "
            "newest event %ss old)"
            % (tici["verdict"], tici["run_iface"],
               tici["dominant_iface"], age))
        if tici.get("reason"):
            lines.append("  teacher_iface: %s" % tici["reason"])
    ev = report.get("evidence", {})
    if ev:
        lines.append("evidence (recorded results only — not runtime limits):")
        for k, v in ev.items():
            if isinstance(v, dict) and v.get("status"):
                lines.append(f"  {k}: {v['status']}")
    return "\n".join(lines)
