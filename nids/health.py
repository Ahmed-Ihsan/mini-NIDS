"""V1.9 health — doctor/status reporting (CONTRACTS §2 schema).

Provenance
# origin:   new module (V1.9 product health; Phase 1 gates P16, G-schema §2)
# source:   n/a — defined by PRODUCT_CONTRACTS.md §2 + PRODUCT_MANIFEST.json
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    n/a (no research equivalent; v13 embedded health signals in the
#           pipeline report — the product exposes a standalone contract)

Health is a REPORT only. Validated performance budgets appear strictly as
recorded evidence from PRODUCT_MANIFEST.evidence — never as runtime
configuration, never as automatic limits.
"""
import json
import time
from pathlib import Path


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
    ev = report.get("evidence", {})
    if ev:
        lines.append("evidence (recorded results only — not runtime limits):")
        for k, v in ev.items():
            if isinstance(v, dict) and v.get("status"):
                lines.append(f"  {k}: {v['status']}")
    return "\n".join(lines)
