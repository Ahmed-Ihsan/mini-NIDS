"""V1.9 integrity — manifest/parity/boundary verification engine (P1-P8).

Provenance
# origin:   new module (V1.9 product integrity; Phase 1 gates G1-G3,
#           checks P1-P8 of the product verification plan)
# source:   n/a — defined by PRODUCT_MANIFEST.json + PRODUCT_CONTRACTS.md
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    refresh_manifest writes via PRODUCT_MANIFEST.json.tmp +
#           os.replace (2026-09-27) — a crash mid bare write_text could
#           truncate the manifest and then EVERY gate refuses startup.
#           Output bytes unchanged.
# delta:    2026-10-11 (application logging): verify() logs each
#           failing check at WARNING and the verdict as
#           integrity.verdict at DEBUG; the printed report is unchanged.

This module is the VERIFICATION layer. Its pinned expected values (V1.8
record shas, D28 thresholds/weights) are verification constants — they are
NOT runtime detection parameters (the runtime reads them exclusively from
the promoted artifact; see nids/fusion.py).

Usage:  python3 -m nids.integrity [product_root]   (exit 0 = PASS)
"""
import ast
import hashlib
import json
import logging
import os
import sys
from pathlib import Path

from . import logsetup

log = logging.getLogger(__name__)

# Verification constants — pinned by the owner-approved Phase 1 design.
V18_PAYLOAD_SHA = "ea10661acbc6718b6b65cdf6f313caef1bbb5e45e5d1fdc0334ab33e59c9140d"
D28_WEIGHTS = {"lof": 0.35, "gmm_5": 0.25, "gmm_50": 0.20, "gmm_10": 0.20}
D28_TAUS = {"att": 0.99, "norm": 0.95, "ood": 0.05,
            "spec_multimodz": 0.9920124251164855}
FEATURE_COUNT = 59
FORBIDDEN_IMPORT_MODULES = {"update_bridge", "feedback_loop", "zoo_detectors",
                            "teacher_label", "common", "scoring", "d28"}
FORBIDDEN_CALL_NAMES = {"run_update", "cases_from_queue"}
FORBIDDEN_PATH_FRAGMENTS = ("v13-live-inline", "v09-model-zoo",
                            "v20-weighted-fusion", "v12-controlled-update",
                            "v10-score-fusion", "v02-teacher",
                            "v06-feedback-loop")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_manifest(root: Path) -> dict:
    p = root / "PRODUCT_MANIFEST.json"
    if not p.is_file():
        raise SystemExit(f"ERROR: manifest missing: {p}")
    return json.loads(p.read_text())


def check_p1_manifest_self_consistent(root, repo, m, report):
    """Every recorded sha recomputes; structure sane."""
    ok, detail = True, []
    ia = m["immutable_artifacts"]
    for name in ("feature_contract.json",):
        e = ia[name]
        if e.get("sha256") and sha256(root / e["path"]) != e["sha256"]:
            ok = False
            detail.append(f"{name} sha mismatch")
    cs = m["config_schema"]
    if sha256(root / cs["path"]) != cs["sha256"]:
        ok = False
        detail.append("config schema sha mismatch")
    for path, rec in m["runtime_sources"]["files"].items():
        full = repo / path                 # runtime_sources paths are repo-relative
        if not full.is_file() or sha256(full) != rec["sha256"]:
            ok = False
            detail.append(f"runtime source drift: {path}")
    report.append(("P1 manifest self-consistent", ok, "; ".join(detail)))
    return ok


def check_p2_payload_v18_record(root, repo, m, report):
    e = m["immutable_artifacts"]["live_trial.pkl"]
    got = sha256(repo / e["promoted_path"])
    ok = got == e["promoted_sha256"] == e["expected_sha256_research"] == V18_PAYLOAD_SHA
    report.append(("P2 promoted payload == V1.8 record", ok, got[:16] + "…"))
    return ok


def check_p3_fusion_artifact(root, repo, m, report):
    e = m["immutable_artifacts"]["d28_fusion.json"]
    got = sha256(repo / e["promoted_path"])
    # 2026-10-13: a promoted artifact may differ from the research record
    # only through a documented manifest `amendment` (change list item 1
    # disabled the multimodz specialist; weights/thresholds untouched —
    # P3 weights and P4 still pin them).
    sha_ok = got == e["promoted_sha256"] and (
        e["promoted_sha256"] == e["expected_sha256_research"]
        or bool(e.get("amendment")))
    art = json.loads((repo / e["promoted_path"]).read_text())
    w_ok = {k: float(v) for k, v in art["weights"].items()} == D28_WEIGHTS
    spec_ok = (art["specialists"]["multimodz"]["status"]
               in ("pinned", "disabled")
               and art["specialists"]["rrcf_native"]["status"] == "disabled")
    report.append(("P3 fusion artifact sha == record (== research, or amended)",
                   sha_ok, got[:16] + "…"
                   + (" amended" if e.get("amendment") else "")))
    report.append(("P3 weights == pinned D28", w_ok, str(art["weights"])))
    report.append(("P3 specialists: multimodz pinned|disabled / rrcf_native disabled",
                   spec_ok, "multimodz " + art["specialists"]["multimodz"]["status"]))
    return sha_ok and w_ok and spec_ok


def check_p4_thresholds_are_d28(root, repo, m, report):
    art = json.loads((repo / m["immutable_artifacts"]["d28_fusion.json"]
                        ["promoted_path"]).read_text())
    got = {"att": float(art["tau_deployed"]), "norm": float(art["tau_norm"]),
           "ood": float(art["ood_cut"]),
           "spec_multimodz": float(art["specialists"]["multimodz"]["tau"])}
    ok = got == D28_TAUS
    report.append(("P4 thresholds == pinned D28 values (artifact, not code)",
                   ok, str(got)))
    return ok


def check_p5_feature_contract(root, repo, m, report):
    import pickle
    pe = m["immutable_artifacts"]["live_trial.pkl"]
    # P0-3 contract: the payload sha is verified BEFORE unpickling (same
    # pin chain P2 enforces). `verify` is the systemd ExecStartPre gate —
    # pickle.load would execute attacker-controlled __reduce__ code
    # inside the very gate meant to refuse a tampered payload. The bytes
    # are read ONCE: the hashed bytes are exactly the unpickled bytes.
    data = (repo / pe["promoted_path"]).read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if not (got == pe["promoted_sha256"]
            == pe["expected_sha256_research"] == V18_PAYLOAD_SHA):
        detail = "skipped: payload sha unverified"
        report.append(("P5 feature contract: count", False, detail))
        report.append(("P5 feature contract: ordering == payload",
                       False, detail))
        report.append(("P5 feature contract: ordering sha recomputes",
                       False, detail))
        report.append(("P5 scaler dimensions == feature count",
                       False, detail))
        return False
    e = m["immutable_artifacts"]["feature_contract.json"]
    fc = json.loads((root / e["path"]).read_text())
    payload = pickle.loads(data)
    feats = list(payload["features"])
    recomputed = hashlib.sha256(
        ("\n".join(feats) + "\n").encode("utf-8")).hexdigest()
    count_ok = fc["feature_count"] == FEATURE_COUNT == len(feats)
    order_ok = feats == list(fc["features"])
    sha_ok = recomputed == fc["ordering_sha256"]
    scaler_ok = (len(payload["scaler"]["min"]) == len(payload["scaler"]["span"])
                 == len(feats))
    report.append(("P5 feature contract: count", count_ok, str(fc["feature_count"])))
    report.append(("P5 feature contract: ordering == payload", order_ok, ""))
    report.append(("P5 feature contract: ordering sha recomputes", sha_ok, ""))
    report.append(("P5 scaler dimensions == feature count", scaler_ok, ""))
    return all((count_ok, order_ok, sha_ok, scaler_ok))


def check_p6_runtime_sources_complete(root, repo, m, report):
    declared = set(m["runtime_sources"]["files"].keys())
    on_disk = {f"product/v1.9/nids/{p.name}" for p in
               (root / "nids").glob("*.py") if p.name != "__init__.py"}
    missing = on_disk - declared
    extra = declared - on_disk
    ok = not missing and not extra
    report.append(("P6 runtime sources: manifest covers every nids module",
                   ok, f"missing={sorted(missing)} extra={sorted(extra)}"))
    return ok


def _imports_of(py_file):
    tree = ast.parse(Path(py_file).read_text())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                mods.add(node.module)
        elif isinstance(node, ast.Assign):
            # sys.path insertions pointing into research dirs
            src = ast.unparse(node)
            if "sys.path" in src and any(f in src for f in FORBIDDEN_PATH_FRAGMENTS):
                mods.add("__research_path__")
        elif isinstance(node, (ast.Call,)) and hasattr(node, "func"):
            src = ast.unparse(node)
            if "sys.path" in src and any(f in src for f in FORBIDDEN_PATH_FRAGMENTS):
                mods.add("__research_path__")
    return mods


def _calls_of(py_file):
    tree = ast.parse(Path(py_file).read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                names.add(f.id)
            elif isinstance(f, ast.Attribute):
                names.add(f.attr)
    return names


def check_p7_no_legacy_imports(root, repo, m, report):
    bad = []
    for path, rec in m["runtime_sources"]["files"].items():
        full = repo / path
        mods = _imports_of(full)
        hit = mods & FORBIDDEN_IMPORT_MODULES
        if hit or "__research_path__" in mods:
            bad.append(f"{path}: {sorted(hit) or ['__research_path__']}")
    report.append(("P7 no legacy/research imports in nids/ (AST)", not bad,
                   "; ".join(bad)))
    return not bad


def check_p8_no_update_path(root, repo, m, report):
    bad = []
    for path in m["runtime_sources"]["files"]:
        full = repo / path
        calls = _calls_of(full)
        hit = calls & FORBIDDEN_CALL_NAMES
        if hit:
            bad.append(f"{path}: {sorted(hit)}")
    report.append(("P8 no update/promotion execution calls (AST)", not bad,
                   "; ".join(bad)))
    return not bad


def check_p9_dependencies(root, repo, m, report):
    """P13 in the verification plan: dependency lock present + installed
    versions == pins."""
    lock = m.get("dependency_lock_hash")
    req = root / "requirements.txt"
    if not req.is_file() or not lock:
        report.append(("P13 dependency lock present", False, "missing"))
        return False
    lock_ok = sha256(req) == lock
    installed_ok, detail = True, []
    for line in req.read_text().splitlines():
        line = line.split("#")[0].strip()
        if not line or "==" not in line:
            continue
        name, _, pin = line.partition("==")
        try:
            from importlib.metadata import version
            got = version(name.strip())
            if got != pin.strip():
                installed_ok = False
                detail.append(f"{name} {got} != {pin}")
        except Exception:
            installed_ok = False
            detail.append(f"{name} not installed")
    report.append(("P13 dependency lock hash matches requirements.txt",
                   lock_ok, ""))
    report.append(("P13 installed versions == pins", installed_ok,
                   "; ".join(detail)))
    return lock_ok and installed_ok


def refresh_manifest(root=None):
    """Deliberate, LOUD re-pinning of runtime source SHAs (spec
    2026-09-19-aggregation-evaluation-design.md §8). Guardrails:
    existing runtime_sources.files[*] entries ONLY — no entries are
    created, deleted or renamed; immutable_artifacts, config_schema and
    dependency_lock_hash are structurally never written. Missing
    sources are reported as errors and left untouched.
    Returns (changes, errors); each change is (path, old_sha, new_sha)."""
    root = Path(root) if root else Path(__file__).resolve().parent.parent
    repo = root.parent.parent
    m = _load_manifest(root)
    files = m["runtime_sources"]["files"]
    changes, errors = [], []
    for path, rec in files.items():
        full = repo / path
        if not full.is_file():
            errors.append(f"missing runtime source (left untouched): {path}")
            continue
        new = sha256(full)
        old = rec.get("sha256")
        if new != old:
            rec["sha256"] = new
            changes.append((path, old, new))
    if changes:
        # Atomic replace: bytes land in a .tmp sibling first, then
        # os.replace flips them in. A crash mid bare write_text could
        # truncate the manifest — every gate then refuses startup.
        tmp = root / "PRODUCT_MANIFEST.json.tmp"
        tmp.write_text(json.dumps(m, indent=2) + "\n")
        os.replace(tmp, root / "PRODUCT_MANIFEST.json")
    for path, old, new in changes:
        print(f"  {path}: {str(old)[:16]}... -> {new[:16]}...")
    for e in errors:
        print(f"  ERROR {e}")
    print(f"refresh-manifest: {len(changes)} updated, {len(errors)} errors")
    return changes, errors


def verify(root=None):
    root = Path(root) if root else Path(__file__).resolve().parent.parent
    repo = root.parent.parent            # repo root (manifest paths are repo-relative)
    m = _load_manifest(root)
    report = []
    checks = (check_p1_manifest_self_consistent, check_p2_payload_v18_record,
              check_p3_fusion_artifact, check_p4_thresholds_are_d28,
              check_p5_feature_contract, check_p6_runtime_sources_complete,
              check_p7_no_legacy_imports, check_p8_no_update_path,
              check_p9_dependencies)
    for c in checks:
        try:
            c(root, repo, m, report)
        except Exception as e:   # a crashing check is a failing check
            report.append((f"{c.__name__} crashed", False, repr(e)))
    print("=== V1.9 product integrity verification ===")
    for name, ok, detail in report:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f" ({detail})" if detail else ""))
    verdict = "PASS" if all(ok for _, ok, _ in report) else "FAIL"
    print(f"INTEGRITY: {verdict} ({len(report)} checks)")
    for name, ok, detail in report:
        if not ok:
            log.warning("integrity check failed", extra=logsetup.ev(
                "integrity.check_failed", check=name, detail=detail))
    log.debug("integrity verdict", extra=logsetup.ev(
        "integrity.verdict", verdict=verdict, checks=len(report)))
    return {"verdict": verdict, "checks": [
        {"check": n, "pass": ok, "detail": d} for n, ok, d in report]}


if __name__ == "__main__":
    result = verify(sys.argv[1] if len(sys.argv) > 1 else None)
    sys.exit(0 if result["verdict"] == "PASS" else 1)
