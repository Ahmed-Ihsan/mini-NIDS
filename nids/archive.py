"""V1.10 archive — gzip the JSONL evidence of finished, old runs.

Provenance
# origin:   new — V1.10 operational tooling
# source:   n/a
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module (2026-09-28, spec A4). P0-1 forbids deleting
#           evidence, so disk retention is ARCHIVE, not deletion:
#           candidates are immediate run-<id> child directories of the
#           runs root; a run is touched only when it is FINISHED
#           (live_report.json present — its presence means the run
#           ended cleanly) and NOT the latest.json target (the active
#           run is never touched) and older than --older-than-days
#           (age = now - mtime of live_report.json). Per evidence file
#           (decisions.jsonl, engine_decisions.jsonl, incidents.jsonl,
#           correlation.jsonl, loop_events.jsonl, triage.jsonl,
#           gate.jsonl — nothing else): stream to
#           <name>.gz.tmp (gzip header mtime=0 for reproducibility)
#           while sha256-ing the plain bytes, fsync, then re-read the
#           .tmp streaming and sha256 the DECOMPRESSED bytes; the plain
#           file is removed ONLY after both digests match (byte-for-
#           byte round trip), via os.replace + unlink. Any mismatch or
#           error keeps the plain file and is recorded per file — one
#           bad file never aborts the run nor the command. Idempotent:
#           a .gz without its plain file counts as already archived;
#           BOTH present (interrupted earlier run) completes only after
#           the existing .gz re-verifies. --dry-run writes and removes
#           nothing. Streaming with 1 MiB chunks: constant memory,
#           never a whole decisions.jsonl in RAM. Never touches
#           live_report*.json, engine_report.json, engine_state.json,
#           pcaps, files directly in the runs root, or anything deeper
#           than the immediate run-<id> children. Consumers that read
#           plain .jsonl (status, engine, evaluate) need archived runs
#           gunzip-ed first. Spec:
#           docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md §4 A4.
# delta:    2026-10-04 (D2/Task 2.1): feedback_queue.jsonl removed from
#           ARCHIVE_FILES — the runtime no longer produces it
#           (nids/runtime.py delta 18).
# delta:    2026-10-06 (D37/D38): gate.jsonl added to ARCHIVE_FILES —
#           the incident gate's evidence file (nids/gate.py, nids/
#           runtime.py delta 20).
# delta:    2026-10-11 (application logging): a file whose archiving
#           fails logs archive.skip at WARNING with the traceback (it
#           was already reported in report["errors"]); a failed .gz.tmp
#           cleanup logs at DEBUG instead of passing silently.
"""
import gzip
import hashlib
import json
import logging
import os
import time
from pathlib import Path

from . import logsetup

log = logging.getLogger(__name__)

CHUNK = 1 << 20    # 1 MiB streaming chunks — constant memory

# The complete set of evidence files this command may archive. Anything
# not listed here (reports, state, pcaps, ...) is never touched.
ARCHIVE_FILES = (
    "decisions.jsonl",
    "engine_decisions.jsonl",
    "incidents.jsonl",
    "correlation.jsonl",
    "loop_events.jsonl",
    "triage.jsonl",
    "gate.jsonl",
)

_DAY_S = 86400.0


def _sha_plain(path):
    """sha256 of a file, streamed (no full read into memory)."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _gzip_with_sha(src, dst):
    """Stream src -> gzipped dst (header mtime=0), sha256-ing the plain
    bytes on the way through; fsync dst before returning the digest."""
    h = hashlib.sha256()
    with open(src, "rb") as fin, open(dst, "wb") as raw:
        # filename="" keeps the FNAME field out of the header: together
        # with mtime=0 identical content yields identical .gz bytes
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                           mtime=0) as gz:
            for chunk in iter(lambda: fin.read(CHUNK), b""):
                h.update(chunk)
                gz.write(chunk)
        raw.flush()
        os.fsync(raw.fileno())
    return h.hexdigest()


def _sha_gunzip(path):
    """sha256 of the DECOMPRESSED bytes of a gzip file, streamed.
    Verification step — patched in tests to simulate a mismatch."""
    h = hashlib.sha256()
    with open(path, "rb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="rb") as gz:
            for chunk in iter(lambda: gz.read(CHUNK), b""):
                h.update(chunk)
    return h.hexdigest()


def _active_run_target(runs_root):
    """Resolved Path of the latest.json target run, or None when the
    pointer is absent/unreadable (then NO run is active)."""
    try:
        ptr = json.loads((Path(runs_root) / "latest.json").read_text())
        return Path(ptr["run_dir"]).resolve()
    except (OSError, ValueError, KeyError, TypeError):
        return None


def archive_runs(runs_root, older_than_days, dry_run=False, now=None):
    """Archive the JSONL evidence of finished, old runs (spec A4).

    Returns a dict report: per-run skips with reasons, per-file
    archives (bytes_before/bytes_after/sha256) and per-file errors;
    one file's failure never aborts the command.
    """
    root = Path(runs_root)
    now = time.time() if now is None else float(now)
    active = _active_run_target(root)
    report = {
        "runs_root": str(root),
        "older_than_days": float(older_than_days),
        "dry_run": bool(dry_run),
        "archived": [],
        "skipped": [],
        "errors": [],
        "bytes_before": 0,
        "bytes_after": 0,
    }
    if not root.is_dir():
        return report

    for child in sorted(root.iterdir()):
        # Candidates: immediate child directories named run-* ONLY —
        # never recurse deeper, never touch loose files in the root
        # (legacy pre-P0-1 layouts stay as they are).
        if not child.is_dir() or not child.name.startswith("run-"):
            continue
        if active is not None and child.resolve() == active:
            report["skipped"].append(
                {"run": child.name,
                 "reason": "active run (latest.json target)"})
            continue
        if not (child / "live_report.json").is_file():
            report["skipped"].append(
                {"run": child.name,
                 "reason": "unfinished run (no live_report.json)"})
            continue
        age_days = (now - (child / "live_report.json").stat().st_mtime) / _DAY_S
        if age_days < float(older_than_days):
            report["skipped"].append(
                {"run": child.name,
                 "reason": "too young (%.2f d < %.2f d)"
                           % (age_days, float(older_than_days))})
            continue

        for name in ARCHIVE_FILES:
            _archive_file(child, name, dry_run, report)
    return report


def _archive_file(run_dir, name, dry_run, report):
    """Archive one evidence file of one run (or record why not).
    Raises nothing: every failure lands in report["errors"]."""
    run = run_dir.name
    plain = run_dir / name
    gz = run_dir / (name + ".gz")
    tmp = run_dir / (name + ".gz.tmp")
    try:
        if not plain.is_file():
            if gz.is_file():        # plain gone, .gz verified earlier
                report["skipped"].append(
                    {"run": run, "reason": "already archived: %s" % name})
            return
        if gz.is_file():
            # BOTH present: an earlier run was interrupted between
            # os.replace and unlink. Complete it only if the existing
            # .gz round-trip-verifies; otherwise touch nothing.
            verified_sha = _sha_gunzip(gz)
            if verified_sha == _sha_plain(plain):
                before = plain.stat().st_size
                after = gz.stat().st_size
                if not dry_run:
                    plain.unlink()
                report["archived"].append(
                    {"run": run, "file": name, "bytes_before": before,
                     "bytes_after": after, "sha256": verified_sha})
                report["bytes_before"] += before
                report["bytes_after"] += after
            else:
                report["errors"].append(
                    {"run": run, "file": name,
                     "error": "existing .gz does not verify against the "
                              "plain file — nothing touched"})
            return

        st0 = plain.stat()
        before = st0.st_size
        if dry_run:
            report["archived"].append(
                {"run": run, "file": name, "bytes_before": before,
                 "bytes_after": None, "sha256": None})
            report["bytes_before"] += before
            return

        plain_sha = _gzip_with_sha(plain, tmp)
        if _sha_gunzip(tmp) != plain_sha:
            tmp.unlink(missing_ok=True)
            report["errors"].append(
                {"run": run, "file": name,
                 "error": "gzip round-trip sha256 mismatch — plain file "
                          "kept, .gz.tmp removed"})
            return
        # A sidecar may still append to a finished run (engine --follow
        # keeps tailing it): bytes written after the gzip pass would be
        # lost by the unlink below — keep the plain file, drop the tmp.
        st1 = plain.stat()
        if (st1.st_size, st1.st_mtime_ns) != (st0.st_size, st0.st_mtime_ns):
            tmp.unlink(missing_ok=True)
            report["errors"].append(
                {"run": run, "file": name,
                 "error": "file changed while archiving (still being "
                          "written?) — plain file kept, .gz.tmp removed"})
            return
        os.replace(tmp, gz)
        after = gz.stat().st_size
        plain.unlink()
        report["archived"].append(
            {"run": run, "file": name, "bytes_before": before,
             "bytes_after": after, "sha256": plain_sha})
        report["bytes_before"] += before
        report["bytes_after"] += after
    except Exception as exc:                       # noqa: BLE001
        log.warning("archive failed, plain file kept", exc_info=True,
                    extra=logsetup.ev("archive.skip", path=str(plain)))
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            log.debug("tmp cleanup failed", exc_info=True)
        report["errors"].append({"run": run, "file": name,
                                 "error": "%s: %s" % (type(exc).__name__,
                                                      exc)})
