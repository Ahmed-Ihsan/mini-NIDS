"""A4 archive command tests (spec 2026-09-28 §4 A4, plan Task 0.5).

Retention without deletion: finished, old run-<id> dirs get their JSONL
evidence gzipped (reproducible header, mtime=0) and each plain file is
removed ONLY after the archive's decompressed stream re-verifies
byte-for-byte. Active (latest.json target), unfinished and too-young
runs — and anything outside immediate run-* children — are never
touched. --dry-run writes nothing.

Temp dirs only: the command is never run against the real out/ tree.
"""
import contextlib
import gzip
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids import archive as archive_mod        # noqa: E402
from nids.archive import ARCHIVE_FILES, archive_runs  # noqa: E402

DAY = 86400.0


def _mk_run(runs_root, name, files=None, finished=True,
            age_days=None, now=None):
    """One run-<id> dir with live_report.json (finished) and evidence
    files; mtimes of finished runs are backdated to now - age_days."""
    run = Path(runs_root) / name
    run.mkdir(parents=True)
    if finished:
        lp = run / "live_report.json"
        lp.write_text('{"final": true}\n')
        if age_days is not None and now is not None:
            t = now - age_days * DAY
            os.utime(lp, (t, t))
    for fname, blob in (files or {}).items():
        (run / fname).write_bytes(blob)
    return run


def _evidence(tag):
    """Distinct, recognizable bytes per evidence file name."""
    return {n: ("%s/%s\n%s/%s-2\n" % (tag, n, tag, n)).encode()
            for n in ARCHIVE_FILES}


def _entry(res, fname):
    return next(a for a in res["archived"] if a["file"] == fname)


def _snapshot(root):
    return {str(p.relative_to(root)): (p.stat().st_size, p.read_bytes())
            for p in sorted(Path(root).rglob("*")) if p.is_file()}


class OldFinishedRunArchived(unittest.TestCase):
    """1: every listed file becomes .gz, plain removed, decompressed
    bytes equal the original; reports/state/pcap stay untouched."""

    def test_gzip_verify_then_remove_plain(self):
        now = time.time()
        data = _evidence("run")
        with tempfile.TemporaryDirectory() as td:
            untouched = {"engine_report.json": b'{"final": true}\n',
                         "engine_state.json": b'{"state": 1}\n',
                         "live_report.partial.json": b'{"final": false}\n',
                         "capture.pcap": b"\xd4\xc3\xb2\xa1fakepcap"}
            run = _mk_run(td, "run-old", files={**data, **untouched},
                          finished=True, age_days=10, now=now)
            res = archive_runs(td, older_than_days=1.0, now=now)

            self.assertEqual(res["errors"], [])
            self.assertEqual(res["skipped"], [])
            self.assertEqual({a["file"] for a in res["archived"]},
                             set(ARCHIVE_FILES))
            for name, blob in data.items():
                self.assertFalse((run / name).exists(),
                                 "plain file must be removed")
                gzf = run / (name + ".gz")
                self.assertTrue(gzf.is_file())
                with gzip.open(gzf, "rb") as fh:
                    self.assertEqual(fh.read(), blob)
                self.assertEqual(_entry(res, name)["sha256"],
                                 hashlib.sha256(blob).hexdigest())
                self.assertEqual(_entry(res, name)["bytes_before"],
                                 len(blob))
                self.assertEqual(_entry(res, name)["bytes_after"],
                                 gzf.stat().st_size)
            # reproducible gzip header: mtime=0, no embedded name
            raw = (run / "decisions.jsonl.gz").read_bytes()
            self.assertEqual(raw[4:8], b"\x00\x00\x00\x00")
            self.assertEqual(raw[3], 0)
            # never-touched artifacts are byte-identical
            self.assertEqual((run / "live_report.json").read_text(),
                             '{"final": true}\n')
            for fname, blob in untouched.items():
                self.assertEqual((run / fname).read_bytes(), blob)
            self.assertEqual(list(run.glob("*.tmp")), [])
            self.assertEqual(res["bytes_before"],
                             sum(len(b) for b in data.values()))
            self.assertEqual(res["bytes_after"],
                             sum((run / (n + ".gz")).stat().st_size
                                 for n in ARCHIVE_FILES))


class SkipRules(unittest.TestCase):
    """2: active (latest.json target), unfinished and too-young runs
    are skipped with reasons; their files stay byte-identical."""

    def test_active_unfinished_and_young_are_skipped(self):
        now = time.time()
        blob = b"evidence\n"
        with tempfile.TemporaryDirectory() as td:
            active = _mk_run(td, "run-active",
                             files={"decisions.jsonl": blob},
                             finished=True, age_days=10, now=now)
            (Path(td) / "latest.json").write_text(json.dumps(
                {"run_id": "run-active", "run_dir": str(active)}))
            _mk_run(td, "run-unfinished",
                    files={"decisions.jsonl": blob}, finished=False)
            _mk_run(td, "run-young", files={"decisions.jsonl": blob},
                    finished=True, age_days=0.5, now=now)
            _mk_run(td, "run-old", files={"decisions.jsonl": blob},
                    finished=True, age_days=5, now=now)

            res = archive_runs(td, older_than_days=1.0, now=now)
            reasons = {s["run"]: s["reason"] for s in res["skipped"]}
            self.assertIn("active", reasons["run-active"])
            self.assertIn("unfinished", reasons["run-unfinished"])
            self.assertIn("too young", reasons["run-young"])
            self.assertEqual({a["run"] for a in res["archived"]},
                             {"run-old"})
            self.assertEqual(res["errors"], [])
            for name in ("run-active", "run-unfinished", "run-young"):
                d = Path(td) / name
                self.assertEqual((d / "decisions.jsonl").read_bytes(), blob)
                self.assertFalse((d / "decisions.jsonl.gz").exists())

    def test_unreadable_pointer_means_no_run_is_active(self):
        now = time.time()
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-a", files={"decisions.jsonl": b"z\n"},
                          finished=True, age_days=5, now=now)
            (Path(td) / "latest.json").write_text("{corrupt json")
            res = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual(res["errors"], [])
            self.assertEqual({a["run"] for a in res["archived"]}, {"run-a"})
            self.assertFalse((run / "decisions.jsonl").exists())


class DryRunWritesNothing(unittest.TestCase):
    """3: directory listing and file bytes identical before/after; the
    result lists what would be archived."""

    def test_no_write_no_remove_candidate_list(self):
        now = time.time()
        blob = b"dry-run-payload\n" * 4
        with tempfile.TemporaryDirectory() as td:
            _mk_run(td, "run-dry", files={"decisions.jsonl": blob,
                                          "incidents.jsonl": blob},
                    finished=True, age_days=3, now=now)
            before = _snapshot(td)
            res = archive_runs(td, older_than_days=1.0, dry_run=True,
                               now=now)
            self.assertEqual(_snapshot(td), before)
            self.assertTrue(res["dry_run"])
            self.assertEqual(res["errors"], [])
            self.assertEqual({a["file"] for a in res["archived"]},
                             {"decisions.jsonl", "incidents.jsonl"})
            self.assertTrue(all(a["bytes_after"] is None
                                and a["sha256"] is None
                                for a in res["archived"]))
            self.assertEqual(res["bytes_before"], 2 * len(blob))
            self.assertEqual(res["bytes_after"], 0)


class VerificationFailure(unittest.TestCase):
    """4: a failing verify keeps the plain file, leaves no .gz/.gz.tmp,
    records the error — and the run's other files still archive."""

    def test_mismatch_keeps_plain_and_continues(self):
        now = time.time()
        blob_a, blob_b = b"A" * 64, b"B" * 64
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-x", files={"decisions.jsonl": blob_a,
                                              "engine_decisions.jsonl":
                                                  blob_b},
                          finished=True, age_days=5, now=now)
            real = archive_mod._sha_gunzip

            def lying(path):
                # the tmp archive of decisions.jsonl claims foreign bytes
                if Path(path).name == "decisions.jsonl.gz.tmp":
                    return "0" * 64
                return real(path)

            with mock.patch.object(archive_mod, "_sha_gunzip",
                                   side_effect=lying):
                res = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual([e["file"] for e in res["errors"]],
                             ["decisions.jsonl"])
            self.assertIn("mismatch", res["errors"][0]["error"])
            self.assertEqual({a["file"] for a in res["archived"]},
                             {"engine_decisions.jsonl"})
            # plain kept byte-identical, nothing left behind
            self.assertEqual((run / "decisions.jsonl").read_bytes(), blob_a)
            self.assertFalse((run / "decisions.jsonl.gz").exists())
            self.assertFalse((run / "decisions.jsonl.gz.tmp").exists())
            # the sibling file was still archived correctly
            self.assertFalse((run / "engine_decisions.jsonl").exists())
            with gzip.open(run / "engine_decisions.jsonl.gz", "rb") as fh:
                self.assertEqual(fh.read(), blob_b)

    def test_append_during_archive_keeps_plain(self):
        """An engine --follow sidecar may still append to a finished
        run: a line written after the gzip pass must never be lost."""
        now = time.time()
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-x",
                          files={"engine_decisions.jsonl": b"line-1\n"},
                          finished=True, age_days=5, now=now)
            real = archive_mod._sha_gunzip

            def append_then_verify(path):
                with open(run / "engine_decisions.jsonl", "ab") as fh:
                    fh.write(b"line-2 appended by the sidecar\n")
                return real(path)

            with mock.patch.object(archive_mod, "_sha_gunzip",
                                   side_effect=append_then_verify):
                res = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual([e["file"] for e in res["errors"]],
                             ["engine_decisions.jsonl"])
            self.assertIn("changed while archiving",
                          res["errors"][0]["error"])
            self.assertEqual((run / "engine_decisions.jsonl").read_bytes(),
                             b"line-1\nline-2 appended by the sidecar\n")
            self.assertFalse((run / "engine_decisions.jsonl.gz").exists())
            self.assertFalse(
                (run / "engine_decisions.jsonl.gz.tmp").exists())


class Idempotence(unittest.TestCase):
    """5: re-runs archive nothing ('already archived'); an interrupted
    earlier run (plain + valid .gz) completes; plain + CORRUPT .gz is
    an error that touches nothing."""

    def test_second_call_records_already_archived(self):
        now = time.time()
        blob = b"idempotent\n" * 8
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-i", files={n: blob
                                              for n in ARCHIVE_FILES},
                          finished=True, age_days=5, now=now)
            first = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual(first["errors"], [])
            gz_state = {n: (run / (n + ".gz")).read_bytes()
                        for n in ARCHIVE_FILES}

            second = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual(second["errors"], [])
            self.assertEqual(second["archived"], [])
            self.assertEqual(
                sum("already archived" in s["reason"]
                    for s in second["skipped"]),
                len(ARCHIVE_FILES))
            for name in ARCHIVE_FILES:
                self.assertFalse((run / name).exists())
                self.assertEqual((run / (name + ".gz")).read_bytes(),
                                 gz_state[name])

    def test_interrupted_run_with_valid_gz_completes(self):
        now = time.time()
        blob = b"interrupted\n" * 6
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-int", files={"decisions.jsonl": blob},
                          finished=True, age_days=5, now=now)
            # a valid .gz of the same bytes, as a previous run left it
            with open(run / "decisions.jsonl", "rb") as fin, \
                    open(run / "decisions.jsonl.gz", "wb") as raw:
                with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
                    gz.write(blob)
            res = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual(res["errors"], [])
            self.assertFalse((run / "decisions.jsonl").exists())
            with gzip.open(run / "decisions.jsonl.gz", "rb") as fh:
                self.assertEqual(fh.read(), blob)

    def test_corrupt_gz_with_plain_errors_and_touches_nothing(self):
        now = time.time()
        blob = b"corrupt-case\n" * 5
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-c", files={"decisions.jsonl": blob},
                          finished=True, age_days=5, now=now)
            (run / "decisions.jsonl.gz").write_bytes(b"this is not gzip")
            res = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual([e["file"] for e in res["errors"]],
                             ["decisions.jsonl"])
            self.assertEqual(res["archived"], [])
            self.assertEqual((run / "decisions.jsonl").read_bytes(), blob)
            self.assertEqual((run / "decisions.jsonl.gz").read_bytes(),
                             b"this is not gzip")
            self.assertEqual(list(run.glob("*.tmp")), [])


class ScopeSafety(unittest.TestCase):
    """6: loose files in the runs root and anything that is not an
    immediate run-<id> child directory is never touched."""

    def test_root_files_and_non_run_dirs_untouched(self):
        now = time.time()
        blob = b"keep\n"
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "stray.jsonl").write_bytes(blob)   # loose in root
            (Path(td) / "run-not-a-dir").write_bytes(blob)  # run-* FILE
            legacy = Path(td) / "legacy-out"                # non run-* dir
            legacy.mkdir()
            (legacy / "decisions.jsonl").write_bytes(blob)
            nested = legacy / "run-nested"      # run-* deeper than level 1
            nested.mkdir()
            (nested / "decisions.jsonl").write_bytes(blob)
            (nested / "live_report.json").write_text('{"final": true}\n')
            real = _mk_run(td, "run-real", files={"decisions.jsonl": blob},
                           finished=True, age_days=5, now=now)
            res = archive_runs(td, older_than_days=1.0, now=now)
            self.assertEqual({a["run"] for a in res["archived"]},
                             {"run-real"})
            self.assertEqual((Path(td) / "stray.jsonl").read_bytes(), blob)
            self.assertEqual((Path(td) / "run-not-a-dir").read_bytes(), blob)
            self.assertEqual((legacy / "decisions.jsonl").read_bytes(), blob)
            self.assertEqual((nested / "decisions.jsonl").read_bytes(), blob)
            self.assertFalse((legacy / "decisions.jsonl.gz").exists())
            self.assertFalse((nested / "decisions.jsonl.gz").exists())
            self.assertFalse((real / "decisions.jsonl").exists())


class CliArchive(unittest.TestCase):
    """7: CLI prints the report as JSON; exit 0 with no errors, 1 with."""

    def test_dry_run_exit_zero_prints_json(self):
        from nids.cli import main
        now = time.time()
        with tempfile.TemporaryDirectory() as td:
            _mk_run(td, "run-cli", files={"decisions.jsonl": b"cli\n"},
                    finished=True, age_days=5, now=now)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["archive", "--out", td,
                           "--older-than-days", "0", "--dry-run"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed["dry_run"])
            self.assertEqual(parsed["runs_root"], td)
            self.assertEqual({a["file"] for a in parsed["archived"]},
                             {"decisions.jsonl"})
            self.assertTrue((Path(td) / "run-cli" /
                             "decisions.jsonl").is_file())

    def test_error_makes_exit_one(self):
        from nids.cli import main
        now = time.time()
        with tempfile.TemporaryDirectory() as td:
            run = _mk_run(td, "run-bad",
                          files={"decisions.jsonl": b"data\n"},
                          finished=True, age_days=5, now=now)
            (run / "decisions.jsonl.gz").write_bytes(b"junk-not-gzip")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["archive", "--out", td,
                           "--older-than-days", "0"])
            self.assertEqual(rc, 1)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(len(parsed["errors"]), 1)
            # nothing was touched by the failing command
            self.assertEqual((run / "decisions.jsonl").read_bytes(), b"data\n")
            self.assertEqual((run / "decisions.jsonl.gz").read_bytes(),
                             b"junk-not-gzip")


if __name__ == "__main__":
    unittest.main()
