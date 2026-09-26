#!/usr/bin/env python3
"""V1.9 refresh-manifest tests — guardrails (spec §8).

Run:  python3 tests/test_refresh_manifest.py -v
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.integrity import refresh_manifest  # noqa: E402


def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class RefreshManifest(unittest.TestCase):
    def _mk_tree(self, root):
        v19 = root / "product" / "v1.9"
        (v19 / "nids").mkdir(parents=True)
        a = v19 / "nids" / "a.py"
        a.write_text("A = 1\n")
        manifest = {
            "version": "T",
            "runtime_sources": {"files": {
                "product/v1.9/nids/a.py": {
                    "sha256": _sha(a), "state": "extracted"}},
                "baseline_commit": "x"},
            "immutable_artifacts": {"m.pkl": {"sha256": "deadbeef"}},
            "config_schema": {"sha256": "cafe"},
            "dependency_lock_hash": "lockhash",
        }
        (v19 / "PRODUCT_MANIFEST.json").write_text(json.dumps(manifest))
        return v19

    def test_updates_changed_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            old = _sha(root / "nids" / "a.py")
            (root / "nids" / "a.py").write_text("A = 2\n")   # drift
            changes, errors = refresh_manifest(root)
            self.assertEqual(errors, [])
            self.assertEqual(len(changes), 1)
            path, old_sha, new_sha = changes[0]
            self.assertEqual(path, "product/v1.9/nids/a.py")
            self.assertEqual(old_sha, old)
            self.assertEqual(new_sha, _sha(root / "nids" / "a.py"))
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertEqual(
                m["runtime_sources"]["files"]
                ["product/v1.9/nids/a.py"]["sha256"], new_sha)

    def test_no_new_entries_no_deletions(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "b.py").write_text("B = 1\n")   # undeclared
            (root / "nids" / "a.py").write_text("A = 3\n")
            changes, errors = refresh_manifest(root)
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertEqual(list(m["runtime_sources"]["files"]),
                             ["product/v1.9/nids/a.py"])   # b.py NOT added
            self.assertEqual(len(changes), 1)
            self.assertEqual(errors, [])

    def test_immutable_and_lock_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "a.py").write_text("A = 4\n")
            refresh_manifest(root)
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertEqual(m["immutable_artifacts"]["m.pkl"]["sha256"],
                             "deadbeef")
            self.assertEqual(m["config_schema"]["sha256"], "cafe")
            self.assertEqual(m["dependency_lock_hash"], "lockhash")

    def test_missing_source_is_error_entry_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "a.py").unlink()
            changes, errors = refresh_manifest(root)
            self.assertEqual(changes, [])
            self.assertEqual(len(errors), 1)
            self.assertIn("missing runtime source", errors[0])
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertIn("product/v1.9/nids/a.py",
                          m["runtime_sources"]["files"])   # NOT deleted

    def test_write_is_atomic_crash_cannot_truncate_manifest(self):
        """Robustness (2026-09-27): the manifest lands in a .tmp sibling
        and is flipped in with os.replace. A crash mid bare write_text
        used to truncate the manifest — then every gate refuses startup.
        Simulated crash: the previous manifest bytes must survive
        untouched (and no half-written manifest in place)."""
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            man = root / "PRODUCT_MANIFEST.json"
            before = man.read_bytes()
            (root / "nids" / "a.py").write_text("A = 5\n")   # drift
            import nids.integrity as integrity
            with mock.patch.object(integrity.os, "replace",
                                   side_effect=OSError("crash mid-write")):
                with self.assertRaises(OSError):
                    integrity.refresh_manifest(root)
            self.assertEqual(man.read_bytes(), before)   # NOT truncated

    def test_successful_refresh_leaves_no_tmp_sibling(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "a.py").write_text("A = 6\n")   # drift
            changes, errors = refresh_manifest(root)
            self.assertEqual(len(changes), 1)
            self.assertEqual(errors, [])
            self.assertFalse(
                (root / "PRODUCT_MANIFEST.json.tmp").exists())
            # byte format unchanged: indent=2 + trailing newline
            raw = (root / "PRODUCT_MANIFEST.json").read_text()
            self.assertTrue(raw.endswith("}\n"))
            json.loads(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
