"""deploy/suricata/install-rules.sh suite (stubbed install /
suricata-update / suricatasc / systemctl on PATH).

Covers: the local dnscat2 rules are always passed with --local (no
update.yaml means suricata-update merges no local files), the
version-keyed --offline cache miss falls back to the newest cached
tarball via file://, no cache at all stops without a reload, and a
rebuild missing the dnscat2 SIDs never reloads Suricata.
"""
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

PRODUCT = Path(__file__).resolve().parent.parent
SCRIPT = PRODUCT / "deploy" / "suricata" / "install-rules.sh"

# Stub suricata-update: logs its argv, fails --offline when
# STUB_OFFLINE_FAIL=1, otherwise writes suricata.rules = one ET line +
# the --local file (so a missing --local shows as missing SIDs).
SURICATA_UPDATE = textwrap.dedent("""\
    #!/bin/sh
    echo "$*" >> "$STUB_LOG.update"
    local=""
    offline=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --offline) offline=1 ;;
            --local) shift; local="$1" ;;
        esac
        shift
    done
    [ "$offline" = 1 ] && [ "${STUB_OFFLINE_FAIL:-0}" = 1 ] && exit 1
    mkdir -p "$SURICATA_DATA/rules"
    echo 'alert ip any any -> any any (msg:"ET"; sid:2000001;)' \\
        > "$SURICATA_DATA/rules/suricata.rules"
    [ -n "$local" ] && cat "$local" >> "$SURICATA_DATA/rules/suricata.rules"
    exit 0
    """)

# install(1) without -o/-g (tests do not run as root).
INSTALL = textwrap.dedent("""\
    #!/bin/sh
    args=""
    while [ $# -gt 0 ]; do
        case "$1" in
            -o|-g) shift ;;
            *) args="$args $1" ;;
        esac
        shift
    done
    exec /usr/bin/install $args
    """)

LOGGER = '#!/bin/sh\necho "$*" >> "$STUB_LOG.%s"\nexit 0\n'


class InstallRulesTest(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp())
        self.etc = self.td / "etc"
        self.data = self.td / "data"
        (self.etc / "rules").mkdir(parents=True)
        self.bin = self.td / "bin"
        self.bin.mkdir()
        stubs = {"suricata-update": SURICATA_UPDATE, "install": INSTALL,
                 "suricatasc": LOGGER % "suricatasc",
                 "systemctl": LOGGER % "systemctl"}
        for name, body in stubs.items():
            p = self.bin / name
            p.write_text(body)
            p.chmod(0o755)
        self.log = self.td / "log"

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def _cache(self, name, mtime):
        cache = self.data / "update" / "cache"
        cache.mkdir(parents=True, exist_ok=True)
        p = cache / name
        p.write_bytes(b"tar")
        os.utime(p, (mtime, mtime))
        return p

    def _run(self, **extra):
        env = {"PATH": f"{self.bin}:/usr/bin:/bin",
               "SURICATA_ETC": str(self.etc),
               "SURICATA_DATA": str(self.data),
               "STUB_LOG": str(self.log), **extra}
        return subprocess.run(["sh", str(SCRIPT)], env=env,
                              capture_output=True, text=True, timeout=30)

    def _lines(self, which):
        p = Path(f"{self.log}.{which}")
        return p.read_text().splitlines() if p.is_file() else []

    def test_offline_hit_passes_local_and_reloads(self):
        r = self._run()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self._lines("update")
        self.assertEqual(len(calls), 1)
        self.assertIn("--offline", calls[0])
        self.assertIn(f"--local {self.etc}/rules/local-nids.rules", calls[0])
        self.assertIn("expect 2", r.stdout)
        self.assertEqual(self._lines("suricatasc"), ["-c reload-rules"])

    def test_offline_miss_falls_back_to_newest_cached_tarball(self):
        self._cache("old-emerging.rules.tar.gz", 1_000_000)
        newest = self._cache("new-emerging.rules.tar.gz", 2_000_000)
        r = self._run(STUB_OFFLINE_FAIL="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self._lines("update")
        self.assertEqual(len(calls), 2)
        self.assertIn(f"--url file://{newest}", calls[1])
        self.assertIn("--local", calls[1])
        self.assertNotIn("--offline", calls[1])
        self.assertEqual(self._lines("suricatasc"), ["-c reload-rules"])

    def test_offline_miss_without_cache_stops_before_reload(self):
        r = self._run(STUB_OFFLINE_FAIL="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no cached ET Open", r.stderr)
        self.assertEqual(len(self._lines("update")), 1)
        self.assertEqual(self._lines("suricatasc"), [])
        self.assertEqual(self._lines("systemctl"), [])

    def test_missing_dnscat2_sids_never_reloads(self):
        # A local-nids.rules without the dnscat2 SIDs (e.g. a bad edit).
        product = self.td / "product" / "deploy" / "suricata"
        product.mkdir(parents=True)
        for f in ("install-rules.sh", "disable.conf"):
            (product / f).write_bytes((SCRIPT.parent / f).read_bytes())
        (product / "local-nids.rules").write_text("# empty\n")
        env = {"PATH": f"{self.bin}:/usr/bin:/bin",
               "SURICATA_ETC": str(self.etc),
               "SURICATA_DATA": str(self.data),
               "STUB_LOG": str(self.log)}
        r = subprocess.run(["sh", str(product / "install-rules.sh")],
                           env=env, capture_output=True, text=True,
                           timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("NOT reloaded", r.stderr)
        self.assertEqual(self._lines("suricatasc"), [])
        self.assertEqual(self._lines("systemctl"), [])

    def test_existing_disable_conf_backed_up_once(self):
        (self.etc / "disable.conf").write_text("operator\n")
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual(self._run().returncode, 0)
        self.assertEqual((self.etc / "disable.conf.orig").read_text(),
                         "operator\n")


if __name__ == "__main__":
    unittest.main()
