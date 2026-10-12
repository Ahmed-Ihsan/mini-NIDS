"""V1.9 #4 hardening — service unit wiring guard.

Pins nids.service to THIS product tree and the VALIDATED interpreter:
the entire #4 bug class was "systemd launches a stale tree / unauthorized
interpreter". These tests make that regression release-blocking.

The VALIDATED interpreter on this machine is the one whose environment
passes P13 (installed == pins) AND the full parity/gate battery — the
absolute path is asserted to exist; the pins themselves are re-proven
by `nids.cli verify` (ExecStartPre refuses service start on drift).
"""
import configparser
import shlex
from pathlib import Path

import unittest

PRODUCT = Path(__file__).resolve().parent.parent
UNIT = PRODUCT / "service" / "nids.service"

FORBIDDEN_TREE_FRAGMENTS = ("MazeGame", "test 10")

# The validated interpreter (P13 PASS + parity/gates/P0 battery, this
# machine). Absolute path — never PATH-resolved, never a bare `python3`.
VALIDATED_INTERPRETER = "/home/ahmed/anaconda3/bin/python3"


def _unit_text():
    return UNIT.read_text()


def _unit():
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(_unit_text())
    return cp


def _exec_start_argv(cp):
    return shlex.split(cp["Service"]["ExecStart"])


class ServiceUnitWiring(unittest.TestCase):
    def test_unit_targets_this_product_tree(self):
        text = _unit_text()
        for frag in FORBIDDEN_TREE_FRAGMENTS:
            self.assertNotIn(frag, text,
                             f"stale tree fragment in unit: {frag!r}")
        cp = _unit()
        env = cp["Service"].get("Environment", "")
        self.assertIn(f"PYTHONPATH={PRODUCT}", env)
        self.assertEqual(cp["Service"].get("WorkingDirectory"),
                         str(PRODUCT))

    def test_unit_output_is_a_runs_root_under_product(self):
        argv = _exec_start_argv(_unit())
        self.assertIn("--out", argv)
        out = Path(argv[argv.index("--out") + 1])
        self.assertEqual(out,
                         PRODUCT / "out" / "live_runs" / "service")

    def test_unit_uses_the_validated_interpreter(self):
        argv = _exec_start_argv(_unit())
        self.assertEqual(argv[0], VALIDATED_INTERPRETER,
                         "service must launch the validated interpreter "
                         "by absolute path (never bare python3)")
        self.assertTrue(Path(argv[0]).is_file(),
                        "validated interpreter missing on this machine")

    def test_unit_refuses_start_on_integrity_drift(self):
        """ExecStartPre must run `nids.cli verify` under the SAME
        validated interpreter — a non-zero verdict blocks the start."""
        pre = _unit()["Service"].get("ExecStartPre", "")
        argv = shlex.split(pre)
        self.assertEqual(argv[0], VALIDATED_INTERPRETER)
        self.assertIn("-m", argv)
        self.assertIn("nids.cli", argv)
        self.assertIn("verify", argv)

    def test_unit_module_entry_is_the_product_cli(self):
        argv = _exec_start_argv(_unit())
        self.assertIn("-m", argv)
        self.assertEqual(argv[argv.index("-m") + 1], "nids.cli")
        self.assertIn("live", argv)
        self.assertIn("--eve", argv)

    def test_unit_follows_the_default_route_interface(self):
        """V1.10 (CONTRACTS §8.3): ExecStart must use `-i auto` — a
        pinned interface name is exactly the bug that kept the service
        capturing an idle Wi-Fi link after the traffic moved to a USB
        Ethernet adapter."""
        argv = _exec_start_argv(_unit())
        self.assertIn("-i", argv)
        self.assertEqual(argv[argv.index("-i") + 1], "auto")
        self.assertNotIn("wlp0s20f3", argv,
                         "the unit must not pin a concrete interface")

    def test_log_level_info_explicit(self):
        """V1.11: the unit passes --log-level INFO explicitly — the
        default documented in one place to flip to DEBUG (logging
        spec §7), never an implicit default."""
        argv = _exec_start_argv(_unit())
        self.assertEqual(argv[argv.index("--log-level") + 1], "INFO")

    def test_engine_log_level_info_explicit(self):
        """V1.11: engine.service passes --log-level INFO explicitly too."""
        cp = configparser.ConfigParser(interpolation=None)
        cp.read_string((PRODUCT / "service" / "engine.service").read_text())
        argv = _exec_start_argv(cp)
        self.assertEqual(argv[argv.index("--log-level") + 1], "INFO")

    def test_unit_restart_policy_preserved(self):
        cp = _unit()
        self.assertEqual(cp["Service"].get("Restart"), "on-failure")
        self.assertEqual(cp["Service"].get("Type"), "simple")

    def test_installed_unit_matches_the_pinned_unit(self):
        """The unit systemd actually loads must BE this pinned unit —
        a stale copy in ~/.config/systemd/user is exactly the #4 bug."""
        installed = Path.home() / ".config/systemd/user/nids.service"
        if not installed.is_file():
            self.skipTest("service not installed on this machine")
        self.assertEqual(installed.read_text(), _unit_text(),
                         "installed unit drifted from service/nids.service "
                         "— re-install (cp + daemon-reload)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
