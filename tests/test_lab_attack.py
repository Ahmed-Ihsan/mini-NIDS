#!/usr/bin/env python3
"""V1.9 lab_attack tests — fully hermetic (no tools, captures, no root).

Run:  python3 tests/test_lab_attack.py -v   (stdlib unittest)
Also: python3 -m pytest tests/test_lab_attack.py -q
Every OS boundary of the runner (Popen, subprocess.run, shutil.which,
time.time, time.sleep) is monkeypatched; a real process launch or sleep
FAILS the test (patch_raisers). The cross-compatibility test writes the
generated labels + dummy pcap stand-ins and validates them through the
REAL nids.labeval.load_labels (schema reuse, never reimplemented here).
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))
sys.path.insert(0, str(HERE / "lab_attacks"))

import lab_attack  # noqa: E402
from nids.labeval import load_labels  # noqa: E402

SEAMS = ("Popen", "subprocess_run", "which", "_now", "_sleep")


def _fake_which(missing=()):
    def which(name):
        return None if name in missing else "/usr/bin/%s" % name
    return which


class _FakeCapture:
    """Stand-in Popen handle: dumpcap/tcpdump that starts, SIGINTs and
    flushes cleanly."""

    def __init__(self, cmd, **kw):
        self.cmd = list(cmd)
        self.returncode = None

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        pass

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def kill(self):
        self.returncode = 9
        return 9


class Harness(unittest.TestCase):
    """Patch every OS seam; records calls so tests assert on them."""

    def setUp(self):
        self.popen_cmds = []
        self.run_cmds = []
        self.clock = [1000.0]
        self._orig = {n: getattr(lab_attack, n) for n in SEAMS}
        lab_attack.Popen = self._popen
        lab_attack.subprocess_run = self._run
        lab_attack.which = _fake_which()
        lab_attack._now = self._now
        lab_attack._sleep = lambda s: None

    def tearDown(self):
        for n, v in self._orig.items():
            setattr(lab_attack, n, v)

    def _popen(self, cmd, **kw):
        self.popen_cmds.append(list(cmd))
        return _FakeCapture(cmd)

    def _run(self, cmd, **kw):
        self.run_cmds.append(list(cmd))
        return SimpleNamespace(returncode=0)

    def _now(self):
        self.clock[0] += 100.0
        return self.clock[0]

    def patch(self, name, value):
        setattr(lab_attack, name, value)

    def patch_raisers(self):
        def boom(name):
            def _b(*a, **k):
                raise AssertionError("real %s call in hermetic test"
                                     % name)
            return _b
        self.patch("Popen", boom("Popen"))
        self.patch("subprocess_run", boom("subprocess.run"))
        self.patch("_sleep", boom("time.sleep"))
        self.patch("_now", boom("time.time"))

    def plan(self, attacks=(), baselines=(), td=None, **extra):
        d = {
            "target": "127.0.0.1",
            "iface": "lo",
            "capture_dir": str(Path(td) / "pcaps"),
            "labels_out": str(Path(td) / "labels.json"),
            "tol_s": 2.0,
            "attacks": list(attacks),
            "baselines": list(baselines),
        }
        d.update(extra)
        return d


class TargetValidation(Harness):
    def test_loopback_targets_accepted(self):
        for t in ("127.0.0.1", "127.9.9.9", "::1"):
            self.assertEqual(lab_attack.validate_target(t), t)

    def test_non_loopback_ips_refused(self):
        for t in ("8.8.8.8", "192.168.1.10", "10.0.0.5"):
            with self.assertRaises(lab_attack.PlanRefusal) as cm:
                lab_attack.validate_target(t)
            self.assertIn("not a loopback address", str(cm.exception))

    def test_junk_targets_refused(self):
        for t in ("localhost", "example.com", "", None):
            with self.assertRaises(lab_attack.PlanRefusal):
                lab_attack.validate_target(t)

    def test_no_default_target(self):
        with self.assertRaises(lab_attack.PlanRefusal) as cm:
            lab_attack.validate_target(None)
        self.assertIn("NO default target", str(cm.exception))

    def test_cli_refuses_888_and_starts_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[{"name": "x", "tool": "nmap",
                                       "cmd": ["nmap", "{target}"]}],
                             td=td, target="8.8.8.8")
            pp = Path(td) / "plan.json"
            pp.write_text(json.dumps(plan))
            self.patch_raisers()
            self.patch("which", _fake_which())
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = lab_attack.main(["--plan", str(pp)])
            self.assertEqual(rc, 2)
            self.assertIn("not a loopback address", err.getvalue())
            self.assertIn("8.8.8.8", err.getvalue())
            self.assertFalse((Path(td) / "labels.json").exists())
            self.assertFalse((Path(td) / "pcaps").exists())

    def test_cli_refuses_missing_target(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[{"name": "x", "tool": "nmap",
                                       "cmd": ["nmap", "{target}"]}],
                             td=td)
            del plan["target"]
            pp = Path(td) / "plan.json"
            pp.write_text(json.dumps(plan))
            self.patch_raisers()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = lab_attack.main(["--plan", str(pp)])
            self.assertEqual(rc, 2)
            self.assertIn("NO default target", err.getvalue())


class InterfaceValidation(Harness):
    def test_loopback_ifaces_accepted(self):
        for i in ("lo", "lo0"):
            self.assertEqual(lab_attack.validate_iface(i), i)

    def test_non_loopback_ifaces_refused(self):
        for i in ("eth0", "wlp0s20f3", "enp3s0", "any", ""):
            with self.assertRaises(lab_attack.PlanRefusal) as cm:
                lab_attack.validate_iface(i)
            self.assertIn("not a loopback interface", str(cm.exception))

    def test_cli_refuses_eth0(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[{"name": "x", "tool": "nmap",
                                       "cmd": ["nmap", "{target}"]}],
                             td=td, iface="eth0")
            pp = Path(td) / "plan.json"
            pp.write_text(json.dumps(plan))
            self.patch_raisers()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = lab_attack.main(["--plan", str(pp)])
            self.assertEqual(rc, 2)
            self.assertIn("eth0", err.getvalue())
            self.assertFalse((Path(td) / "pcaps").exists())


class CommandSubstitution(unittest.TestCase):
    def test_target_and_wordlist_replaced(self):
        out = lab_attack.substitute(
            ["gobuster", "dir", "-u", "http://{target}/",
             "-w", "{wordlist}", "-t", "16"],
            {"target": "127.0.0.1", "wordlist": "/w/common.txt"})
        self.assertEqual(
            out, ["gobuster", "dir", "-u", "http://127.0.0.1/",
                  "-w", "/w/common.txt", "-t", "16"])

    def test_mapping_built_from_plan_top_level(self):
        m = lab_attack.build_mapping(
            {"target": "127.0.0.1", "wordlist": "/w.txt",
             "capture_dir": "tests/x"}, "127.0.0.1")
        out = lab_attack.substitute(["{target}", "{wordlist}"], m)
        self.assertEqual(out, ["127.0.0.1", "/w.txt"])

    def test_unknown_placeholder_untouched(self):
        self.assertEqual(
            lab_attack.substitute(["a{nope}b"], {"target": "127.0.0.1"}),
            ["a{nope}b"])

    def test_multiple_occurrences_per_element(self):
        out = lab_attack.substitute(["{target}:{target}"],
                                    {"target": "127.0.0.1"})
        self.assertEqual(out, ["127.0.0.1:127.0.0.1"])


class LanScopeSkipped(Harness):
    def test_lan_entry_skipped_excluded_from_labels_never_run(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[
                {"name": "bettercap-arp", "attack_type": "arp_spoof_mitm",
                 "scope": "lan", "tool": "bettercap",
                 "cmd": ["bettercap", "{target}"]},
                {"name": "nmap-scan", "tool": "nmap",
                 "cmd": ["nmap", "{target}"]},
            ], td=td)
            labels, results, code = lab_attack.execute_plan(plan, "lo")
            self.assertEqual(code, 0)
            by = {r["name"]: r for r in results}
            self.assertEqual(by["bettercap-arp"]["status"], "skipped")
            self.assertEqual(
                by["bettercap-arp"]["detail"],
                "scope 'lan' not allowed in loopback-only runner")
            self.assertEqual([a["name"] for a in labels["attacks"]],
                             ["nmap-scan"])
            self.assertEqual(self.run_cmds, [["nmap", "127.0.0.1"]])
            self.assertEqual(len(self.popen_cmds), 1)   # capture only


class MissingToolSkips(Harness):
    def test_missing_tool_skipped_and_run_continues(self):
        with tempfile.TemporaryDirectory() as td:
            self.patch("which", _fake_which(missing=("hydra",)))
            plan = self.plan(attacks=[
                {"name": "hydra-ssh", "tool": "hydra",
                 "cmd": ["hydra", "{target}"]},
                {"name": "nmap-scan", "tool": "nmap",
                 "cmd": ["nmap", "{target}"]},
            ], td=td)
            labels, results, code = lab_attack.execute_plan(plan, "lo")
            self.assertEqual(code, 0)
            by = {r["name"]: r for r in results}
            self.assertEqual(by["hydra-ssh"]["status"], "skipped")
            self.assertEqual(by["hydra-ssh"]["detail"],
                             "tool not found: hydra")
            self.assertEqual(by["nmap-scan"]["status"], "ran")
            self.assertEqual([a["name"] for a in labels["attacks"]],
                             ["nmap-scan"])
            self.assertEqual(self.run_cmds, [["nmap", "127.0.0.1"]])


class DryRun(Harness):
    def test_dry_run_launches_nothing_prints_resolved_commands(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[
                {"name": "nmap-scan", "tool": "nmap",
                 "cmd": ["nmap", "-p-", "{target}"]},
                {"name": "bettercap-arp", "scope": "lan",
                 "tool": "bettercap", "cmd": ["bettercap"]},
            ], baselines=[{"name": "clean-idle", "duration_s": 30}],
                td=td)
            pp = Path(td) / "plan.json"
            pp.write_text(json.dumps(plan))
            self.patch_raisers()          # ANY real launch/sleep fails
            self.patch("which", _fake_which())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = lab_attack.main(["--plan", str(pp), "--dry-run"])
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("DRY RUN", text)
            self.assertIn("nmap -p- 127.0.0.1", text)
            self.assertIn("dumpcap -i lo -w", text)
            self.assertIn("clean-idle", text)
            self.assertIn("scope 'lan' not allowed", text)
            self.assertEqual(self.popen_cmds, [])
            self.assertEqual(self.run_cmds, [])
            self.assertFalse((Path(td) / "labels.json").exists())
            self.assertFalse((Path(td) / "pcaps").exists())


class LabelGenerationCrossCompat(Harness):
    def test_labels_schema_and_run_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[
                {"name": "a-one", "attack_type": "port_scan",
                 "mitre": "T1046", "tool": "nmap",
                 "cmd": ["nmap", "-p-", "{target}"]},
                {"name": "b-two", "attack_type": "syn_flood",
                 "mitre": "T1498", "tool": "hping3",
                 "cmd": ["hping3", "-S", "{target}"]},
            ], baselines=[{"name": "clean-idle", "duration_s": 30}],
                td=td)
            labels, results, code = lab_attack.execute_plan(plan, "lo")
            self.assertEqual(code, 0)
            self.assertEqual([r["status"] for r in results],
                             ["ran", "ran", "ran"])
            a1 = labels["attacks"][0]
            self.assertEqual(a1["name"], "a-one")
            self.assertEqual(a1["attacker_ip"], "127.0.0.1")
            self.assertEqual(a1["attack_type"], "port_scan")
            self.assertEqual(a1["mitre"], "T1046")
            self.assertIsInstance(a1["start"], float)
            self.assertIsInstance(a1["end"], float)
            self.assertGreater(a1["end"], a1["start"])
            self.assertEqual(a1["pcap"],
                             str(Path(td) / "pcaps" / "a-one.pcap"))
            self.assertEqual(labels["baselines"][0],
                             {"name": "clean-idle",
                              "pcap": str(Path(td) / "pcaps"
                                          / "clean-idle.pcap")})
            self.assertEqual(len(self.popen_cmds), 3)   # 2 attacks + 1 base
            self.assertEqual(self.popen_cmds[0][:3],
                             ["dumpcap", "-i", "lo"])
            self.assertEqual(self.run_cmds,
                             [["nmap", "-p-", "127.0.0.1"],
                              ["hping3", "-S", "127.0.0.1"]])

    def test_only_selects_subset(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[
                {"name": "a-one", "tool": "nmap",
                 "cmd": ["nmap", "{target}"]},
                {"name": "b-two", "tool": "hping3",
                 "cmd": ["hping3", "{target}"]},
            ], td=td)
            labels, results, code = lab_attack.execute_plan(
                plan, "lo", only=["b-two"])
            self.assertEqual(code, 0)
            self.assertEqual([r["name"] for r in results], ["b-two"])
            self.assertEqual([a["name"] for a in labels["attacks"]],
                             ["b-two"])
            self.assertEqual(self.run_cmds, [["hping3", "127.0.0.1"]])

    def test_generated_labels_validate_through_nids_labeval(self):
        with tempfile.TemporaryDirectory() as td:
            plan = self.plan(attacks=[
                {"name": "nmap-scan", "attack_type": "port_scan",
                 "mitre": "T1046", "tool": "nmap",
                 "cmd": ["nmap", "{target}"]},
            ], baselines=[{"name": "clean-idle", "duration_s": 30}],
                td=td)
            pp = Path(td) / "plan.json"
            pp.write_text(json.dumps(plan))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = lab_attack.main(["--plan", str(pp)])
            self.assertEqual(rc, 0)
            labels_path = Path(td) / "labels.json"
            labels = json.loads(labels_path.read_text())
            for e in labels["attacks"] + labels["baselines"]:
                Path(e["pcap"]).write_bytes(b"")   # dummy pcap stand-in
            loaded = load_labels(labels_path)       # REAL product loader
            self.assertEqual(loaded["tol_s"], 2.0)
            self.assertEqual([a["name"] for a in loaded["attacks"]],
                             ["nmap-scan"])
            self.assertEqual(loaded["attacks"][0]["attacker_ip"],
                             "127.0.0.1")
            self.assertEqual(loaded["attacks"][0]["mitre"], "T1046")
            self.assertEqual(loaded["baselines"][0]["name"],
                             "clean-idle")
            self.assertIn("python3 -m nids.cli lab-eval --labels",
                          out.getvalue())


class PlanValidation(unittest.TestCase):
    def test_duplicate_names_refused(self):
        with self.assertRaises(lab_attack.PlanRefusal) as cm:
            lab_attack.validate_plan({
                "attacks": [{"name": "x", "tool": "t", "cmd": ["t"]},
                            {"name": "x", "tool": "t", "cmd": ["t"]}]})
        self.assertIn("duplicate", str(cm.exception))

    def test_path_unsafe_name_refused(self):
        for bad in ("../evil", "a/b", "a b", ".", "..", ""):
            with self.assertRaises(lab_attack.PlanRefusal):
                lab_attack.validate_plan(
                    {"attacks": [{"name": bad, "tool": "t",
                                  "cmd": ["t"]}]})

    def test_empty_plan_refused(self):
        with self.assertRaises(lab_attack.PlanRefusal):
            lab_attack.validate_plan({"attacks": [], "baselines": []})
        with self.assertRaises(lab_attack.PlanRefusal):
            lab_attack.validate_plan([])

    def test_attack_without_cmd_refused(self):
        with self.assertRaises(lab_attack.PlanRefusal) as cm:
            lab_attack.validate_plan(
                {"attacks": [{"name": "x", "tool": "t"}]})
        self.assertIn("'cmd'", str(cm.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
