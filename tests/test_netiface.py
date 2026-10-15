"""V1.10 capture-interface selection suite (netiface, CLI -i auto,
doctor teacher_iface item, Suricata dispatcher).

Covers the default-route selection law (nids/netiface.py: parse
/proc/net/route, lowest metric wins, ties by name, virtual/container
interfaces excluded, nothing -> None), the debounced follow watcher
(one flap never switches, two consecutive do, None never switches),
the CLI surface (-i auto exit 2 when nothing resolves, exit 75 after
a confirmed switch, --iface-follow-s refusals, the `iface` command,
the capture report block + iface_selected events, explicit -i stays
byte-identical), the doctor teacher/interface consistency item and
the root dispatcher script (stubbed ip/systemctl on PATH).

Safety posture: the detector is untouched — these are capture-plumbing
tests; every CLI test mocks the scorer load and the heavy live parts
the way the existing live tests do.
"""
import argparse
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

PRODUCT = Path(__file__).resolve().parent.parent
DISPATCHER = PRODUCT / "service" / "suricata-iface-dispatcher.sh"

# Real /proc/net/route shape (this machine, 2026-10-06): USB Ethernet
# metric 100 default + Wi-Fi metric 600 default + subnet routes.
ROUTE_SAMPLE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask"
    "\t\tMTU\tWindow\tIRTT   \n"
    "enp0s20f0u4u4\t00000000\t0101760A\t0003\t0\t0\t100\t00000000"
    "\t0\t0\t0       \n"
    "wlp0s20f3\t00000000\t0101680A\t0003\t0\t0\t600\t00000000"
    "\t0\t0\t0       \n"
    "wlp0s20f3\t0001680A\t00000000\t0001\t0\t0\t600\t00FFFFFF"
    "\t0\t0\t0       \n"
    "enp0s20f0u4u4\t0001760A\t00000000\t0001\t0\t0\t100\t00FFFFFF"
    "\t0\t0\t0       \n"
    "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF"
    "\t0\t0\t0       \n"
    "br-65d32a5b496f\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF"
    "\t0\t0\t0       \n"
)

# Default routes only — including two virtual ones that would win on
# metric 0 if the exclusion list did not exist.
ROUTE_DEFAULTS = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
    "enp0s20f0u4u4\t00000000\t0101760A\t0003\t0\t0\t100\t00000000\n"
    "wlp0s20f3\t00000000\t0101680A\t0003\t0\t0\t600\t00000000\n"
    "docker0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\n"
    "virbr0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\n"
)


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


# ------------------------------------------------- netiface pure functions


class NetifaceSelection(unittest.TestCase):
    def test_parse_default_routes_keeps_only_up_default_routes(self):
        from nids.netiface import parse_default_routes
        got = parse_default_routes(ROUTE_SAMPLE)
        self.assertEqual(got, [("enp0s20f0u4u4", 100), ("wlp0s20f3", 600)])
        got = parse_default_routes(ROUTE_DEFAULTS)
        self.assertEqual(got, [("enp0s20f0u4u4", 100), ("wlp0s20f3", 600),
                               ("docker0", 0), ("virbr0", 0)])

    def test_parse_skips_down_routes_and_malformed_lines(self):
        from nids.netiface import parse_default_routes
        text = (
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
            "wlp0s20f3\t00000000\t0101680A\t0002\t0\t0\t600\t00000000\n"   # no RTF_UP
            "enp0s20f0u4u4\t0001760A\t00000000\t0001\t0\t0\t100\t00FFFFFF\n"  # not default
            "shortline\n"
            "x\tzzzzzzzz\t00000000\t0001\t0\t0\tnotmetric\t00000000\n"
        )
        self.assertEqual(parse_default_routes(text), [])

    def test_pick_prefers_lowest_metric(self):
        from nids.netiface import parse_default_routes, pick_iface
        self.assertEqual(pick_iface(parse_default_routes(ROUTE_SAMPLE)),
                         "enp0s20f0u4u4")

    def test_pick_excludes_virtual_container_interfaces(self):
        from nids.netiface import pick_iface
        routes = [("docker0", 0), ("br-abc123", 0), ("virbr0", 0),
                  ("veth9f2c1a", 0), ("vnet0", 0), ("lo", 0),
                  ("enp0s20f0u4u4", 100)]
        self.assertEqual(pick_iface(routes), "enp0s20f0u4u4")
        self.assertIsNone(pick_iface(routes[:6]),
                          "only virtual candidates -> None")

    def test_pick_excludes_vpn_tunnels(self):
        """2026-10-07 review fix: a VPN's lower-metric default route
        must never move the capture onto decrypted tunnel traffic."""
        from nids.netiface import pick_iface
        routes = [("tun0", 50), ("tap0", 50), ("wg0", 50),
                  ("tailscale0", 50), ("ztabcdef12", 50),
                  ("enp0s20f0u4u4", 100)]
        self.assertEqual(pick_iface(routes), "enp0s20f0u4u4")
        self.assertIsNone(pick_iface(routes[:5]),
                          "only tunnel candidates -> None")

    def test_pick_tie_broken_by_name(self):
        from nids.netiface import pick_iface
        self.assertEqual(
            pick_iface([("wlp0s20f3", 100), ("enp0s20f0u4u4", 100)]),
            "enp0s20f0u4u4")
        self.assertEqual(
            pick_iface([("wlp0s20f3", 600), ("enp0s20f0u4u4", 600)]),
            "enp0s20f0u4u4")

    def test_pick_empty_or_none(self):
        from nids.netiface import pick_iface
        self.assertIsNone(pick_iface([]))
        self.assertIsNone(pick_iface(None))
        self.assertIsNone(pick_iface([("docker0", 0)]))

    def test_parse_malformed_text_is_empty(self):
        from nids.netiface import parse_default_routes, pick_iface
        for garbage in ("", "not a route table\n", "\x00\x01\x02"):
            with self.subTest(garbage):
                self.assertEqual(parse_default_routes(garbage), [])
                self.assertIsNone(pick_iface(
                    parse_default_routes(garbage)))

    def test_resolve_reads_proc_sample(self):
        import nids.netiface as ni
        with tempfile.TemporaryDirectory() as td:
            route_file = Path(td) / "route"
            route_file.write_text(ROUTE_SAMPLE)
            self.assertEqual(
                ni.resolve_default_iface(str(route_file)),
                "enp0s20f0u4u4")
            route_file.write_text("Iface\tDestination\tGateway \tFlags"
                                  "\tRefCnt\tUse\tMetric\tMask\n")
            self.assertIsNone(ni.resolve_default_iface(str(route_file)))

    def test_resolve_never_raises(self):
        import nids.netiface as ni
        self.assertIsNone(ni.resolve_default_iface(
            "/nonexistent/nids-test/route"))
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(
                ni.resolve_default_iface(td))     # a directory: OSError


# ------------------------------------------------------- follow watcher


class _WatcherHarness:
    """A watcher fed a scripted resolver sequence, stepped manually
    (check_once) — no threads, fully deterministic."""

    def __init__(self, responses, current="wlp0s20f3"):
        from nids.netiface import IfaceFollowWatcher
        self.seq = iter(responses)
        self.run_stop = threading.Event()
        self.events = []
        self.w = IfaceFollowWatcher(
            current, 30.0, self.run_stop, self.events.append,
            runtime_version="V1.9",
            resolver=lambda: next(self.seq))


class IfaceFollowWatcherTest(unittest.TestCase):
    def test_two_consecutive_different_resolutions_switch(self):
        h = _WatcherHarness(["enp0s20f0u4u4", "enp0s20f0u4u4"])
        h.w.check_once()
        self.assertIsNone(h.w.switched_to)
        self.assertFalse(h.run_stop.is_set())
        self.assertEqual(h.events, [])           # debounced: no event yet
        h.w.check_once()
        self.assertEqual(h.w.switched_to, "enp0s20f0u4u4")
        self.assertTrue(h.run_stop.is_set())
        self.assertEqual(h.events, [
            {"type": "iface_changed", "from": "wlp0s20f3",
             "to": "enp0s20f0u4u4", "runtime_version": "V1.9"}])

    def test_one_flap_does_not_switch(self):
        h = _WatcherHarness(["enp0s20f0u4u4", "wlp0s20f3"])
        h.w.check_once()
        h.w.check_once()
        self.assertIsNone(h.w.switched_to)
        self.assertFalse(h.run_stop.is_set())
        self.assertEqual(h.events, [])

    def test_none_never_switches_and_resets_debounce(self):
        h = _WatcherHarness([None, None, "enp0s20f0u4u4", None,
                             "enp0s20f0u4u4", "enp0s20f0u4u4"])
        for _ in range(4):
            h.w.check_once()
        self.assertIsNone(h.w.switched_to,
                          "a None between flaps resets the debounce")
        self.assertEqual(h.events, [])
        h.w.check_once()                          # candidate again
        h.w.check_once()                          # confirmed -> switch
        self.assertEqual(h.w.switched_to, "enp0s20f0u4u4")
        self.assertTrue(h.run_stop.is_set())

    def test_resolver_exception_is_none_never_raises(self):
        def _boom():
            raise OSError("procfs gone")
        from nids.netiface import IfaceFollowWatcher
        w = IfaceFollowWatcher("wlp0s20f3", 30.0, threading.Event(),
                               lambda e: None, runtime_version="V1.9",
                               resolver=_boom)
        w.check_once()                            # must not raise
        self.assertIsNone(w.switched_to)

    def test_switched_watcher_is_done(self):
        h = _WatcherHarness(["enp0s20f0u4u4"] * 5)
        h.w.check_once()
        h.w.check_once()
        first_event = list(h.events)
        h.w.check_once()                          # after a switch: no-op
        self.assertEqual(h.events, first_event)


# ------------------------------------------------------------- CLI live


class CliAutoIface(unittest.TestCase):
    def _live_args(self, out, iface="lo", **kw):
        ns = argparse.Namespace(
            iface=iface, pcap_stream=None, capture_file=None,
            eve="unused.json", out=str(out), record_features=False,
            checkpoint_s=60, known_resolvers=None, triage=None,
            syslog=None, gate_mm_floor=None, gate_mcast=False,
            gate_mode=None)
        for k, v in kw.items():
            setattr(ns, k, v)
        return ns

    def test_auto_without_default_iface_exits_2_before_run_dir(self):
        import nids.cli as cli
        import nids.netiface as netiface
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   return_value=object()), \
                 mock.patch("signal.signal"), \
                 mock.patch.object(netiface, "resolve_default_iface",
                                   return_value=None), \
                 contextlib.redirect_stderr(err):
                rc = cli.cmd_live(self._live_args(td, iface="auto"))
            self.assertEqual(rc, 2)
            self.assertIn("nids: -i auto: no default-route interface",
                          err.getvalue())
            self.assertEqual(list(Path(td).iterdir()), [],
                             "exit 2 must not litter a run dir")

    def test_follow_s_without_auto_refused_before_scorer_load(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            args = self._live_args(td, iface="wlp0s20f3",
                                   iface_follow_s=30.0)
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")), \
                 contextlib.redirect_stderr(err):
                rc = cli.cmd_live(args)
            self.assertEqual(rc, 2)
            self.assertIn("--iface-follow-s", err.getvalue())

    def test_negative_or_nan_follow_s_refused(self):
        import nids.cli as cli
        # inf: 2026-10-07 review fix — Event.wait(inf) raised
        # OverflowError and silently killed the follow watcher
        for bad in (-5.0, float("nan"), float("inf")):
            with self.subTest(bad):
                with tempfile.TemporaryDirectory() as td:
                    err = io.StringIO()
                    args = self._live_args(td, iface="auto",
                                           iface_follow_s=bad)
                    with mock.patch.object(cli, "_scorer",
                                           side_effect=AssertionError(
                                               "scorer loaded!")), \
                         contextlib.redirect_stderr(err):
                        rc = cli.cmd_live(args)
                    self.assertEqual(rc, 2)
                    self.assertIn("--iface-follow-s", err.getvalue())

    def test_switch_returns_75_and_passes_auto_meta(self):
        import nids.cli as cli
        import nids.netiface as netiface
        import nids.runtime as runtime_mod
        with tempfile.TemporaryDirectory() as td:
            report = {"capture": {"iface": "wlp0s20f3", "mode": "auto",
                                  "follow_s": 30.0,
                                  "switched_to": "enp0s20f0u4u4"}}
            with mock.patch.object(cli, "_scorer",
                                   return_value=object()), \
                 mock.patch("signal.signal"), \
                 mock.patch.object(netiface, "resolve_default_iface",
                                   return_value="wlp0s20f3"), \
                 mock.patch.object(runtime_mod, "run_live_mode",
                                   return_value=report) as rlm:
                rc = cli.cmd_live(self._live_args(td, iface="auto"))
            self.assertEqual(rc, 75)
            meta = rlm.call_args.kwargs["iface_meta"]
            self.assertEqual(meta["iface"], "wlp0s20f3")
            self.assertEqual(meta["mode"], "auto")
            self.assertEqual(meta["follow_s"], 30.0,
                             "-i auto defaults --iface-follow-s to 30")

    def test_no_switch_returns_0(self):
        import nids.cli as cli
        import nids.runtime as runtime_mod
        with tempfile.TemporaryDirectory() as td:
            report = {"capture": {"iface": "wlp0s20f3", "mode": "auto",
                                  "follow_s": 0.0,
                                  "switched_to": None}}
            with mock.patch.object(cli, "_scorer",
                                   return_value=object()), \
                 mock.patch("signal.signal"), \
                 mock.patch.object(runtime_mod, "run_live_mode",
                                   return_value=report):
                rc = cli.cmd_live(self._live_args(td, iface="auto"))
            self.assertEqual(rc, 0)

    def test_explicit_iface_report_without_switch_returns_0(self):
        import nids.cli as cli
        import nids.runtime as runtime_mod
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(cli, "_scorer",
                                   return_value=object()), \
                 mock.patch("signal.signal"), \
                 mock.patch.object(runtime_mod, "run_live_mode",
                                   return_value={"mode": "live"}) as rlm:
                rc = cli.cmd_live(self._live_args(td, iface="wlp0s20f3"))
            self.assertEqual(rc, 0)
            meta = rlm.call_args.kwargs["iface_meta"]
            self.assertEqual(meta["mode"], "explicit")
            self.assertEqual(meta["follow_s"], 0.0,
                             "explicit -i never follows")

    def test_explicit_iface_never_returns_75(self):
        """The never-75 half of the explicit -i law (CONTRACTS §8.3):
        even a report that somehow carries capture.switched_to must
        not turn an explicit -i run into a restart loop."""
        import nids.cli as cli
        import nids.runtime as runtime_mod
        with tempfile.TemporaryDirectory() as td:
            report = {"capture": {"iface": "wlp0s20f3", "mode": "auto",
                                  "follow_s": 30.0,
                                  "switched_to": "enp0s20f0u4u4"}}
            with mock.patch.object(cli, "_scorer",
                                   return_value=object()), \
                 mock.patch("signal.signal"), \
                 mock.patch.object(runtime_mod, "run_live_mode",
                                   return_value=report):
                rc = cli.cmd_live(self._live_args(td, iface="wlp0s20f3"))
            self.assertEqual(rc, 0)

    def test_dead_producer_under_auto_returns_75(self):
        """2026-10-07 review fix: an -i auto run whose capture producer
        died (no operator stop — e.g. the USB adapter was unplugged
        before the follow debounce confirmed a move) exits 75 so
        systemd re-resolves; a clean 0 left the service stopped."""
        import nids.cli as cli
        import nids.netiface as netiface
        import nids.runtime as runtime_mod
        report = {"ingest": {"packets": 10, "interrupted": True,
                             "producer_exited": True},
                  "capture": {"iface": "enp0s20f0u4u4", "mode": "auto",
                              "follow_s": 30.0, "switched_to": None}}
        for iface, want in (("auto", 75), ("enp0s20f0u4u4", 0)):
            with self.subTest(iface=iface), \
                    tempfile.TemporaryDirectory() as td:
                with mock.patch.object(cli, "_scorer",
                                       return_value=object()), \
                     mock.patch("signal.signal"), \
                     mock.patch.object(netiface, "resolve_default_iface",
                                       return_value="enp0s20f0u4u4"), \
                     mock.patch.object(runtime_mod, "run_live_mode",
                                       return_value=report):
                    rc = cli.cmd_live(self._live_args(td, iface=iface))
                self.assertEqual(rc, want)

    def test_operator_stop_under_auto_returns_0(self):
        """Control: producer_exited is False on an operator stop (the
        capture layer excludes stop-initiated exits) -> clean 0."""
        import nids.cli as cli
        import nids.netiface as netiface
        import nids.runtime as runtime_mod
        report = {"ingest": {"packets": 10, "interrupted": True,
                             "producer_exited": False},
                  "capture": {"iface": "enp0s20f0u4u4", "mode": "auto",
                              "follow_s": 30.0, "switched_to": None}}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(cli, "_scorer",
                                   return_value=object()), \
                 mock.patch("signal.signal"), \
                 mock.patch.object(netiface, "resolve_default_iface",
                                   return_value="enp0s20f0u4u4"), \
                 mock.patch.object(runtime_mod, "run_live_mode",
                                   return_value=report):
                rc = cli.cmd_live(self._live_args(td, iface="auto"))
            self.assertEqual(rc, 0)

    def test_iface_command_prints_resolution(self):
        import nids.cli as cli
        import nids.netiface as netiface
        out = io.StringIO()
        with mock.patch.object(netiface, "resolve_default_iface",
                               return_value="enp0s20f0u4u4"), \
             contextlib.redirect_stdout(out):
            rc = cli.cmd_iface(argparse.Namespace())
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue(), "enp0s20f0u4u4\n")

    def test_iface_command_exit_1_when_none(self):
        import nids.cli as cli
        import nids.netiface as netiface
        err = io.StringIO()
        with mock.patch.object(netiface, "resolve_default_iface",
                               return_value=None), \
             contextlib.redirect_stderr(err):
            rc = cli.cmd_iface(argparse.Namespace())
        self.assertEqual(rc, 1)
        self.assertIn("nids: no default-route interface", err.getvalue())


# ----------------------------------------------- run_live_mode wiring


class _MetaScorer:
    features = ["f1"]
    model_set = {"payload_sha256": "stub",
                 "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}
    ref_fused = [0.0]

    def score_row(self, x):     # never called (no flows in these runs)
        raise AssertionError("no flow is scored here")


class _MetaTeacher:
    degraded = False
    alerts = []
    warning = None

    def start(self):
        pass

    def stop(self):
        pass

    def join(self, timeout=None):
        pass

    def correlate(self, flows):
        return {}


def _run_live_with_meta(td, iface_meta, preset_stop=True):
    """run_live_mode in a thread with the capture producer mocked out
    (same pattern as tests/test_p0_hardening.py's preset-stop test).
    The mocked run_live blocks on the run's stop event, so the run ends
    only when the preset stop fires or the follow watcher stops it."""
    import nids.capture as capture_mod
    from nids.runtime import run_live_mode

    def fake_run_live(iface, pcap_stream, on_flow, stop_event, **kw):
        stop_event.wait(10.0)
        return {"packets": 0}

    stop = threading.Event()
    if preset_stop:
        stop.set()
    out = {}
    with contextlib.redirect_stdout(io.StringIO()):
        with mock.patch.object(capture_mod, "run_live", fake_run_live), \
             mock.patch("signal.signal"):
            t = threading.Thread(
                target=lambda: out.update(
                    report=run_live_mode(
                        "lo", None, str(td), _MetaScorer(), "unused-eve",
                        teacher=_MetaTeacher(), stop_event=stop,
                        iface_meta=iface_meta)),
                daemon=True)
            t.start()
            t.join(timeout=30.0)
    return out, t


class RunLiveModeIfaceMeta(unittest.TestCase):
    def test_auto_meta_writes_event_and_capture_block(self):
        with tempfile.TemporaryDirectory() as td:
            out, t = _run_live_with_meta(
                td, {"iface": "lo", "mode": "auto", "follow_s": 0})
            self.assertFalse(t.is_alive(), "run did not stop cleanly")
            report = out["report"]
            self.assertEqual(report["capture"],
                             {"iface": "lo", "mode": "auto",
                              "follow_s": 0, "switched_to": None})
            evs = _jsonl(Path(td) / "loop_events.jsonl")
            self.assertEqual(evs[0], {
                "type": "iface_selected", "iface": "lo", "mode": "auto",
                "runtime_version": "V1.9"})

    def test_explicit_meta_event_but_no_capture_block(self):
        with tempfile.TemporaryDirectory() as td:
            out, t = _run_live_with_meta(
                td, {"iface": "lo", "mode": "explicit", "follow_s": 0})
            self.assertFalse(t.is_alive())
            self.assertNotIn("capture", out["report"],
                             "explicit -i keeps the report byte-identical")
            evs = _jsonl(Path(td) / "loop_events.jsonl")
            self.assertEqual(evs[0]["type"], "iface_selected")
            self.assertEqual(evs[0]["mode"], "explicit")

    def test_no_meta_stays_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            out, t = _run_live_with_meta(td, None)
            self.assertFalse(t.is_alive())
            self.assertNotIn("capture", out["report"])
            evs = _jsonl(Path(td) / "loop_events.jsonl")
            self.assertEqual(
                [e for e in evs if e.get("type") == "iface_selected"], [])

    def test_follow_watcher_switch_stops_run_cleanly(self):
        # A scripted resolver (NOT the real /proc/net/route) keeps this
        # deterministic on hosts whose links flap or are absent.
        import nids.netiface as netiface
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(netiface, "resolve_default_iface",
                                   return_value="enp0s20f0u4u4"):
                out, t = _run_live_with_meta(
                    td, {"iface": "lo", "mode": "auto",
                         "follow_s": 0.05},
                    preset_stop=False)
            self.assertFalse(
                t.is_alive(),
                "a confirmed iface move must end the run through the "
                "clean stop path")
            report = out.get("report") or {}
            self.assertIsNotNone(
                report.get("capture"),
                "the switched run still writes its capture block")
            self.assertIsNotNone(report["capture"]["switched_to"],
                                 "the switch was recorded")
            evs = _jsonl(Path(td) / "loop_events.jsonl")
            changed = [e for e in evs
                       if e.get("type") == "iface_changed"]
            self.assertEqual(len(changed), 1)
            self.assertEqual(changed[0]["from"], "lo")
            self.assertEqual(changed[0]["to"],
                             report["capture"]["switched_to"])
            self.assertTrue((Path(td) / "live_report.json").is_file(),
                            "clean path: final report is on disk")


# ------------------------------------------------- doctor consistency


def _eve_line(ts, iface):
    return json.dumps({"timestamp": ts, "event_type": "flow",
                       "in_iface": iface})


def _eve_ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _setup_run(td, iface="wlp0s20f3", name="run-x"):
    runs = Path(td) / "runs"
    run_dir = runs / name
    run_dir.mkdir(parents=True)
    (runs / "latest.json").write_text(json.dumps(
        {"run_id": run_dir.name, "run_dir": str(run_dir.resolve()),
         "mode": "live", "started_utc": "now"}))
    (run_dir / "loop_events.jsonl").write_text(
        json.dumps({"type": "iface_selected", "iface": iface,
                    "mode": "auto", "runtime_version": "V1.9"}) + "\n")
    return runs, run_dir


class DoctorIfaceConsistency(unittest.TestCase):
    def _consistency(self, td, eve_lines, run_iface="wlp0s20f3"):
        from nids.health import _teacher_iface_consistency
        runs, run_dir = _setup_run(td, iface=run_iface)
        eve = Path(td) / "eve.json"
        eve.write_text("".join(l + "\n" for l in eve_lines))
        return _teacher_iface_consistency(run_dir, eve)

    def test_pass_when_dominant_matches_and_fresh(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            item = self._consistency(td, [
                _eve_line(_eve_ts(now - timedelta(seconds=3)),
                          "wlp0s20f3"),
                _eve_line(_eve_ts(now - timedelta(seconds=1)),
                          "wlp0s20f3")])
        self.assertEqual(item["verdict"], "PASS")
        self.assertEqual(item["run_iface"], "wlp0s20f3")
        self.assertEqual(item["dominant_iface"], "wlp0s20f3")
        self.assertEqual(item["eve_interfaces"], {"wlp0s20f3": 2})
        self.assertLess(item["eve_age_s"], 120)

    def test_warn_on_dominant_mismatch(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            item = self._consistency(td, [
                _eve_line(_eve_ts(now - timedelta(seconds=3)),
                          "wlp0s20f3"),
                _eve_line(_eve_ts(now - timedelta(seconds=2)),
                          "enp0s20f0u4u4"),
                _eve_line(_eve_ts(now - timedelta(seconds=1)),
                          "enp0s20f0u4u4")])
        self.assertEqual(item["verdict"], "WARN")
        self.assertEqual(item["dominant_iface"], "enp0s20f0u4u4")
        self.assertIn("enp0s20f0u4u4", item["reason"])

    def test_warn_on_stale_eve(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            item = self._consistency(td, [
                _eve_line(_eve_ts(now - timedelta(seconds=300)),
                          "wlp0s20f3")])
        self.assertEqual(item["verdict"], "WARN")
        self.assertGreaterEqual(item["eve_age_s"], 120)
        self.assertIn("old", item["reason"])

    def test_not_applicable_without_iface_event_or_eve(self):
        from nids.health import _teacher_iface_consistency
        with tempfile.TemporaryDirectory() as td:
            runs, run_dir = _setup_run(td)
            (run_dir / "loop_events.jsonl").unlink()
            eve = Path(td) / "eve.json"
            eve.write_text(_eve_line(_eve_ts(datetime.now(timezone.utc)),
                                     "wlp0s20f3") + "\n")
            self.assertIsNone(
                _teacher_iface_consistency(run_dir, eve),
                "a pre-V1.10 run adds no item (output unchanged)")
            _, run_dir2 = _setup_run(td, name="run-y")
            self.assertIsNone(
                _teacher_iface_consistency(run_dir2,
                                           Path(td) / "missing.json"))

    def test_eve_tail_is_bounded_and_takes_the_last_lines(self):
        from nids.health import EVE_TAIL_LINES, _eve_iface_tail
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            with open(eve, "w") as fh:
                for i in range(EVE_TAIL_LINES + 500):
                    fh.write(_eve_line(_eve_ts(
                        datetime.now(timezone.utc)), f"iface{i}") + "\n")
            counts, newest = _eve_iface_tail(eve)
            self.assertLessEqual(sum(counts.values()), EVE_TAIL_LINES)
            self.assertNotIn("iface0", counts)
            self.assertIn(f"iface{EVE_TAIL_LINES + 499}", counts)
            self.assertIsNotNone(newest)

    def test_health_report_carries_the_item_and_formats_it(self):
        from nids.health import format_health, health_report
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            runs, run_dir = _setup_run(td, iface="enp0s20f0u4u4")
            eve = Path(td) / "eve.json"
            eve.write_text(_eve_line(_eve_ts(now - timedelta(seconds=5)),
                                     "enp0s20f0u4u4") + "\n")
            report = health_report(product_root=PRODUCT, out_dir=runs,
                                   eve_path=str(eve))
            item = report.get("teacher_iface_consistency")
            self.assertIsNotNone(item)
            self.assertEqual(item["verdict"], "PASS")
            formatted = format_health(report)
            self.assertIn("teacher_iface:       PASS", formatted)
            self.assertIn("enp0s20f0u4u4", formatted)

    def test_existing_doctor_items_unchanged_without_the_item(self):
        from nids.health import format_health, health_report
        with tempfile.TemporaryDirectory() as td:
            report = health_report(product_root=PRODUCT)
            self.assertNotIn("teacher_iface_consistency", report)
            self.assertNotIn("teacher_iface", format_health(report))


# ------------------------------------------------- dispatcher script


class DispatcherScript(unittest.TestCase):
    SYSCONFIG_ORIG = ('# suricata sysconfig\n'
                      'OPTIONS="--pidfile /var/run/suricata.pid'
                      ' -i wlp0s20f3 --user suricata"\n')

    ROUTES_USB = ("default via 10.118.1.1 dev enp0s20f0u4u4 proto dhcp"
                  " src 10.118.1.91 metric 100\n"
                  "default via 10.104.1.1 dev wlp0s20f3 proto dhcp"
                  " src 10.104.1.253 metric 600\n")
    ROUTES_WIFI = ("default via 10.104.1.1 dev wlp0s20f3 proto dhcp"
                   " src 10.104.1.253 metric 600\n")
    ROUTES_DOCKER = ("default dev docker0 metric 0\n"
                     "default via 10.118.1.1 dev enp0s20f0u4u4"
                     " metric 100\n")

    def _sandbox(self):
        td = Path(tempfile.mkdtemp(prefix="nids-dispatcher-"))
        self.addCleanup(shutil.rmtree, td, ignore_errors=True)
        bin_dir = td / "bin"
        bin_dir.mkdir()
        (bin_dir / "ip").write_text(
            "#!/bin/sh\ncase \"$*\" in\n"
            "  *route*) printf '%s' \"$STUB_IP_ROUTES\" ;;\n"
            "  *addr*) printf '%s' \"${STUB_IP_ADDRS:-}\" ;;\n"
            "esac\n")
        (bin_dir / "systemctl").write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> "
            "\"$STUB_SYSTEMCTL_LOG\"\n")
        (bin_dir / "logger").write_text("#!/bin/sh\nexit 0\n")
        for name in ("ip", "systemctl", "logger"):
            (bin_dir / name).chmod(0o755)
        syscfg = td / "suricata"
        syscfg.write_text(self.SYSCONFIG_ORIG)
        return td, bin_dir, syscfg

    def _run(self, td, bin_dir, syscfg, routes, action="up",
             dry_run=False, addrs=""):
        env = os.environ.copy()
        env["STUB_IP_ADDRS"] = addrs
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
        env["SURICATA_SYSCONFIG"] = str(syscfg)
        env["STUB_IP_ROUTES"] = routes
        env["STUB_SYSTEMCTL_LOG"] = str(td / "systemctl.log")
        env["SURICATA_IFACE_DRY_RUN"] = "1" if dry_run else "0"
        return subprocess.run(
            ["/bin/sh", str(DISPATCHER), "enp0s20f0u4u4", action],
            env=env, capture_output=True, text=True, timeout=30)

    def test_replaces_only_the_i_token_keeps_other_flags(self):
        td, bin_dir, syscfg = self._sandbox()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            syscfg.read_text(),
            '# suricata sysconfig\n'
            'OPTIONS="--pidfile /var/run/suricata.pid'
            ' -i enp0s20f0u4u4 --user suricata"\n')
        orig = syscfg.with_name(syscfg.name + ".orig")
        self.assertTrue(orig.is_file())
        self.assertEqual(orig.read_text(), self.SYSCONFIG_ORIG)
        self.assertIn("restart suricata",
                      (td / "systemctl.log").read_text())

    def test_noop_when_unchanged(self):
        td, bin_dir, syscfg = self._sandbox()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_WIFI)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(syscfg.read_text(), self.SYSCONFIG_ORIG)
        self.assertFalse((td / "systemctl.log").exists(),
                         "unchanged: no restart")
        self.assertFalse(
            syscfg.with_name(syscfg.name + ".orig").exists())

    def test_orig_backup_created_once(self):
        td, bin_dir, syscfg = self._sandbox()
        self._run(td, bin_dir, syscfg, self.ROUTES_USB)
        self._run(td, bin_dir, syscfg, self.ROUTES_USB)   # now a no-op
        orig = syscfg.with_name(syscfg.name + ".orig")
        self.assertEqual(orig.read_text(), self.SYSCONFIG_ORIG)
        self.assertEqual((td / "systemctl.log").read_text()
                         .count("restart suricata"), 1)

    def test_single_quoted_options_preserved(self):
        sysconfig_single = ("OPTIONS='--pidfile /var/run/suricata.pid"
                            " -i wlp0s20f3 --user suricata'\n")
        td, bin_dir, syscfg = self._sandbox()
        syscfg.write_text(sysconfig_single)
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            syscfg.read_text(),
            "OPTIONS='--pidfile /var/run/suricata.pid"
            " -i enp0s20f0u4u4 --user suricata'\n")

    def test_ignores_docker0(self):
        td, bin_dir, syscfg = self._sandbox()
        self._run(td, bin_dir, syscfg, self.ROUTES_DOCKER)
        self.assertIn("-i enp0s20f0u4u4", syscfg.read_text())
        self.assertNotIn("-i docker0", syscfg.read_text())

    def test_ignores_vpn_tunnel(self):
        """2026-10-07 review fix: same tunnel exclusions as netiface."""
        td, bin_dir, syscfg = self._sandbox()
        self._run(td, bin_dir, syscfg,
                  "default dev tun0 proto static scope link metric 50\n"
                  "default dev wg0 metric 40\n" + self.ROUTES_USB)
        self.assertIn("-i enp0s20f0u4u4", syscfg.read_text())

    def test_unrewritable_options_never_restarts(self):
        """2026-10-07 review fix: a trailing comment after the quoted
        OPTIONS value hides the -i token from the rewrite — the file
        must stay untouched (no .orig) and suricata must NOT restart
        (it would stay on the old iface while logging a move, on every
        NM event)."""
        commented = ('OPTIONS="-i wlp0s20f3 --user suricata"'
                     ' # set by owner\n')
        td, bin_dir, syscfg = self._sandbox()
        syscfg.write_text(commented)
        for _ in range(2):
            r = self._run(td, bin_dir, syscfg, self.ROUTES_USB)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(syscfg.read_text(), commented)
        self.assertFalse((td / "systemctl.log").exists(),
                         "nothing rewritten: no restart")
        self.assertFalse(
            syscfg.with_name(syscfg.name + ".orig").exists())
        self.assertEqual(
            sorted(x.name for x in td.iterdir()),
            ["bin", "suricata"], "no tmp file left behind")

    def test_sysconfig_is_parsed_never_sourced(self):
        """2026-10-07 review fix: the root hook reads OPTIONS as text.
        Sourcing executed the file under set -eu — an unset variable
        aborted the hook silently, and any command in it ran as root."""
        td, bin_dir, syscfg = self._sandbox()
        marker = td / "executed"
        syscfg.write_text(
            'touch "%s"\n'
            'OPTIONS="-i wlp0s20f3 --user $UNSET_VAR suricata"\n'
            % marker)
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(marker.exists(), "sysconfig content executed")
        self.assertEqual(
            syscfg.read_text(),
            'touch "%s"\n'
            'OPTIONS="-i enp0s20f0u4u4 --user $UNSET_VAR suricata"\n'
            % marker)
        self.assertIn("restart suricata",
                      (td / "systemctl.log").read_text())

    def test_exclusion_globs_never_expand_against_cwd(self):
        """set -f: a file named like an exclusion pattern match in the
        hook's working directory must not change the exclusion list."""
        td, bin_dir, syscfg = self._sandbox()
        (td / "docker0").write_text("")      # would glob docker* -> docker0
        env = os.environ.copy()
        env.update({"PATH": f"{bin_dir}:{env.get('PATH', '')}",
                    "SURICATA_SYSCONFIG": str(syscfg),
                    "STUB_IP_ROUTES": "default dev dockerX metric 0\n"
                                      + self.ROUTES_USB,
                    "STUB_SYSTEMCTL_LOG": str(td / "systemctl.log"),
                    "SURICATA_IFACE_DRY_RUN": "0"})
        r = subprocess.run(["/bin/sh", str(DISPATCHER), "x", "up"],
                           env=env, cwd=td, capture_output=True,
                           text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("-i enp0s20f0u4u4", syscfg.read_text())

    def test_no_default_iface_is_a_noop(self):
        td, bin_dir, syscfg = self._sandbox()
        r = self._run(td, bin_dir, syscfg, "")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(syscfg.read_text(), self.SYSCONFIG_ORIG)
        self.assertFalse((td / "systemctl.log").exists())

    def test_dry_run_prints_the_restart_without_running_it(self):
        td, bin_dir, syscfg = self._sandbox()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB, dry_run=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("restart", r.stdout)
        self.assertFalse((td / "systemctl.log").exists(),
                         "dry run: systemctl never invoked")
        self.assertIn("-i enp0s20f0u4u4", syscfg.read_text())

    def test_ignored_actions_exit_cleanly(self):
        td, bin_dir, syscfg = self._sandbox()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB,
                      action="hostname")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(syscfg.read_text(), self.SYSCONFIG_ORIG)

    # ---- HOME_NET follower (2026-10-15, opt-in NIDS_HOME_NET=self)

    HN = "--set vars.address-groups.HOME_NET="
    ADDR_91 = ("4: enp0s20f0u4u4    inet 10.118.1.91/24 brd 10.118.1.255"
               " scope global dynamic noprefixroute enp0s20f0u4u4\n")

    def _homenet_sandbox(self, options):
        td, bin_dir, syscfg = self._sandbox()
        syscfg.write_text('NIDS_HOME_NET=self\nOPTIONS="%s"\n' % options)
        return td, bin_dir, syscfg

    def test_homenet_off_without_the_opt_in_line(self):
        td, bin_dir, syscfg = self._sandbox()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB,
                      addrs=self.ADDR_91)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("HOME_NET", syscfg.read_text())

    def test_homenet_added_with_the_iface_move(self):
        td, bin_dir, syscfg = self._homenet_sandbox(
            "-i wlp0s20f3 --user suricata")
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB,
                      addrs=self.ADDR_91)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            syscfg.read_text(),
            'NIDS_HOME_NET=self\nOPTIONS="-i enp0s20f0u4u4 --user suricata '
            + self.HN + '[10.118.1.91]"\n')
        self.assertEqual((td / "systemctl.log").read_text()
                         .count("restart suricata"), 1)

    def test_homenet_address_change_on_same_iface_restarts(self):
        td, bin_dir, syscfg = self._homenet_sandbox(
            "-i enp0s20f0u4u4 " + self.HN + "[10.118.1.50] --user suricata")
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB,
                      action="dhcp4-change", addrs=self.ADDR_91)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            syscfg.read_text(),
            'NIDS_HOME_NET=self\nOPTIONS="-i enp0s20f0u4u4 '
            + self.HN + '[10.118.1.91] --user suricata"\n')
        self.assertIn("restart suricata",
                      (td / "systemctl.log").read_text())

    def test_homenet_unchanged_is_a_noop(self):
        opts = "-i enp0s20f0u4u4 --user suricata " + self.HN + "[10.118.1.91]"
        td, bin_dir, syscfg = self._homenet_sandbox(opts)
        before = syscfg.read_text()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB,
                      addrs=self.ADDR_91)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(syscfg.read_text(), before)
        self.assertFalse((td / "systemctl.log").exists())

    def test_homenet_kept_when_the_iface_has_no_ipv4(self):
        opts = "-i enp0s20f0u4u4 " + self.HN + "[10.118.1.91]"
        td, bin_dir, syscfg = self._homenet_sandbox(opts)
        before = syscfg.read_text()
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB, addrs="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(syscfg.read_text(), before)
        self.assertFalse((td / "systemctl.log").exists())

    def test_homenet_lists_every_ipv4_of_the_iface(self):
        td, bin_dir, syscfg = self._homenet_sandbox("-i enp0s20f0u4u4")
        two = self.ADDR_91 + ("4: enp0s20f0u4u4    inet 10.118.1.92/24"
                              " scope global secondary enp0s20f0u4u4\n")
        r = self._run(td, bin_dir, syscfg, self.ROUTES_USB, addrs=two)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.HN + "[10.118.1.91,10.118.1.92]",
                      syscfg.read_text())

    def test_script_is_executable_and_sets_strict_mode(self):
        st = DISPATCHER.stat()
        self.assertTrue(st.st_mode & stat.S_IXUSR,
                        "dispatcher must be executable")
        text = DISPATCHER.read_text()
        self.assertTrue(text.startswith("#!"))
        self.assertIn("set -eu", text.splitlines()[1]
                      if len(text.splitlines()) > 1 else "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
