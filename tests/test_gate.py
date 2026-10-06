"""V1.10 D37/D38 incident gate verification suite.

Covers the post-detection incident gate (nids/gate.py): constructor
refusals, both rule match laws (D37 multimodz corroboration floor,
D38 multicast/broadcast), the ioc bypass and the deterministic
both-rules order, the Pipeline wiring (shadow/enforce, the
byte-identical-when-off law, decisions.jsonl never altered,
correlation still sees everything) and the CLI --gate-* startup
refusals plus the read-only gate-sim command.

Safety posture: the detector is never touched — every test here
guards one of the hard rails (the 0.97 floor ceiling, the ioc
bypass, decisions.jsonl byte-identity, gate.jsonl absent when off).
"""
import argparse
import contextlib
import gzip
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

PRODUCT = Path(__file__).resolve().parent.parent
TODAY = date(2026, 9, 29)


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def _rec(verdict="attack", fused=0.6, fusion_pred=True, core_alert=False,
         reason=None, dst="10.9.9.9", dport="443", proto="tcp",
         src="10.0.0.1", key="k1", ts="1000.0", **attrs_override):
    if reason is None:
        reason = ("specialist_multimodz"
                  if fusion_pred and not core_alert
                  else "core_threshold" if fusion_pred
                  else "confident_normal")
    attrs = {"src_ip": src, "src_port": "40000", "dst_ip": dst,
             "dst_port": dport, "protocol": proto}
    attrs.update(attrs_override)
    return {"type": "decision", "key": key, "ts": ts, "verdict": verdict,
            "fused": fused, "fusion_pred": fusion_pred,
            "core_alert": core_alert, "reason": reason, "attrs": attrs}


# ------------------------------------------------- constructor refusals


class GateConfigRefusals(unittest.TestCase):
    """Every bad gate option raises GateConfigError (a ValueError) —
    startup fails loudly, never silently widens or disables a rule."""

    def test_floor_above_ceiling_refused(self):
        from nids.gate import MM_FLOOR_CEILING, GateConfigError
        self.assertEqual(MM_FLOOR_CEILING, 0.97)
        for bad in (0.98, 0.971, 1.0):
            with self.subTest(bad):
                with self.assertRaises(GateConfigError):
                    from nids.gate import IncidentGate
                    IncidentGate(mm_floor=bad, mcast=True)

    def test_ceiling_itself_loads(self):
        from nids.gate import IncidentGate
        g = IncidentGate(mm_floor=0.97)          # boundary: must NOT raise
        self.assertEqual(g.summary()["rules"]["mm_floor"], 0.97)

    def test_zero_negative_nan_inf_refused(self):
        from nids.gate import GateConfigError, IncidentGate
        for bad in (0, 0.0, -0.5, float("nan"), float("inf"),
                    float("-inf")):
            with self.subTest(bad):
                with self.assertRaises(GateConfigError):
                    IncidentGate(mm_floor=bad, mcast=True)

    def test_bad_mode_refused(self):
        from nids.gate import GateConfigError, IncidentGate
        for bad in ("block", "ENFORCE", "", None):
            with self.subTest(bad):
                with self.assertRaises(GateConfigError):
                    IncidentGate(mm_floor=0.9, mcast=True, mode=bad)

    def test_no_rule_enabled_refused(self):
        from nids.gate import GateConfigError, IncidentGate
        for kwargs in ({}, {"mm_floor": None}, {"mcast": False},
                       {"mode": "enforce"}):
            with self.subTest(kwargs):
                with self.assertRaises(GateConfigError):
                    IncidentGate(**kwargs)

    def test_error_message_names_parameter_and_ceiling(self):
        from nids.gate import GateConfigError, IncidentGate
        with self.assertRaises(GateConfigError) as cm:
            IncidentGate(mm_floor=0.99, mcast=True)
        msg = str(cm.exception)
        self.assertIn("mm_floor", msg)
        self.assertIn("0.97", msg)


# -------------------------------------------------------------- D37


class GateD37(unittest.TestCase):
    """Multimodz corroboration floor: defined from the scorer signals
    (fusion_pred true AND core_alert false), never the reason string."""

    def _gate(self, floor=0.90):
        from nids.gate import IncidentGate
        return IncidentGate(mm_floor=floor)

    def test_multimodz_only_below_floor_matches(self):
        res = self._gate().evaluate(_rec(fused=0.6))
        self.assertEqual(res["rule"], "mm_floor")
        self.assertEqual(res["reason"],
                         "multimodz-only fused below corroboration "
                         "floor")

    def test_floor_boundary_equal_is_kept_just_below_drops(self):
        self.assertIsNone(self._gate().evaluate(_rec(fused=0.90)))
        self.assertIsNotNone(self._gate().evaluate(_rec(fused=0.8999)))

    def test_core_alert_never_dropped_even_with_low_fused(self):
        rec = _rec(fused=0.5, fusion_pred=True, core_alert=True,
                   reason="core_threshold")
        self.assertIsNone(self._gate().evaluate(rec))

    def test_normal_verdict_never_matched(self):
        rec = _rec(verdict="normal", fused=0.1, fusion_pred=False,
                   core_alert=False, reason="confident_normal")
        self.assertIsNone(self._gate().evaluate(rec))

    def test_degraded_escalation_signals_still_match(self):
        """The teacher is degraded and the reason string changed — the
        SIGNALS say multimodz-only, so the gate behaves identically."""
        rec = _rec(fused=0.5, reason="degraded_escalation")
        self.assertEqual(self._gate().evaluate(rec)["rule"], "mm_floor")

    def test_rule_disabled_matches_nothing(self):
        from nids.gate import IncidentGate
        g = IncidentGate(mcast=True)         # D37 off
        self.assertIsNone(g.evaluate(_rec(fused=0.1)))


# -------------------------------------------------------------- D38


class GateD38(unittest.TestCase):
    """LAN multicast/broadcast destinations (mcast rule, D38)."""

    def _gate(self):
        from nids.gate import IncidentGate
        return IncidentGate(mcast=True)      # D37 off: D38 in isolation

    def test_multicast_and_limited_broadcast_match(self):
        for dst in ("224.0.0.251", "239.255.255.250", "ff02::fb",
                    "255.255.255.255"):
            with self.subTest(dst):
                res = self._gate().evaluate(
                    _rec(dst=dst, dport="5353", proto="udp",
                         fused=0.99, fusion_pred=True, core_alert=True,
                         reason="core_threshold"))
                self.assertEqual(res["rule"], "mcast")
                self.assertEqual(res["reason"],
                                 "multicast/broadcast destination")

    def test_unicast_and_directed_broadcast_never_match(self):
        """x.x.x.255 is a valid host on anything wider than /24 — the
        directed-broadcast heuristic is deliberately NOT included."""
        for dst in ("192.168.1.255", "10.0.0.1", "10.9.9.9"):
            with self.subTest(dst):
                self.assertIsNone(self._gate().evaluate(_rec(dst=dst)))

    def test_unparsable_and_missing_dst_never_match(self):
        for bad in ("not-an-ip", "", None):
            with self.subTest(bad):
                rec = _rec(dst=bad)
                self.assertIsNone(self._gate().evaluate(rec))
        rec = _rec()                         # attrs without dst_ip
        del rec["attrs"]["dst_ip"]
        self.assertIsNone(self._gate().evaluate(rec))


# --------------------------------------------------- bypass + order


class GateBypassAndOrder(unittest.TestCase):
    def test_ioc_match_always_bypasses(self):
        """A triage IOC copy (reason ioc_match) is known-bad: never
        gated, even when BOTH rules would match its signals."""
        from nids.gate import IncidentGate
        g = IncidentGate(mm_floor=0.9, mcast=True)
        rec = _rec(reason="ioc_match", fused=0.5, dst="224.0.0.251",
                   dport="5353", proto="udp")
        self.assertIsNone(g.evaluate(rec))

    def test_known_bad_flag_bypasses(self):
        """2026-10-07 review fix: a decision the caller flags known_bad
        (triage matched an ioc entry on an ATTACK decision, which gets
        no ioc copy) is never gated, even when both rules match."""
        from nids.gate import IncidentGate
        g = IncidentGate(mm_floor=0.9, mcast=True)
        rec = _rec(fused=0.5, dst="224.0.0.251", dport="5353",
                   proto="udp")
        self.assertIsNotNone(g.evaluate(rec))
        self.assertIsNone(g.evaluate(rec, known_bad=True))

    def test_both_rules_mcast_wins(self):
        """Fixed deterministic order: the address-class rule (mcast)
        is reported when both rules match."""
        from nids.gate import IncidentGate
        g = IncidentGate(mm_floor=0.9, mcast=True)
        rec = _rec(fused=0.5, dst="224.0.0.251", dport="5353",
                   proto="udp")
        self.assertEqual(g.evaluate(rec)["rule"], "mcast")


# ------------------------------------------------------------ counters


class GateCounters(unittest.TestCase):
    def test_summary_shadow_counts_would_drop(self):
        from nids.gate import IncidentGate
        g = IncidentGate(mm_floor=0.9, mcast=True)
        g.record(g.evaluate(_rec(key="k1", fused=0.6)))       # mm_floor
        g.record(g.evaluate(_rec(key="k2", fused=0.99,
                                 core_alert=True,
                                 reason="core_threshold")))   # no match
        s = g.summary()
        self.assertEqual(set(s), {"mode", "rules", "would_drop",
                                  "evaluated_attacks"})
        self.assertEqual(s["mode"], "shadow")
        self.assertEqual(s["rules"], {"mm_floor": 0.9, "mcast": True})
        self.assertEqual(s["would_drop"], {"mm_floor": 1, "mcast": 0})
        self.assertEqual(s["evaluated_attacks"], 2)

    def test_summary_enforce_names_the_counter_dropped(self):
        from nids.gate import IncidentGate
        g = IncidentGate(mm_floor=0.9, mode="enforce")
        g.record(g.evaluate(_rec(fused=0.6)))
        s = g.summary()
        self.assertNotIn("would_drop", s)
        self.assertEqual(s["dropped"], {"mm_floor": 1, "mcast": 0})


# --------------------------------------------------- pipeline wiring


class _FusionScorer:
    """f1 >= 0.95 -> core-threshold attack (fusion + core);
    0.5 <= f1 < 0.95 -> multimodz-only attack (fusion, no core);
    else normal. Never raises."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}

    def score_row(self, x):
        v = float(x[0])
        fusion = v >= 0.5
        core = v >= 0.95
        return {"pcts": {}, "fused": v, "fusion_pred": fusion,
                "core_alert": core,
                "spec_alarms": {"multimodz": fusion and not core},
                "route": "confident_attack" if fusion
                else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


def _flow(ts, dst="10.9.9.9", dport=443, proto="tcp", f1=0.6):
    return {"timestamp": ts, "src_ip": "10.0.0.1", "src_port": 40000,
            "dst_ip": dst, "dst_port": dport, "protocol": proto,
            "f1": f1}


def _flows():
    """3 multimodz-only attacks (D37), 1 core attack to a multicast
    address (D38), 1 core attack to a unicast address (never gated),
    1 normal flow."""
    flows = [_flow(1000.0 + i) for i in range(3)]
    flows.append(_flow(1003.0, dst="224.0.0.251", dport=5353,
                       proto="udp", f1=0.97))
    flows.append(_flow(1004.0, dst="10.10.10.10", f1=0.97))
    flows.append(_flow(1005.0, dst="10.9.9.9", f1=0.10))
    return flows


class GatePipelineWiring(unittest.TestCase):
    """Pipeline wiring: additive evidence + (enforce only) the
    aggregator submit — decisions.jsonl is never changed."""

    def _pipeline(self, td, gate=None, triage=None, degraded=True):
        from nids.runtime import AuditWorker, Pipeline
        from tests.test_p0_hardening import _OkTeacher
        teacher = None if degraded else _OkTeacher()
        p = Pipeline("replay", _FusionScorer(), td, teacher=teacher,
                     triage=triage, gate=gate)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def _gate(self, mode="shadow"):
        from nids.gate import IncidentGate
        return IncidentGate(mm_floor=0.9, mcast=True, mode=mode)

    @staticmethod
    def _strip_volatile(report):
        report = dict(report)
        report.pop("generated", None)   # wall-clock timestamp
        return report

    def _run(self, td, gate):
        p = self._pipeline(td, gate=gate)
        for f in _flows():
            p.handle_flow(f, "gc")
        rep = p.run_common_tail({"packets": 0})
        return p, rep

    def test_off_or_none_byte_identical_and_no_gate_jsonl(self):
        """gate=None must be indistinguishable from no kwarg at all:
        decisions.jsonl, incidents.jsonl and live_report.json (minus
        the wall-clock `generated` field) are byte-identical, and no
        gate.jsonl / `incident_gate` key exists."""
        from nids import runtime as rt
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            td_a, td_b = Path(td_a), Path(td_b)
            with mock.patch.object(rt.time, "time",
                                   return_value=1_782_763_200.0):
                _p, rep_off = self._run(td_a, None)
                _p, rep_none = self._run(td_b, gate=None)
            self.assertEqual((td_a / "decisions.jsonl").read_bytes(),
                             (td_b / "decisions.jsonl").read_bytes())
            self.assertEqual((td_a / "incidents.jsonl").read_bytes(),
                             (td_b / "incidents.jsonl").read_bytes())
            self.assertEqual(self._strip_volatile(rep_off),
                             self._strip_volatile(rep_none))
            for td in (td_a, td_b):
                self.assertFalse((td / "gate.jsonl").exists())
                self.assertNotIn("incident_gate", rep_off)

    def test_shadow_incidents_identical_with_gate_evidence(self):
        """Shadow mode changes NOTHING but the gate's own evidence:
        incidents.jsonl (and decisions.jsonl) stay byte-identical, one
        gate.jsonl line per matched decision, `incident_gate` block
        present."""
        from nids import runtime as rt
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            td_a, td_b = Path(td_a), Path(td_b)
            with mock.patch.object(rt.time, "time",
                                   return_value=1_782_763_200.0):
                _p, rep_off = self._run(td_a, None)
                _p, rep_sh = self._run(td_b, self._gate("shadow"))
            self.assertTrue((td_b / "gate.jsonl").is_file())
            self.assertEqual((td_b / "incidents.jsonl").read_bytes(),
                             (td_a / "incidents.jsonl").read_bytes())
            self.assertEqual((td_b / "decisions.jsonl").read_bytes(),
                             (td_a / "decisions.jsonl").read_bytes())
            self.assertNotIn("incident_gate", rep_off)
            s = rep_sh["incident_gate"]
            self.assertEqual(s["mode"], "shadow")
            self.assertEqual(s["rules"], {"mm_floor": 0.9,
                                          "mcast": True})
            self.assertEqual(s["would_drop"], {"mm_floor": 3,
                                               "mcast": 1})
            self.assertEqual(s["evaluated_attacks"], 5)
            lines = _jsonl(td_b / "gate.jsonl")
            self.assertEqual(len(lines), 4)
            self.assertEqual([l["rule"] for l in lines],
                             ["mm_floor"] * 3 + ["mcast"])
            line = lines[0]
            self.assertEqual(set(line),
                             {"type", "key", "ts", "rule", "reason",
                              "mode", "fused", "dst_ip", "dst_port",
                              "runtime_version"})
            self.assertEqual(line["type"], "gate")
            self.assertEqual(line["mode"], "shadow")
            self.assertEqual(line["fused"], 0.6)
            self.assertEqual(line["dst_ip"], "10.9.9.9")
            self.assertEqual(line["dst_port"], "443")
            mcast_line = lines[3]
            self.assertEqual(mcast_line["dst_ip"], "224.0.0.251")
            self.assertEqual(mcast_line["dst_port"], "5353")

    def test_enforce_withholds_from_aggregator_only(self):
        """Enforce: the gated decisions form no incident, their
        decisions.jsonl lines STILL say verdict attack, and the
        correlation channel still consumed every decision."""
        from nids import runtime as rt
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            td_a, td_b = Path(td_a), Path(td_b)
            with mock.patch.object(rt.time, "time",
                                   return_value=1_782_763_200.0):
                p_off, _rep = self._run(td_a, None)
                p_enf, rep_enf = self._run(td_b, self._gate("enforce"))
            # decisions never altered: same bytes on/off, 5 attacks
            self.assertEqual((td_b / "decisions.jsonl").read_bytes(),
                             (td_a / "decisions.jsonl").read_bytes())
            attacks = [d for d in _jsonl(td_b / "decisions.jsonl")
                       if d["verdict"] == "attack"]
            self.assertEqual(len(attacks), 5)
            # only the unicast attack incident formed
            incs = _jsonl(td_b / "incidents.jsonl")
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["dst_ip"], "10.10.10.10")
            self.assertEqual(rep_enf["aggregation"]["incidents"], 1)
            # gate evidence: enforce counter naming, 4 lines
            self.assertEqual(rep_enf["incident_gate"]["mode"],
                             "enforce")
            self.assertEqual(rep_enf["incident_gate"]["dropped"],
                             {"mm_floor": 3, "mcast": 1})
            lines = _jsonl(td_b / "gate.jsonl")
            self.assertEqual(len(lines), 4)
            self.assertTrue(all(l["mode"] == "enforce"
                                for l in lines))
            # correlation saw EVERY decision on and off (gated ones
            # included — the gate never touches the channel)
            self.assertEqual(p_enf.correlation._corr._submits,
                             p_off.correlation._corr._submits)
            self.assertEqual(p_enf.correlation._corr._submits, 6)

    def test_ioc_copy_never_passes_through_the_gate(self):
        """The triage IOC copy (reason ioc_match) is submitted even
        under an enforce gate that would match the copy's destination
        (mcast) — known-bad always wins."""
        from nids.gate import IncidentGate
        from nids.triage import load_triage
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules_path = td / "triage.rules.json"
            rules_path.write_text(json.dumps(
                {"version": 1, "entries": [
                    {"id": "mcast-ioc", "kind": "ioc",
                     "match": {"remote": "224.0.0.0/16"},
                     "reason": "known-bad multicast",
                     "owner": "o", "added": "2026-09-01",
                     "expires": "2999-12-31"}]}))
            rules = load_triage(rules_path, today=TODAY)
            p = self._pipeline(td, gate=self._gate("enforce"),
                               triage=rules, degraded=False)
            p.handle_flow(_flow(1000.0, dst="224.0.0.251", dport=5353,
                                proto="udp", f1=0.10), "gc")
            rep = p.run_common_tail({"packets": 0})
            incs = _jsonl(td / "incidents.jsonl")
            self.assertEqual(len(incs), 1)     # the ioc incident forms
            self.assertEqual(incs[0]["signature"], "ioc_match")
            self.assertFalse((td / "gate.jsonl").exists())
            self.assertEqual(
                rep["incident_gate"]["evaluated_attacks"], 0)


    def test_ioc_matched_attack_bypasses_enforce_gate(self):
        """2026-10-07 review fix: an ATTACK decision whose remote is a
        triage ioc gets no ioc copy, so an enforce gate (mm_floor
        match: multimodz-only at 0.6) must NOT withhold it — the
        known-bad flow still forms its incident, nothing is gated."""
        from nids.triage import load_triage
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules_path = td / "triage.rules.json"
            rules_path.write_text(json.dumps(
                {"version": 1, "entries": [
                    {"id": "c2-ioc", "kind": "ioc",
                     "match": {"remote": "10.9.9.9/32"},
                     "reason": "known-bad C2",
                     "owner": "o", "added": "2026-09-01",
                     "expires": "2999-12-31"}]}))
            rules = load_triage(rules_path, today=TODAY)
            p = self._pipeline(td, gate=self._gate("enforce"),
                               triage=rules, degraded=False)
            p.handle_flow(_flow(1000.0, f1=0.6), "gc")
            rep = p.run_common_tail({"packets": 0})
            incs = _jsonl(td / "incidents.jsonl")
            self.assertEqual(len(incs), 1)       # NOT withheld
            self.assertNotEqual(incs[0]["signature"], "ioc_match")
            self.assertFalse((td / "gate.jsonl").exists())
            s = rep["incident_gate"]
            self.assertEqual(s["evaluated_attacks"], 1)
            self.assertEqual(s["dropped"], {"mm_floor": 0, "mcast": 0})
            tri = _jsonl(td / "triage.jsonl")
            self.assertEqual([t["kind"] for t in tri], ["ioc"])

    def test_non_ioc_attack_still_gated_with_triage_wired(self):
        """Control: with triage wired but no ioc match, the enforce
        gate still withholds the multimodz-only decision."""
        from nids.triage import load_triage
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules_path = td / "triage.rules.json"
            rules_path.write_text(json.dumps(
                {"version": 1, "entries": [
                    {"id": "other-ioc", "kind": "ioc",
                     "match": {"remote": "10.77.77.77/32"},
                     "reason": "unrelated",
                     "owner": "o", "added": "2026-09-01",
                     "expires": "2999-12-31"}]}))
            rules = load_triage(rules_path, today=TODAY)
            p = self._pipeline(td, gate=self._gate("enforce"),
                               triage=rules, degraded=False)
            p.handle_flow(_flow(1000.0, f1=0.6), "gc")
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(_jsonl(td / "incidents.jsonl"), [])
            self.assertEqual(rep["incident_gate"]["dropped"],
                             {"mm_floor": 1, "mcast": 0})


# ----------------------------------------------------------------- CLI


class GateCli(unittest.TestCase):
    def _replay_args(self, out, mm_floor=None, mcast=False, mode=None):
        return argparse.Namespace(
            pcaps=["unused.pcap"], eve=None, out=str(out), triage=None,
            known_resolvers=None, syslog=None, gate_mm_floor=mm_floor,
            gate_mcast=mcast, gate_mode=mode)

    def _live_args(self, out, mm_floor=None, mcast=False, mode=None):
        return argparse.Namespace(
            iface="lo", pcap_stream=None, capture_file=None,
            eve="unused.json", out=str(out), record_features=False,
            checkpoint_s=60, known_resolvers=None, triage=None,
            syslog=None, gate_mm_floor=mm_floor, gate_mcast=mcast,
            gate_mode=mode)

    def test_replay_invalid_floor_refuses_before_scorer_load(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_replay(self._replay_args(
                        td, mm_floor=0.99))
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --gate-", err.getvalue())
            self.assertIn("0.97", err.getvalue())

    def test_replay_nan_floor_refuses(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_replay(self._replay_args(
                        td, mm_floor=float("nan"), mcast=True))
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --gate-", err.getvalue())

    def test_live_bare_gate_mode_refuses(self):
        """--gate-mode without any rule flag enables nothing — refused
        so no operator believes a control is active when it is not."""
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_live(self._live_args(
                        td, mode="enforce"))
            self.assertEqual(rc, 2)
            self.assertIn("--gate-mode", err.getvalue())

    def test_no_rule_flag_means_disabled_gate(self):
        """No gate flag at all: _gate_or_exit returns None (disabled)
        — the same law as --triage/--syslog omission."""
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(
                cli._gate_or_exit(self._replay_args(td)))
            self.assertIsNone(
                cli._gate_or_exit(self._live_args(td)))


# ------------------------------------------------------------ gate-sim


class GateSim(unittest.TestCase):
    def _write_run(self, root, name, records, gz_only=False):
        d = root / name
        d.mkdir(parents=True)
        if gz_only:
            payload = "".join(json.dumps(r) + "\n" for r in records)
            with gzip.open(d / "decisions.jsonl.gz", "wt") as f:
                f.write(payload)
            return d
        with open(d / "decisions.jsonl", "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return d

    def _sim_rec(self, key, ts, dst="10.9.9.9", dport="443",
                 proto="tcp", verdict="attack", fused=0.99,
                 fusion_pred=True, core_alert=True,
                 reason="core_threshold"):
        return {"type": "decision", "key": key, "ts": str(ts),
                "verdict": verdict, "fused": fused,
                "fusion_pred": fusion_pred, "core_alert": core_alert,
                "reason": reason,
                "route": "confident_attack" if verdict == "attack"
                else "confident_normal",
                "attrs": {"src_ip": "10.0.0.1", "src_port": "40000",
                          "dst_ip": dst, "dst_port": dport,
                          "protocol": proto}}

    def _snapshot(self, root):
        out = {}
        for p in sorted(Path(root).rglob("*")):
            if p.is_file():
                out[str(p.relative_to(root))] = p.read_bytes()
            else:
                out[str(p.relative_to(root)) + "/"] = b""
        return out

    def test_sim_counts_reduction_top_services_readonly(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            mmdz = self._sim_rec("k1", 1000.0, fused=0.6,
                                 core_alert=False,
                                 reason="specialist_multimodz")
            mmdz_dup = dict(mmdz)            # same key: deduped
            recs = [
                mmdz,
                mmdz_dup,
                self._sim_rec("k2", 1001.0, fused=0.6,
                              core_alert=False,
                              reason="specialist_multimodz"),
                self._sim_rec("k3", 1002.0, fused=0.7,
                              core_alert=False,
                              reason="specialist_multimodz"),
                self._sim_rec("k4", 1003.0, dst="224.0.0.251",
                              dport="5353", proto="udp"),
                self._sim_rec("k5", 1004.0, dst="10.10.10.10"),
                self._sim_rec("k6", 1005.0, verdict="normal",
                              fused=0.1, fusion_pred=False,
                              core_alert=False,
                              reason="confident_normal"),
            ]
            self._write_run(td, "run-a", recs)
            self._write_run(td, "run-b",
                            [self._sim_rec("k1", 1000.0,
                                           verdict="normal",
                                           fused=0.1,
                                           fusion_pred=False,
                                           core_alert=False,
                                           reason="confident_normal")])
            self._write_run(td, "run-gz", [mmdz], gz_only=True)
            (td / "stray.txt").write_text("not a run")
            before = self._snapshot(td)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["gate-sim", "--runs", str(td),
                               "--mm-floor", "0.90", "--mcast",
                               "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(out.getvalue())
            self.assertEqual(self._snapshot(td), before)   # read-only
            runs = {r["run"]: r for r in res["runs"]}
            self.assertEqual(runs["run-a"]["decisions"], 6)
            self.assertEqual(runs["run-a"]["attack_decisions"], 5)
            self.assertEqual(runs["run-a"]["would_drop"],
                             {"mm_floor": 3, "mcast": 1})
            self.assertEqual(runs["run-a"]["incidents_ungated"], 3)
            self.assertEqual(runs["run-a"]["incidents_gated"], 1)
            self.assertEqual(runs["run-a"]["reduction_pct"], 66.67)
            # a run with no attacks: no reduction to speak of (None)
            self.assertIsNone(runs["run-b"]["reduction_pct"])
            self.assertEqual(res["skipped"], ["run-gz"])
            t = res["totals"]
            self.assertEqual(t["attack_decisions"], 5)
            self.assertEqual(t["would_drop"], {"mm_floor": 3,
                                               "mcast": 1})
            self.assertEqual(t["incidents_ungated"], 3)
            self.assertEqual(t["incidents_gated"], 1)
            self.assertEqual(t["reduction_pct"], 66.67)
            self.assertEqual(res["top_services"]["mm_floor"][0],
                             {"dst_ip": "10.9.9.9", "dst_port": "443",
                              "count": 3})
            self.assertEqual(res["top_services"]["mcast"][0],
                             {"dst_ip": "224.0.0.251",
                              "dst_port": "5353", "count": 1})

    def test_sim_triage_ioc_bypasses_the_gate(self):
        """2026-10-07 review fix: gate-sim --triage mirrors the
        runtime — an attack decision matching an ioc entry is
        known-bad and never counted as a would-drop."""
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            runs = td / "runs"
            self._write_run(runs, "run-a", [
                self._sim_rec("k1", 1000.0, fused=0.6,
                              core_alert=False,
                              reason="specialist_multimodz"),
                self._sim_rec("k2", 1001.0, dst="10.8.8.8", fused=0.6,
                              core_alert=False,
                              reason="specialist_multimodz")])
            rules_path = td / "triage.rules.json"
            rules_path.write_text(json.dumps(
                {"version": 1, "entries": [
                    {"id": "c2-ioc", "kind": "ioc",
                     "match": {"remote": "10.9.9.9/32"},
                     "reason": "known-bad C2",
                     "owner": "o", "added": "2026-09-01",
                     "expires": "2999-12-31"}]}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["gate-sim", "--runs", str(runs),
                               "--mm-floor", "0.90", "--triage",
                               str(rules_path), "--json"])
            self.assertEqual(rc, 0)
            t = json.loads(out.getvalue())["totals"]
            self.assertEqual(t["would_drop"], {"mm_floor": 1,
                                               "mcast": 0})
            self.assertEqual(t["incidents_gated"], 1)

    def test_sim_invalid_triage_refuses(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["gate-sim", "--runs", td, "--mcast",
                               "--triage", str(Path(td) / "nope.json")])
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --triage", err.getvalue())

    def test_sim_plain_output_mentions_rules_and_totals(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._write_run(td, "run-a", [
                self._sim_rec("k1", 1000.0, fused=0.6,
                              core_alert=False,
                              reason="specialist_multimodz")])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["gate-sim", "--runs", str(td),
                               "--mm-floor", "0.90"])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("mm_floor", out)
            self.assertIn("incidents", out)

    def test_sim_without_rule_flag_refuses(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["gate-sim", "--runs", str(td)])
            self.assertEqual(rc, 2)
            self.assertIn("--mm-floor", err.getvalue())

    def test_sim_invalid_floor_refuses(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._write_run(td, "run-a", [self._sim_rec("k1", 1000.0)])
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["gate-sim", "--runs", str(td),
                               "--mm-floor", "0.99"])
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --gate-", err.getvalue())


if __name__ == "__main__":
    unittest.main()
