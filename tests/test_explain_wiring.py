"""V1.9 XAI --explain wiring verification suite (spec 2026-10-07-xai-
design.md §5, plan Task 4).

Covers the runtime/CLI wiring of the opt-in live explainer: the
byte-identical-when-off law (explain=False indistinguishable from the
kwarg absent), `explanation` on attack decisions ONLY plus the incident
roll-up, detection-field identity on vs off, the report block that
exists only when enabled, the explainer-failure law (a decision is
never lost to XAI, Review Focus 5) and the CLI --explain pass-through
on replay/live.

Safety posture: the detector is never touched — every test here guards
byte-identity or pure additivity of the explanation layer.
"""
import argparse
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from nids import fusion
from tests.test_gate import _FusionScorer

WEIGHTS = {"lof": 0.35, "gmm_5": 0.25, "gmm_50": 0.20, "gmm_10": 0.20}

DETECTION_FIELDS = ("fused", "detector_context", "verdict", "route",
                    "reason", "core_alert", "fusion_pred",
                    "specialist_alarms", "gray", "dispersion",
                    "ood_frac")

EXPLANATION_KEYS = {"method", "drivers", "fused_terms", "multimodz",
                    "ood_features", "feature_attribution", "summary"}


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


class _StubGm:
    """multimodz clusterer stub: every row lands in cluster 0."""

    def predict(self, X):
        return np.zeros(len(X), dtype=int)


class _XaiScorer(_FusionScorer):
    """The _FusionScorer law (f1 >= 0.95 -> core attack; 0.5 <= f1 <
    0.95 -> multimodz-only attack; else normal) PLUS the state
    LiveExplainer reads: features/mn/span and states["multimodz"]
    (gm/med/mad, 5 clusters x 3 features). score_row also returns the
    five detector pcts the explanation block reports. fusion.WEIGHTS is
    patched by the tests (None until a real scorer loads)."""

    features = ["f1", "f2", "f3"]
    mn = np.zeros(3)
    span = np.array([1.0, 100.0, 65535.0])
    states = {"multimodz": {
        "gm": _StubGm(),
        "med": np.zeros((5, 3)),
        "mad": np.ones((5, 3)),
    }}

    def score_row(self, x):
        v = float(x[0])
        fusing = v >= 0.5
        core = v >= 0.95
        pcts = {"lof": v, "gmm_5": v, "gmm_50": v, "gmm_10": v,
                "multimodz": 0.5}
        return {"pcts": pcts, "fused": v, "fusion_pred": fusing,
                "core_alert": core,
                "spec_alarms": {"multimodz": fusing and not core},
                "route": "confident_attack" if fusing
                else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


def _flow(ts, dst="10.9.9.9", dport=443, proto="tcp", f1=0.6,
          f2=500.0, f3=70000.0):
    return {"timestamp": ts, "src_ip": "10.0.0.1", "src_port": 40000,
            "dst_ip": dst, "dst_port": dport, "protocol": proto,
            "f1": f1, "f2": f2, "f3": f3}


def _flows():
    """3 multimodz-only attacks to one service (one incident), 1 core
    attack to a multicast address, 1 core attack unicast, 1 normal
    flow — 5 attacks, 1 normal, 3 incidents."""
    flows = [_flow(1000.0 + i) for i in range(3)]
    flows.append(_flow(1003.0, dst="224.0.0.251", dport=5353,
                       proto="udp", f1=0.97))
    flows.append(_flow(1004.0, dst="10.10.10.10", f1=0.97))
    flows.append(_flow(1005.0, dst="10.9.9.9", f1=0.10))
    return flows


class ExplainWiring(unittest.TestCase):
    """Pipeline wiring: --explain adds explanation evidence and never
    touches a detection field."""

    def _pipeline(self, td, **kwargs):
        from nids.runtime import AuditWorker, Pipeline
        p = Pipeline("replay", _XaiScorer(), td, **kwargs)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def _run(self, td, **kwargs):
        p = self._pipeline(td, **kwargs)
        for f in _flows():
            p.handle_flow(f, "gc")
        rep = p.run_common_tail({"packets": 0})
        return p, rep

    @staticmethod
    def _strip_volatile(report):
        report = dict(report)
        report.pop("generated", None)   # wall-clock timestamp
        return report

    def _run_patched(self, *dirs_and_kwargs):
        """Run one (dir, kwargs) pair per argument under the frozen
        wall clock and the patched fusion.WEIGHTS; returns the reports.
        Each argument is a tuple (Path, dict kwargs)."""
        from nids import runtime as rt
        outs = []
        with mock.patch.object(rt.time, "time",
                               return_value=1_782_763_200.0), \
                mock.patch.object(fusion, "WEIGHTS", dict(WEIGHTS)):
            for td, kwargs in dirs_and_kwargs:
                outs.append(self._run(td, **kwargs)[1])
        return outs

    def test_off_is_byte_identical(self):
        """explain=False must be indistinguishable from no kwarg at
        all: decisions.jsonl, incidents.jsonl and the report (minus the
        wall-clock `generated` field) are byte-identical / equal, and
        no `explain` report key or `explanation` decision/incident key
        exists."""
        with tempfile.TemporaryDirectory() as ta, \
                tempfile.TemporaryDirectory() as tb:
            ta, tb = Path(ta), Path(tb)
            rep_false, rep_absent = self._run_patched(
                (ta, {"explain": False}), (tb, {}))
            self.assertEqual((ta / "decisions.jsonl").read_bytes(),
                             (tb / "decisions.jsonl").read_bytes())
            self.assertEqual((ta / "incidents.jsonl").read_bytes(),
                             (tb / "incidents.jsonl").read_bytes())
            self.assertEqual(self._strip_volatile(rep_false),
                             self._strip_volatile(rep_absent))
            self.assertNotIn("explain", rep_false)
            for td in (ta, tb):
                for line in _jsonl(td / "decisions.jsonl"):
                    self.assertNotIn("explanation", line)
                for line in _jsonl(td / "incidents.jsonl"):
                    self.assertNotIn("explanation", line)

    def test_on_adds_explanation_to_attacks_only(self):
        """--explain: every attack decision gains a §5.2 `explanation`
        block, normal decisions never do, and every incident gains the
        §5.3 roll-up (the 3 attacks sharing a service explain 3)."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            self._run_patched((td, {"explain": True}))
            lines = _jsonl(td / "decisions.jsonl")
            attacks = [l for l in lines if l["verdict"] == "attack"]
            normals = [l for l in lines if l["verdict"] != "attack"]
            self.assertEqual(len(attacks), 5)
            self.assertEqual(len(normals), 1)
            for a in attacks:
                e = a["explanation"]
                self.assertEqual(set(e), EXPLANATION_KEYS)
                self.assertEqual(e["method"], "native-v1")
                self.assertNotIn("error", e)
                self.assertEqual(e["feature_attribution"], "offline")
                # f2=500 > mn+span=100, f3=70000 > 65535: the same OOD
                # test as ood_frac, first 5 by index
                self.assertEqual(e["ood_features"], ["f2", "f3"])
                # multimodz-only attacks quote the multimodz driver;
                # core attacks (spec_alarms.multimodz False) do not
                if a["specialist_alarms"]["multimodz"]:
                    self.assertTrue(e["multimodz"]["alarm"])
                    self.assertTrue(
                        e["summary"].startswith("multimodz: "))
                else:
                    self.assertFalse(e["multimodz"]["alarm"])
                    self.assertTrue(
                        e["summary"].startswith("core detectors: "))
            self.assertNotIn("explanation", normals[0])
            incs = _jsonl(td / "incidents.jsonl")
            self.assertEqual(len(incs), 3)
            for inc in incs:
                e = inc["explanation"]
                self.assertEqual(e["method"], "native-v1")
                self.assertGreaterEqual(e["explained"], 1)
            by_dst = {inc["dst_ip"]: inc for inc in incs}
            self.assertEqual(
                by_dst["10.9.9.9"]["explanation"]["explained"], 3)

    def test_detection_fields_identical_on_vs_off(self):
        """For every decision key the detection fields are identical
        on vs off, and the incidents (ids, count, signatures) are
        identical — the explanation layer is strictly additive."""
        with tempfile.TemporaryDirectory() as ta, \
                tempfile.TemporaryDirectory() as tb:
            ta, tb = Path(ta), Path(tb)
            rep_off, rep_on = self._run_patched(
                (ta, {"explain": False}), (tb, {"explain": True}))
            off = {l["key"]: l for l in _jsonl(ta / "decisions.jsonl")}
            on = {l["key"]: l for l in _jsonl(tb / "decisions.jsonl")}
            self.assertEqual(sorted(off), sorted(on))
            for key, rec_off in off.items():
                for f in DETECTION_FIELDS:
                    self.assertEqual(on[key][f], rec_off[f],
                                     (key, f))
            inc_off = _jsonl(ta / "incidents.jsonl")
            inc_on = _jsonl(tb / "incidents.jsonl")
            self.assertEqual(len(inc_off), len(inc_on))
            self.assertEqual([i["incident_id"] for i in inc_off],
                             [i["incident_id"] for i in inc_on])
            self.assertEqual([i["signature"] for i in inc_off],
                             [i["signature"] for i in inc_on])
            # flows/aggregation totals identical too
            for k in ("flows", "aggregation"):
                self.assertEqual(rep_on[k], rep_off[k], k)

    def test_report_block_only_when_enabled(self):
        """The `explain` report block exists ONLY when enabled:
        {enabled: true, explained: <n attacks>, errors: 0,
        latency_ms.p50/p95 floats} on; absent off."""
        with tempfile.TemporaryDirectory() as ta, \
                tempfile.TemporaryDirectory() as tb:
            ta, tb = Path(ta), Path(tb)
            rep_off, rep_on = self._run_patched(
                (ta, {"explain": False}), (tb, {"explain": True}))
            self.assertNotIn("explain", rep_off)
            b = rep_on["explain"]
            self.assertEqual(b["enabled"], True)
            self.assertEqual(b["explained"], 5)
            self.assertEqual(b["errors"], 0)
            self.assertIsInstance(b["latency_ms"]["p50"], float)
            self.assertIsInstance(b["latency_ms"]["p95"], float)
            self.assertGreater(b["latency_ms"]["p95"], 0.0)

    def test_explainer_error_never_loses_decision(self):
        """Review Focus 5: a crashing explainer never loses a decision
        — every attack still written with the exact error block, the
        report counts the errors, incidents still form and carry NO
        explanation (error blocks are never rolled up)."""
        from nids import explain as explain_mod
        from nids import runtime as rt
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            with mock.patch.object(rt.time, "time",
                                   return_value=1_782_763_200.0), \
                    mock.patch.object(fusion, "WEIGHTS",
                                      dict(WEIGHTS)), \
                    mock.patch.object(explain_mod.LiveExplainer,
                                      "explain",
                                      side_effect=RuntimeError("boom")):
                _p, rep = self._run(td, explain=True)
            attacks = [l for l in _jsonl(td / "decisions.jsonl")
                       if l["verdict"] == "attack"]
            self.assertEqual(len(attacks), 5)
            for a in attacks:
                self.assertEqual(a["explanation"],
                                 {"method": "native-v1",
                                  "error": "RuntimeError"})
            self.assertEqual(rep["explain"]["enabled"], True)
            self.assertEqual(rep["explain"]["explained"], 0)
            self.assertEqual(rep["explain"]["errors"], 5)
            incs = _jsonl(td / "incidents.jsonl")
            self.assertEqual(len(incs), 3)      # incidents still form
            for inc in incs:
                self.assertNotIn("explanation", inc)


class ExplainCli(unittest.TestCase):
    """--explain pass-through on replay/live plus the flag surface."""

    def _replay_args(self, out, explain=False):
        return argparse.Namespace(
            pcaps=["unused.pcap"], eve=None, out=str(out), triage=None,
            known_resolvers=None, syslog=None, gate_mm_floor=None,
            gate_mcast=False, gate_mode=None, explain=explain)

    def _live_args(self, out, explain=False):
        return argparse.Namespace(
            iface="lo", pcap_stream=None, capture_file=None,
            eve="unused.json", out=str(out), record_features=False,
            checkpoint_s=60, known_resolvers=None, triage=None,
            syslog=None, gate_mm_floor=None, gate_mcast=False,
            gate_mode=None, explain=explain)

    def test_replay_flag_reaches_run_replay(self):
        import nids.cli as cli
        import nids.runtime as runtime_mod
        for explain in (True, False):
            with self.subTest(explain=explain), \
                    tempfile.TemporaryDirectory() as td:
                with mock.patch.object(cli, "_scorer",
                                       return_value=object()), \
                        mock.patch.object(runtime_mod, "run_replay",
                                          return_value={}) as rr:
                    rc = cli.cmd_replay(
                        self._replay_args(td, explain=explain))
                self.assertEqual(rc, 0)
                self.assertEqual(rr.call_args.kwargs["explain"],
                                 explain)

    def test_live_flag_reaches_run_live_mode(self):
        import nids.cli as cli
        import nids.runtime as runtime_mod
        for explain in (True, False):
            with self.subTest(explain=explain), \
                    tempfile.TemporaryDirectory() as td:
                with mock.patch.object(cli, "_scorer",
                                       return_value=object()), \
                        mock.patch("signal.signal"), \
                        mock.patch.object(runtime_mod, "run_live_mode",
                                          return_value={}) as rlm:
                    rc = cli.cmd_live(
                        self._live_args(td, explain=explain))
                self.assertEqual(rc, 0)
                self.assertEqual(rlm.call_args.kwargs["explain"],
                                 explain)

    def test_flag_exists_on_both_subcommands(self):
        import nids.cli as cli
        for sub in ("replay", "live"):
            with self.subTest(sub=sub):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    with self.assertRaises(SystemExit) as cm:
                        cli.main([sub, "--help"])
                self.assertEqual(cm.exception.code, 0)
                self.assertIn("--explain", out.getvalue())


if __name__ == "__main__":
    unittest.main()
