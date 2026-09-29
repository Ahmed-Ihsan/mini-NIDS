"""V1.10 B4 triage layer verification suite.

Covers the post-detection allow/IOC triage layer (nids/triage.py):
load-time refusals, match semantics, evaluate precedence rules,
Pipeline wiring (additive only — decisions.jsonl is never touched),
the CLI --triage startup refusal and the offline triage-sim command.

Safety posture: this is a precision tool — every test here guards one
of the hard rails (never an attack->normal conversion, never :53,
never a broad network, never an expired entry).
"""
import contextlib
import io
import json
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from unittest import mock

PRODUCT = Path(__file__).resolve().parent.parent
TODAY = date(2026, 9, 29)
FAR_FUTURE = "2999-12-31"          # date-independent expires for CLI paths


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def _entry(eid="mndp-broadcast", kind="allow", match=None, reason="r",
           owner="o", added="2026-09-01", expires="2026-12-31",
           **extra):
    e = {"id": eid, "kind": kind,
         "match": match if match is not None
         else {"remote": "192.168.31.255", "port": 5678, "proto": "udp"},
         "reason": reason, "owner": owner, "added": added,
         "expires": expires}
    e.update(extra)
    return e


def _load(entries, today=TODAY, top=None):
    """Write a triage file to a temp dir and load it (TODAY pinned so
    the tests never depend on the wall clock)."""
    from nids.triage import load_triage
    doc = {"version": 1, "entries": entries} if top is None else top
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "triage.json"
        p.write_text(json.dumps(doc))
        return load_triage(p, today=today)


def _rec(src="10.0.0.1", sport=40000, dst="192.168.31.255", dport=5678,
         proto="udp", route="uncertain", verdict="normal", fused=0.5,
         ts="1000.0"):
    a = {"src_ip": src, "src_port": str(sport), "dst_ip": dst,
         "dst_port": str(dport), "protocol": proto}
    return {"type": "decision",
            "key": "|".join((src, str(sport), dst, str(dport),
                             str(len(proto)), ts)),
            "ts": ts, "attrs": a, "fused": fused, "route": route,
            "verdict": verdict, "decision_wall_ts": 1000.0}


# ------------------------------------------------------- load refusals


class TriageLoadRefusals(unittest.TestCase):
    """Every load-time rejection raises TriageConfigError naming the
    entry id and the reason (spec section 5 B4; fail loudly)."""

    def test_each_rejection(self):
        from nids.triage import TriageConfigError
        broad = {
            "unknown version": (None,
                                {"version": 2, "entries": []}),
            "missing version": (None, {"entries": []}),
            "missing id": (_entry(eid=None), None),
            "empty id": (_entry(eid=""), None),
            "duplicate id": ([_entry(), _entry()], None),
            "bad kind": (_entry(kind="block"), None),
            "missing reason": (_entry(reason=None), None),
            "missing owner": (_entry(owner=None), None),
            "missing added": (_entry(added=None), None),
            "missing expires": (_entry(expires=None), None),
            "expires not iso": (_entry(expires="soon"), None),
            "expires past": (_entry(expires="2026-01-01"), None),
            "missing remote": (_entry(match={"port": 5678}), None),
            "unparseable remote": (_entry(match={"remote": "not-an-ip"}),
                                   None),
            "allow port 53": (_entry(match={"remote": "8.8.8.8",
                                            "port": 53,
                                            "proto": "udp"}), None),
            "allow broader than /24": (
                _entry(match={"remote": "10.0.0.0/16",
                              "port": 5678}), None),
            "allow ipv6 broader than /64": (
                _entry(match={"remote": "fd00::/48",
                              "port": 5678}), None),
            "allow everything": (
                _entry(match={"remote": "0.0.0.0/0",
                              "port": 5678}), None),
            "ioc broader than /16": (
                _entry(kind="ioc",
                       match={"remote": "10.0.0.0/8"}), None),
            "ioc ipv6 broader than /48": (
                _entry(kind="ioc",
                       match={"remote": "fd00::/32"}), None),
            "ioc everything": (
                _entry(kind="ioc", match={"remote": "::/0"}), None),
            "unknown entry key": (_entry(dirs="inbound"), None),
            "unknown match key": (_entry(match={
                "remote": "192.168.31.255", "port": 5678,
                "direction": "outbound"}), None),
            "unknown top-level key": (None,
                                      {"version": 1, "entries": [],
                                       "_comment": "x"}),
        }
        for name, (entry, top) in broad.items():
            with self.subTest(name):
                with self.assertRaises(TriageConfigError):
                    _load([entry] if entry is not None else [], top=top)

    def test_too_many_allow_entries(self):
        from nids.triage import TriageConfigError
        entries = [_entry(eid="a%d" % i,
                          match={"remote": "192.168.31.%d" % i,
                                 "port": 5678}) for i in range(201)]
        with self.assertRaises(TriageConfigError):
            _load(entries)

    def test_200_allow_entries_is_the_cap_not_201(self):
        entries = [_entry(eid="a%d" % i,
                          match={"remote": "192.168.31.%d" % i,
                                 "port": 5678}) for i in range(200)]
        rules = _load(entries)          # must NOT raise
        self.assertEqual(rules.summary()["allow_entries"], 200)

    def test_error_names_entry_and_reason(self):
        from nids.triage import TriageConfigError
        with self.assertRaises(TriageConfigError) as cm:
            _load([_entry(eid="bad-entry", kind="block")])
        msg = str(cm.exception)
        self.assertIn("bad-entry", msg)
        self.assertIn("kind", msg)

    def test_boundary_networks_load(self):
        """The widest legal networks per kind load fine (/24 and /64
        allow; /16 and /48 ioc)."""
        rules = _load([
            _entry(eid="a4", match={"remote": "192.168.31.0/24"}),
            _entry(eid="a6", match={"remote": "fd00::/64",
                                    "proto": "any"}),
            _entry(eid="i4", kind="ioc",
                   match={"remote": "10.0.0.0/16"}),
            _entry(eid="i6", kind="ioc",
                   match={"remote": "fd00::/48"}),
        ])
        s = rules.summary()
        self.assertEqual(s["allow_entries"], 2)
        self.assertEqual(s["ioc_entries"], 2)
        self.assertEqual(s["entries"], 4)

    def test_ipv6_entry_matches(self):
        rules = _load([_entry(eid="v6",
                              match={"remote": "fd00::/64",
                                     "port": 5678, "proto": "udp"})])
        rec = _rec(dst="fd00::1234")
        self.assertEqual(rules.evaluate(rec, TODAY),
                         {"rule_id": "v6", "kind": "allow",
                          "triage_route": "confident_normal"})

    def test_expired_at_load_refused(self):
        """expires == today is still valid at load; earlier refuses."""
        from nids.triage import TriageConfigError
        rules = _load([_entry(expires="2026-09-29")])   # == TODAY: ok
        self.assertEqual(rules.summary()["entries"], 1)
        with self.assertRaises(TriageConfigError):
            _load([_entry(eid="old", expires="2026-09-28")])


# --------------------------------------------------------- evaluate


class TriageEvaluate(unittest.TestCase):
    def _allow(self):
        return _load([_entry()])

    def test_allow_converts_uncertain_normal(self):
        rules = self._allow()
        res = rules.evaluate(_rec(), TODAY)
        self.assertEqual(res, {"rule_id": "mndp-broadcast",
                               "kind": "allow",
                               "triage_route": "confident_normal"})
        self.assertEqual(rules.summary()["hits"]["mndp-broadcast"], 1)

    def test_allow_on_attack_tags_without_route_change(self):
        rules = self._allow()
        rec = _rec(route="confident_attack", verdict="attack", fused=0.99)
        res = rules.evaluate(rec, TODAY)
        self.assertEqual(res, {"rule_id": "mndp-broadcast",
                               "kind": "allow",
                               "tag": "allowlisted_attack",
                               "triage_route": "confident_attack"})
        s = rules.summary()
        self.assertEqual(s["allowlisted_attack"], 1)
        self.assertEqual(s["hits"]["mndp-broadcast"], 1)

    def test_allow_on_confident_normal_is_noop(self):
        rules = self._allow()
        rec = _rec(route="confident_normal", verdict="normal")
        self.assertIsNone(rules.evaluate(rec, TODAY))
        self.assertNotIn("mndp-broadcast", rules.summary()["hits"])

    def test_ioc_converts_any_verdict(self):
        rules = _load([_entry(eid="bad-host", kind="ioc",
                              match={"remote": "10.9.9.9"})])
        res = rules.evaluate(_rec(dst="10.9.9.9"), TODAY)
        self.assertEqual(res, {"rule_id": "bad-host", "kind": "ioc",
                               "triage_route": "confident_attack"})
        res = rules.evaluate(_rec(dst="10.9.9.9", route="confident_normal",
                                  verdict="normal"), TODAY)
        self.assertEqual(res["kind"], "ioc")

    def test_ioc_beats_allow(self):
        rules = _load([
            _entry(eid="mndp-broadcast"),
            _entry(eid="bad-host", kind="ioc",
                   match={"remote": "192.168.31.255"}),
        ])
        res = rules.evaluate(_rec(), TODAY)
        self.assertEqual(res["rule_id"], "bad-host")
        self.assertEqual(res["kind"], "ioc")

    def test_error_and_unscored_are_skipped(self):
        rules = self._allow()
        self.assertIsNone(rules.evaluate(_rec(verdict="error",
                                              fused=None), TODAY))
        self.assertIsNone(rules.evaluate(_rec(fused=None), TODAY))

    def test_expired_entry_ignored_and_warned_once(self):
        """An entry valid at load (expires == load day) is ignored the
        moment a decision's date is past it, and the first ignore is
        recorded exactly once."""
        rules = _load([_entry(expires="2026-09-29")])
        later = date(2026, 9, 30)
        self.assertIsNone(rules.evaluate(_rec(), later))
        self.assertEqual(rules.expired_warned, {"mndp-broadcast"})
        self.assertIsNone(rules.evaluate(_rec(), later))
        self.assertEqual(rules.expired_warned, {"mndp-broadcast"})
        # the load-day itself still applies
        self.assertEqual(rules.evaluate(_rec(), TODAY)["kind"], "allow")

    def test_summary_shape(self):
        rules = _load([_entry(), _entry(eid="bad-host", kind="ioc",
                                        match={"remote": "10.9.9.9"})])
        rules.evaluate(_rec(), TODAY)
        s = rules.summary()
        self.assertTrue(s["enabled"])
        self.assertEqual(s["entries"], 2)
        self.assertEqual(s["allow_entries"], 1)
        self.assertEqual(s["ioc_entries"], 1)
        self.assertEqual(s["hits"], {"mndp-broadcast": 1})
        self.assertEqual(s["allowlisted_attack"], 0)
        self.assertEqual(s["expired_ignored"], [])


# --------------------------------------------------- match semantics


class TriageMatchSemantics(unittest.TestCase):
    def test_cidr_contains_either_endpoint(self):
        rules = _load([_entry(match={"remote": "192.168.31.0/24",
                                     "port": 5678, "proto": "udp"})])
        # src endpoint inside the network
        rec = _rec(src="192.168.31.77", dst="10.9.9.9")
        self.assertEqual(rules.evaluate(rec, TODAY)["kind"], "allow")
        # dst endpoint inside the network
        rec = _rec(src="10.9.9.9", dst="192.168.31.255")
        self.assertEqual(rules.evaluate(rec, TODAY)["kind"], "allow")
        # neither endpoint inside
        rec = _rec(src="10.0.0.1", dst="10.9.9.9")
        self.assertIsNone(rules.evaluate(rec, TODAY))

    def test_service_port_law_request_and_response(self):
        """The SERVICE side is the lower numeric port (same identity
        law as the correlators): a request flow AND its response both
        match the entry's service port."""
        rules = _load([_entry()])
        req = _rec(sport=40000, dport=5678)          # dst serves
        resp = _rec(src="192.168.31.255", sport=5678, dport=40000,
                    dst="10.0.0.1")                  # src serves
        self.assertIsNotNone(rules.evaluate(req, TODAY))
        self.assertIsNotNone(rules.evaluate(resp, TODAY))
        # a flow whose service port differs does not match
        other = _rec(sport=40000, dport=9999, dst="192.168.31.255")
        self.assertIsNone(rules.evaluate(other, TODAY))

    def test_proto_filter(self):
        rules = _load([_entry(match={"remote": "192.168.31.255",
                                     "port": 5678, "proto": "tcp"})])
        self.assertIsNone(rules.evaluate(_rec(proto="udp"), TODAY))
        self.assertIsNotNone(rules.evaluate(_rec(proto="tcp"), TODAY))
        any_rules = _load([_entry(match={"remote": "192.168.31.255",
                                         "port": 5678,
                                         "proto": "any"})])
        self.assertIsNotNone(any_rules.evaluate(_rec(proto="udp"), TODAY))
        self.assertIsNotNone(any_rules.evaluate(_rec(proto="tcp"), TODAY))

    def test_unparseable_endpoints_never_match(self):
        rules = _load([_entry(match={"remote": "192.168.31.0/24"})])
        rec = _rec()
        rec["attrs"]["src_ip"] = ""
        rec["attrs"]["dst_ip"] = ""
        self.assertIsNone(rules.evaluate(rec, TODAY))


# ------------------------------------------------- pipeline wiring


class _SimClock:
    """Pins nids.runtime time.time so two runs' decision lines are
    byte-comparable (decision_wall_ts is the only wall-clock field)."""


class TriagePipelineWiring(unittest.TestCase):
    """Pipeline wiring: additive only, decisions.jsonl never changes."""

    def _pipeline(self, td, triage=None, degraded=True):
        from nids.runtime import AuditWorker, Pipeline
        from tests.test_p0_hardening import _CrashyScorer, _OkTeacher
        teacher = None if degraded else _OkTeacher()
        p = Pipeline("replay", _CrashyScorer(), td, teacher=teacher,
                     triage=triage)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        return p

    def _mndp_flow(self, ts, f1=0.10):
        return {"timestamp": ts, "src_ip": "10.0.0.1", "src_port": 40000,
                "dst_ip": "192.168.31.255", "dst_port": 5678,
                "protocol": "udp", "f1": f1}

    def _load_file(self, doc, td):
        p = Path(td) / "triage.rules.json"
        p.write_text(json.dumps(doc))
        from nids.triage import load_triage
        return load_triage(p, today=TODAY)

    def test_decisions_byte_identical_with_and_without_triage(self):
        """The raw decision log is NEVER touched by triage: the same
        flows replayed with and without an enabled layer produce
        byte-identical decisions.jsonl (wall clock pinned)."""
        from nids import runtime as rt
        with tempfile.TemporaryDirectory() as td_a, \
                tempfile.TemporaryDirectory() as td_b:
            td_a, td_b = Path(td_a), Path(td_b)
            rules = self._load_file(
                {"version": 1,
                 "entries": [_entry()]}, td_b)
            flows = [self._mndp_flow(1000.0 + i) for i in range(3)]
            flows.append({"timestamp": 1003.0, "src_ip": "10.0.0.1",
                          "src_port": 40001, "dst_ip": "10.9.9.9",
                          "dst_port": 443, "protocol": "tcp",
                          "f1": 0.10})
            with mock.patch.object(rt.time, "time",
                                   return_value=1_782_763_200.0):
                p = self._pipeline(td_a)
                for f in flows:
                    p.handle_flow(f, "gc")
                p.run_common_tail({"packets": 0})
                p = self._pipeline(td_b, triage=rules)
                for f in flows:
                    p.handle_flow(f, "gc")
                p.run_common_tail({"packets": 0})
            a = (td_a / "decisions.jsonl").read_bytes()
            b = (td_b / "decisions.jsonl").read_bytes()
            self.assertTrue(a)                        # evidence exists
            self.assertEqual(a, b)

    def test_triage_jsonl_one_line_per_changed_decision(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules = self._load_file(
                {"version": 1, "entries": [_entry()]}, td)
            p = self._pipeline(td, triage=rules)
            for i in range(3):                 # converted (3 lines)
                p.handle_flow(self._mndp_flow(1000.0 + i), "gc")
            p.handle_flow({"timestamp": 1003.0, "src_ip": "10.0.0.1",
                           "src_port": 40001, "dst_ip": "10.9.9.9",
                           "dst_port": 443, "protocol": "tcp",
                           "f1": 0.10}, "gc")  # no match: no line
            rep = p.run_common_tail({"packets": 0})
            lines = _jsonl(td / "triage.jsonl")
            self.assertEqual(len(lines), 3)
            line = lines[0]
            self.assertEqual(line["type"], "triage")
            self.assertEqual(line["rule_id"], "mndp-broadcast")
            self.assertEqual(line["kind"], "allow")
            self.assertEqual(line["raw_route"], "uncertain")
            self.assertEqual(line["raw_verdict"], "normal")
            self.assertEqual(line["triage_route"], "confident_normal")
            self.assertNotIn("tag", line)
            self.assertEqual(rep["triage"]["hits"]["mndp-broadcast"], 3)

    def test_ioc_match_forms_incident_with_ioc_signature(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules = self._load_file(
                {"version": 1,
                 "entries": [_entry(eid="bad-host", kind="ioc",
                                    match={"remote": "192.168.31.255"})]},
                td)
            p = self._pipeline(td, triage=rules)
            p.handle_flow(self._mndp_flow(1000.0), "gc")   # normal flow
            rep = p.run_common_tail({"packets": 0})
            dec = _jsonl(td / "decisions.jsonl")[0]
            self.assertEqual(dec["verdict"], "normal")   # never rewritten
            incs = _jsonl(td / "incidents.jsonl")
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["signature"], "ioc_match")
            self.assertEqual(incs[0]["routes"],
                             {"confident_attack": 1})
            lines = _jsonl(td / "triage.jsonl")
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["kind"], "ioc")
            self.assertEqual(lines[0]["triage_route"], "confident_attack")
            self.assertEqual(rep["triage"]["hits"]["bad-host"], 1)

    def test_ioc_on_existing_attack_no_double_incident(self):
        """An ioc match whose raw verdict is ALREADY attack must not
        submit a second copy — the detector incident already exists."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules = self._load_file(
                {"version": 1,
                 "entries": [_entry(eid="bad-host", kind="ioc",
                                    match={"remote": "192.168.31.255"})]},
                td)
            p = self._pipeline(td, triage=rules, degraded=False)
            p.handle_flow(self._mndp_flow(1000.0, f1=0.95), "gc")
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(len(_jsonl(td / "incidents.jsonl")), 1)
            self.assertEqual(rep["aggregation"]["incidents"], 1)
            lines = _jsonl(td / "triage.jsonl")
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["raw_verdict"], "attack")

    def test_allowlisted_attack_keeps_route_and_incident(self):
        """An attack on an allow-listed destination stays visible: the
        route is NOT changed, the tag records the override, and the
        detector incident still forms."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules = self._load_file({"version": 1,
                                     "entries": [_entry()]}, td)
            p = self._pipeline(td, triage=rules, degraded=False)
            p.handle_flow(self._mndp_flow(1000.0, f1=0.95), "gc")
            p.run_common_tail({"packets": 0})
            lines = _jsonl(td / "triage.jsonl")
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["tag"], "allowlisted_attack")
            self.assertEqual(lines[0]["triage_route"],
                             lines[0]["raw_route"])
            incs = _jsonl(td / "incidents.jsonl")
            self.assertEqual(len(incs), 1)       # still an incident
            self.assertNotEqual(incs[0]["signature"], "ioc_match")

    def test_expired_entry_emits_one_loop_event(self):
        from nids import runtime as rt
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules = self._load_file(
                {"version": 1,
                 "entries": [_entry(expires="2026-09-29")]}, td)
            wall = datetime(2026, 9, 30, tzinfo=timezone.utc).timestamp()
            p = self._pipeline(td, triage=rules)
            with mock.patch.object(rt.time, "time", return_value=wall):
                p.handle_flow(self._mndp_flow(1000.0), "gc")
                p.handle_flow(self._mndp_flow(1001.0), "gc")
            p.run_common_tail({"packets": 0})
            evs = [e for e in _jsonl(td / "loop_events.jsonl")
                   if e.get("type") == "triage_entry_expired"]
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["rule_id"], "mndp-broadcast")
            self.assertEqual(evs[0]["runtime_version"],
                             rt.RUNTIME_VERSION)
            self.assertEqual(_jsonl(td / "triage.jsonl"), [])
            self.assertEqual(p.triage.summary()["expired_ignored"],
                             ["mndp-broadcast"])

    def test_disabled_no_triage_jsonl_and_no_report_key(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            p = self._pipeline(td)
            p.handle_flow(self._mndp_flow(1000.0), "gc")
            rep = p.run_common_tail({"packets": 0})
            self.assertFalse((td / "triage.jsonl").exists())
            self.assertNotIn("triage", rep)
            self.assertEqual(len(_jsonl(td / "decisions.jsonl")), 1)

    def test_error_decisions_never_triaged(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules = self._load_file({"version": 1,
                                     "entries": [_entry()]}, td)
            p = self._pipeline(td, triage=rules, degraded=False)
            p.handle_flow(self._mndp_flow(1000.0, f1=float("nan")), "gc")
            p.run_common_tail({"packets": 0})
            dec = _jsonl(td / "decisions.jsonl")[0]
            self.assertEqual(dec["verdict"], "error")
            self.assertEqual(_jsonl(td / "triage.jsonl"), [])


# ------------------------------------------------------------- CLI


class TriageCli(unittest.TestCase):
    def _replay_args(self, triage_path, out):
        import argparse
        return argparse.Namespace(
            pcaps=["unused.pcap"], eve=None, out=str(out),
            triage=str(triage_path), known_resolvers=None)

    def test_invalid_triage_refuses_before_scorer_load(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text('{"version": 2, "entries": []}')
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_replay(self._replay_args(bad, td))
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --triage", err.getvalue())

    def test_missing_triage_file_refuses(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            err = io.StringIO()
            with mock.patch.object(cli, "_scorer",
                                   side_effect=AssertionError(
                                       "scorer loaded!")):
                with contextlib.redirect_stderr(err):
                    rc = cli.cmd_replay(
                        self._replay_args(Path(td) / "nope.json", td))
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --triage", err.getvalue())


# -------------------------------------------------------- triage-sim


class TriageSim(unittest.TestCase):
    def _write_run(self, root, name, records, gz_only=False):
        d = root / name
        d.mkdir(parents=True)
        if gz_only:
            import gzip
            payload = "".join(json.dumps(r) + "\n" for r in records)
            with gzip.open(d / "decisions.jsonl.gz", "wt") as f:
                f.write(payload)
            return d
        with open(d / "decisions.jsonl", "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return d

    def _sim_rec(self, src="10.0.0.1", sport=40000,
                 dst="192.168.31.255", dport=5678, proto="udp",
                 route="uncertain", verdict="normal", fused=0.5,
                 ts="1000.0", key=None):
        r = _rec(src=src, sport=sport, dst=dst, dport=dport,
                 proto=proto, route=route, verdict=verdict, fused=fused,
                 ts=ts)
        r["decision_wall_ts"] = datetime(
            2026, 9, 29, tzinfo=timezone.utc).timestamp()
        if key is not None:
            r["key"] = key
        return r

    def _snapshot(self, root):
        out = {}
        for p in sorted(Path(root).rglob("*")):
            if p.is_file():
                out[str(p.relative_to(root))] = p.read_bytes()
            else:
                out[str(p.relative_to(root)) + "/"] = b""
        return out

    def test_sim_counts_percentages_skipped_and_readonly(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules_path = td / "triage.rules.json"
            rules_path.write_text(json.dumps(
                {"version": 1, "entries": [
                    _entry(eid="mndp-broadcast"),
                    _entry(eid="bad-host", kind="ioc",
                           match={"remote": "10.9.9.0/24"})]}))
            mndp = self._sim_rec(ts="1000.0")
            mndp_dup = dict(mndp)            # same key: deduped
            atk = self._sim_rec(ts="1001.0", verdict="attack",
                                fused=0.99)
            ioc = self._sim_rec(ts="1002.0", dst="10.9.9.9")
            normal = self._sim_rec(ts="1003.0", dst="10.10.10.10",
                                   dport=443, proto="tcp",
                                   route="confident_normal")
            err = self._sim_rec(ts="1004.0", verdict="error",
                                fused=None)   # allow match, but error
            self._write_run(td, "run-a", [
                mndp, mndp_dup, atk, ioc, normal, err])
            self._write_run(td, "run-b", [self._sim_rec(ts="1000.0")])
            self._write_run(td, "run-gz", [mndp], gz_only=True)
            (td / "stray.txt").write_text("not a run")
            before = self._snapshot(td)
            args = io.StringIO()
            with contextlib.redirect_stdout(args):
                rc = cli.main(["triage-sim", "--triage",
                               str(rules_path), "--runs", str(td),
                               "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(args.getvalue())
            self.assertEqual(self._snapshot(td), before)   # read-only
            self.assertEqual(res["totals"]["decisions"], 6)
            self.assertEqual(res["totals"]["duplicates_suppressed"], 1)
            self.assertEqual(res["totals"]["uncertain"], 5)
            self.assertEqual(res["totals"]["uncertain_normal"], 3)
            self.assertEqual(res["totals"]["allow_converted"], 2)
            self.assertAlmostEqual(
                res["totals"]["allow_pct_of_uncertain"], 40.0)
            self.assertEqual(res["totals"]["ioc_converted"], 1)
            self.assertAlmostEqual(
                res["totals"]["ioc_pct_of_uncertain_normal"], 33.33)
            rule = res["rules"]["mndp-broadcast"]
            self.assertEqual(rule["kind"], "allow")
            self.assertEqual(rule["matched"], 3)   # 2 conv + 1 attack tag
            self.assertEqual(rule["to_confident_normal"], 2)
            self.assertEqual(rule["allowlisted_attack"], 1)
            self.assertEqual(rule["runs"], ["run-a", "run-b"])
            ioc_rule = res["rules"]["bad-host"]
            self.assertEqual(ioc_rule["matched"], 1)
            self.assertEqual(ioc_rule["to_confident_attack"], 1)
            self.assertEqual(ioc_rule["runs"], ["run-a"])
            self.assertEqual(res["skipped"], ["run-gz"])
            runs = {r["run"]: r for r in res["runs"]}
            self.assertEqual(runs["run-a"]["decisions"], 5)
            self.assertEqual(runs["run-a"]["duplicates_suppressed"], 1)
            self.assertEqual(runs["run-b"]["decisions"], 1)

    def test_sim_plain_output_mentions_rules_and_totals(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rules_path = td / "triage.rules.json"
            rules_path.write_text(json.dumps(
                {"version": 1, "entries": [_entry()]}))
            self._write_run(td, "run-a", [self._sim_rec()])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["triage-sim", "--triage",
                               str(rules_path), "--runs", str(td)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("mndp-broadcast", out)
            self.assertIn("allow", out)
            self.assertIn("uncertain", out)

    def test_sim_invalid_triage_refuses(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            bad = td / "bad.json"
            bad.write_text('{"version": 9, "entries": []}')
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["triage-sim", "--triage", str(bad),
                               "--runs", str(td)])
            self.assertEqual(rc, 2)
            self.assertIn("nids: invalid --triage", err.getvalue())


if __name__ == "__main__":
    unittest.main()
