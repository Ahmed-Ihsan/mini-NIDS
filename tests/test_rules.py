"""Rule channel (delta 24, product change list items 2-5).

Suricata policy, Zeek notice filter, notice tail, D28 advisory ranking
and the Pipeline wiring (rules=None byte-identical; advisory D28 never
opens an incident).
"""
import json
import os
import tempfile
import unittest
from pathlib import Path


def _jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def _alert(sid=2006546, sev=1, msg="ET SCAN LibSSH Based Frequent SSH "
           "Connections Likely BruteForce Attack",
           cls="attempted administrator privilege gain", ts=1000.0,
           src="172.30.0.50", dst="172.30.0.11", dport=22):
    return {"engine": "suricata", "ts": ts, "src_ip": src,
            "src_port": 40000, "dst_ip": dst, "dst_port": dport,
            "proto": "TCP", "sid": sid, "msg": msg, "cls": cls, "sev": sev}


def _notice(note="Scan::Port_Scan", ts=1000.0, src="172.30.0.50",
            dst="172.30.0.10"):
    n = {"ts": ts, "note": note, "src": src,
         "msg": "%s scanned at least 15 unique ports" % src}
    if dst is not None:
        n["dst"] = dst
    return n


class SuricataPolicy(unittest.TestCase):
    def _why(self, **kw):
        from nids.rules import suricata_reject_reason
        return suricata_reject_reason(_alert(**kw))

    def test_attack_signatures_pass(self):
        self.assertIsNone(self._why())
        self.assertIsNone(self._why(sid=2008538, sev=2,
                                    msg="ET SCAN Sqlmap SQL Injection Scan",
                                    cls="attempted information leak"))

    def test_dnscat2_local_rules_pass(self):
        for sid in (9000001, 9000002, 9000003):
            self.assertIsNone(self._why(
                sid=sid, sev=1, msg="LOCAL DNS tunnel - x",
                cls="a network trojan was detected"))

    def test_severity_three_rejected(self):
        self.assertEqual(self._why(sev=3), "severity")

    def test_to_tld_and_simplehttp_disabled(self):
        self.assertEqual(self._why(sid=2027757, sev=2,
                                   msg="ET DNS Query for .to TLD",
                                   cls="potentially bad traffic"),
                         "disabled_sid")
        self.assertEqual(self._why(sid=2034636, sev=2), "disabled_sid")

    def test_info_policy_and_engine_events_rejected(self):
        self.assertEqual(self._why(sid=1, sev=2, msg="ET INFO Something"),
                         "info_policy")
        self.assertEqual(self._why(sid=2, sev=1, msg="ET POLICY Something"),
                         "info_policy")
        self.assertEqual(self._why(sid=3, sev=1,
                                   msg="SURICATA STREAM something"),
                         "info_policy")
        self.assertEqual(self._why(
            sid=4, sev=1, msg="ET ATTACK_RESPONSE x",
            cls="Potential Corporate Privacy Violation"), "info_policy")

    def test_missing_or_garbage_fields_never_raise(self):
        from nids.rules import suricata_reject_reason
        self.assertEqual(suricata_reject_reason({}), "severity")
        self.assertEqual(suricata_reject_reason({"sev": "x"}), "severity")
        self.assertIsNone(suricata_reject_reason({"sev": 1, "sid": "x"}))


class ZeekPolicy(unittest.TestCase):
    def test_scan_and_bruteforce_notes_pass_others_rejected(self):
        from nids.rules import zeek_reject_reason
        for note in ("Scan::Address_Scan", "Scan::Port_Scan",
                     "SSH::Password_Guessing", "FTP::Bruteforcing"):
            self.assertIsNone(zeek_reject_reason({"note": note}))
        for note in ("CaptureLoss::Too_Little_Traffic",
                     "SSL::Invalid_Server_Cert", None):
            self.assertEqual(zeek_reject_reason({"note": note}), "note")

    def test_address_scan_record_has_wildcard_dst(self):
        from nids.rules import zeek_record
        r = zeek_record(_notice(note="Scan::Address_Scan", dst=None))
        self.assertEqual(r["attrs"]["dst_ip"], "*")
        self.assertEqual(r["reason"], "zeek:Scan::Address_Scan")
        self.assertEqual(r["verdict"], "attack")


class DecisionTimestamps(unittest.TestCase):
    def test_local_datetime_string_ts_is_indexed(self):
        """Live/replay decisions carry ts "YYYY-mm-dd HH:MM:SS" (local)."""
        from datetime import datetime
        from nids.rules import RuleChannel
        ch = RuleChannel(d28_role="advisory")
        ch.observe_decision({"ts": "2026-10-09 03:25:32", "fused": 0.992,
                             "attrs": {"src_ip": "a", "dst_ip": "b"}})
        t = datetime.fromisoformat("2026-10-09 03:25:32").timestamp()
        adv = ch.enrich({"signature": "suricata:9000001", "src_ip": "a",
                         "dst_ip": "b", "first_seen": t + 1,
                         "last_seen": t + 30})["d28_advisory"]
        self.assertEqual((adv["priority"], adv["max_fused"]),
                         ("high", 0.992))

    def test_rule_protocol_matches_decision_log(self):
        from nids.rules import suricata_record, zeek_record
        self.assertEqual(suricata_record(_alert())["attrs"]["protocol"], "6")
        n = dict(_notice(), p="22/tcp")
        self.assertEqual(zeek_record(n)["attrs"]["protocol"], "6")


class NoticeTailBehaviour(unittest.TestCase):
    def test_existing_lines_skipped_new_lines_read(self):
        from nids.rules import NoticeTail
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "notice.log"
            p.write_text(json.dumps(_notice(ts=1.0)) + "\n")
            got = []
            t = NoticeTail(p, got.append)
            t.poll_once()
            self.assertEqual(got, [])
            with open(p, "a") as f:
                f.write(json.dumps(_notice(ts=2.0)) + "\n")
                f.write('{"partial": ')          # no newline yet
            t.poll_once()
            self.assertEqual([n["ts"] for n in got], [2.0])
            with open(p, "a") as f:
                f.write('1}\nnot json\n')
            t.poll_once()
            self.assertEqual(got[-1], {"partial": 1})
            self.assertEqual(t.errors, 1)

    def test_symlink_flip_to_new_file_restarts_at_zero(self):
        from nids.rules import NoticeTail
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "run-a"
            b = Path(td) / "run-b"
            a.mkdir()
            b.mkdir()
            (a / "notice.log").write_text(
                json.dumps(_notice(ts=1.0)) * 3 + "\n")
            cur = Path(td) / "current"
            os.symlink("run-a", cur)
            got = []
            t = NoticeTail(cur / "notice.log", got.append)
            (b / "notice.log").write_text(json.dumps(_notice(ts=9.0)) + "\n")
            os.unlink(cur)
            os.symlink("run-b", cur)
            t.poll_once()
            self.assertEqual([n["ts"] for n in got], [9.0])

    def test_from_start_reads_existing(self):
        from nids.rules import NoticeTail
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "notice.log"
            p.write_text(json.dumps(_notice(ts=1.0)) + "\n")
            got = []
            NoticeTail(p, got.append, from_start=True).poll_once()
            self.assertEqual(len(got), 1)


class ChannelUnit(unittest.TestCase):
    def test_bad_role_refused(self):
        from nids.rules import RuleChannel
        with self.assertRaises(ValueError):
            RuleChannel(d28_role="loud")

    def test_stale_alerts_dropped_in_live(self):
        from nids.rules import RuleChannel, STALE_SLACK_S
        ch = RuleChannel(min_ts=10_000.0)
        got = []
        ch.bind(got.append, tempfile.mkdtemp())
        ch.on_suricata_alert(_alert(ts=10_000.0 - STALE_SLACK_S - 1))
        ch.on_suricata_alert(_alert(ts=10_000.0 - 1))
        self.assertEqual(len(got), 1)
        s = ch.summary()["suricata"]
        self.assertEqual((s["seen"], s["accepted"], s["rejected"]["stale"]),
                         (2, 1, 1))

    def test_rejected_alerts_counted_never_submitted(self):
        from nids.rules import RuleChannel
        with tempfile.TemporaryDirectory() as td:
            ch = RuleChannel()
            got = []
            ch.bind(got.append, td)
            ch.on_suricata_alert(_alert(sev=3))
            ch.on_zeek_notice(_notice(note="CaptureLoss::Too_Little_Traffic"))
            self.assertEqual(got, [])
            self.assertFalse((Path(td) / "rule_alerts.jsonl").exists())
            s = ch.summary()
            self.assertEqual(s["suricata"]["rejected"]["severity"], 1)
            self.assertEqual(s["zeek"]["rejected"]["note"], 1)

    def test_advisory_priority(self):
        from nids.rules import RuleChannel
        ch = RuleChannel(d28_role="advisory", tau_att=0.99, tau_norm=0.95)
        dec = {"ts": "1000.0", "fused": 0.995,
               "attrs": {"src_ip": "172.30.0.50", "dst_ip": "172.30.0.11"}}
        ch.observe_decision(dec)
        ch.observe_decision(dict(dec, fused=0.5))       # below tau_norm
        ch.observe_decision(dict(dec, ts="garbage"))    # unparsable ts
        inc = {"signature": "suricata:2006546", "src_ip": "172.30.0.11",
               "dst_ip": "172.30.0.50", "first_seen": 1010.0,
               "last_seen": 1020.0}
        adv = ch.enrich(inc)["d28_advisory"]
        self.assertEqual((adv["priority"], adv["max_fused"], adv["n_scored"],
                          adv["lookup"]), ("high", 0.995, 1, "pair"))
        far = dict(inc, first_seen=5000.0, last_seen=5000.0)
        self.assertEqual(ch.enrich(far)["d28_advisory"]["priority"], "none")
        scan = dict(inc, signature="zeek:scan::address_scan",
                    src_ip="172.30.0.50", dst_ip="*")
        adv = ch.enrich(scan)["d28_advisory"]
        self.assertEqual((adv["priority"], adv["lookup"]), ("high", "host"))
        self.assertEqual(ch.enrich(dict(inc, signature="core_threshold")),
                         {})


class _Scorer:
    """f1 >= 0.99 -> core attack; else normal."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {"att": 0.99, "norm": 0.95}

    def score_row(self, x):
        v = float(x[0])
        a = v >= 0.99
        return {"pcts": {}, "fused": v, "fusion_pred": a, "core_alert": a,
                "spec_alarms": {"multimodz": False},
                "route": "confident_attack" if a else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


class _HookTeacher:
    """Non-degraded teacher stub exposing the LiveTeacher on_alert hook."""
    degraded = False
    warning = None

    def __init__(self):
        self.alerts = []
        self.on_alert = None

    def start(self):
        pass

    def stop(self):
        pass

    def correlate(self, flows):
        return {}

    def emit(self, a):
        self.alerts.append(a)
        self.on_alert(a)


def _flow(ts, f1, src="172.30.0.50", dst="172.30.0.11", dport=22):
    return {"timestamp": ts, "src_ip": src, "src_port": 40000,
            "dst_ip": dst, "dst_port": dport, "protocol": "tcp", "f1": f1}


class PipelineWiring(unittest.TestCase):
    def _run(self, td, rules, alert=True):
        from nids.runtime import AuditWorker, Pipeline
        teacher = _HookTeacher()
        p = Pipeline("replay", _Scorer(), td, teacher=teacher, rules=rules)
        p.worker = AuditWorker(p.sink, td)
        p.worker.start()
        if rules is not None:
            rules.start()
        p.handle_flow(_flow(1000.0, 0.995), "gc")          # D28 attack
        p.handle_flow(_flow(1001.0, 0.10, dst="10.0.0.9"), "gc")
        p.handle_flow(_flow(1002.0, 0.999, src="10.1.1.1",
                            dst="10.2.2.2", dport=80), "gc")
        if alert and teacher.on_alert is not None:
            teacher.emit(_alert(ts=1003.0, src="172.30.0.11",
                                dst="172.30.0.50"))
            teacher.emit(_alert(ts=1004.0, sev=3))          # rejected
        rep = p.run_common_tail({"packets": 0})
        return rep

    def test_rules_none_has_no_rule_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            rep = self._run(td, None)
            self.assertNotIn("rules", rep)
            self.assertFalse((Path(td) / "rule_alerts.jsonl").exists())
            sigs = sorted(i["signature"] for i in
                          _jsonl(Path(td) / "incidents.jsonl"))
            self.assertEqual(sigs, ["core_threshold", "core_threshold"])

    def test_advisory_rules_only_incidents_ranked_by_d28(self):
        from nids.rules import RuleChannel
        with tempfile.TemporaryDirectory() as td:
            rep = self._run(td, RuleChannel(d28_role="advisory"))
            incs = _jsonl(Path(td) / "incidents.jsonl")
            self.assertEqual([i["signature"] for i in incs],
                             ["suricata:2006546"])
            inc = incs[0]
            self.assertEqual(inc["d28_advisory"]["priority"], "high")
            self.assertEqual(inc["d28_advisory"]["max_fused"], 0.995)
            self.assertEqual(inc["rule"]["engine"], "suricata")
            # D28 decisions are still written, verdicts untouched
            decs = _jsonl(Path(td) / "decisions.jsonl")
            self.assertEqual([d["verdict"] for d in decs],
                             ["attack", "normal", "attack"])
            self.assertEqual(len(_jsonl(Path(td) / "rule_alerts.jsonl")), 1)
            r = rep["rules"]
            self.assertEqual(r["d28_role"], "advisory")
            self.assertEqual((r["suricata"]["seen"],
                              r["suricata"]["accepted"]), (2, 1))
            self.assertEqual(rep["aggregation"]["incidents"], 1)

    def test_alerting_role_keeps_d28_incidents_and_adds_rules(self):
        from nids.rules import RuleChannel
        with tempfile.TemporaryDirectory() as td:
            self._run(td, RuleChannel(d28_role="alerting"))
            sigs = sorted(i["signature"] for i in
                          _jsonl(Path(td) / "incidents.jsonl"))
            self.assertEqual(sigs, ["core_threshold", "core_threshold",
                                    "suricata:2006546"])

    def test_zeek_notices_become_incidents(self):
        from nids.rules import RuleChannel
        with tempfile.TemporaryDirectory() as td:
            notice = Path(td) / "notice.log"
            notice.write_text(
                json.dumps(_notice(ts=1003.0)) + "\n"
                + json.dumps(_notice(note="CaptureLoss::X", ts=1003.5))
                + "\n")
            ch = RuleChannel(zeek_notice=notice, d28_role="advisory",
                             notice_from_start=True, notice_poll_s=3600)
            rep = self._run(Path(td) / "run", ch, alert=False)
            incs = _jsonl(Path(td) / "run" / "incidents.jsonl")
            self.assertEqual([i["signature"] for i in incs],
                             ["zeek:scan::port_scan"])
            self.assertEqual(rep["rules"]["zeek"]["rejected"]["note"], 1)


class LiveTeacherHook(unittest.TestCase):
    def test_on_alert_called_and_drain_reads_unpolled_lines(self):
        from nids.alerts import LiveTeacher
        with tempfile.TemporaryDirectory() as td:
            eve = Path(td) / "eve.json"
            rec = {"timestamp": "2026-10-06T12:00:00.000000+0000",
                   "event_type": "alert", "src_ip": "1.1.1.1",
                   "src_port": 1, "dest_ip": "2.2.2.2", "dest_port": 22,
                   "proto": "TCP",
                   "alert": {"signature_id": 2006546, "signature": "x",
                             "category": "c", "severity": 1}}
            eve.write_text(json.dumps(rec) + "\n")
            t = LiveTeacher(eve)
            got = []
            t.on_alert = got.append
            t.drain()                     # never started: one poll
            self.assertEqual([a["sid"] for a in got], [2006546])

            def boom(a):
                raise RuntimeError("x")
            t.on_alert = boom
            with open(eve, "a") as f:
                f.write(json.dumps(rec) + "\n")
            t.drain()                     # a failing hook never raises
            self.assertEqual(len(t.alerts), 2)


class CliRefusals(unittest.TestCase):
    def _opts(self, **kw):
        import argparse
        from nids.cli import _rules_opts_or_exit
        ns = argparse.Namespace(rules=False, d28_role="alerting",
                                zeek_notice=None)
        for k, v in kw.items():
            setattr(ns, k, v)
        return _rules_opts_or_exit(ns)

    def test_defaults_disable_channel(self):
        self.assertIsNone(self._opts())

    def test_advisory_or_notice_without_rules_refused(self):
        self.assertEqual(self._opts(d28_role="advisory"), 2)
        self.assertEqual(self._opts(zeek_notice="/x"), 2)

    def test_enabled_returns_options(self):
        self.assertEqual(self._opts(rules=True, d28_role="advisory",
                                    zeek_notice="/x"),
                         {"d28_role": "advisory", "zeek_notice": "/x"})


if __name__ == "__main__":
    unittest.main()
