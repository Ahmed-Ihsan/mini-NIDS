#!/usr/bin/env python3
"""V1.10 corroboration exemption tests — D30 amendment (owner-approved,
2026-10-06): a closed incident corroborated by the channel's OWN attack
evidence (sweep / beacon_pair / dns_unexpected_server events) is never
demoted to background_suspect, and carries the additive
"corroborated_by" key ONLY when the exemption suppressed a tag. Plus
the read-only corr-sim command over recorded runs.

Run:  python3 tests/test_correlation_corroboration.py -v   (stdlib
unittest; no new deps). Event-time only: no test sleeps for window
logic (spec 2026-09-19-temporal-correlation-design sections 3, 5 and
the 2026-10-06 amendment section). Additive suite: tests/
test_correlation.py and the beacon/DNS suites are NOT touched.
"""
import contextlib
import gzip
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

import nids.correlation as corr_mod  # noqa: E402
import nids.cli as cli  # noqa: E402
from nids.correlation import (  # noqa: E402
    BEACON_COOLDOWN_S, GC_EVERY, GC_HORIZON_S, CorrelationChannel)
from nids.aggregation import AlertAggregator  # noqa: E402

RESOLVERS = frozenset({"192.168.31.1"})


def _flow(ts, fused=0.985, src="10.0.0.9", sport="50000", dst="10.0.0.2",
          dport="53", proto="17", verdict="normal", key=None):
    """Minimal decision record (mirrors tests/test_correlation.py)."""
    return {
        "type": "decision", "verdict": verdict,
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": "confident_attack" if verdict == "attack" else "uncertain",
        "fused": fused, "reason": "core_threshold" if verdict == "attack"
        else "gray_zone",
        "key": key if key is not None else "k%s-%s-%s" % (ts, src, sport),
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
    }


def _sweep_burst(ch, t0, first_port=1, src="10.0.0.9"):
    """60 distinct ports inside the window + one quiet driver 6 s
    later -> exactly ONE sweep_vertical event (span [t0, t0+0.059])."""
    for i in range(60):
        ch.submit(_flow(t0 + i * 0.001, fused=0.10, src=src,
                        dport=str(first_port + i), proto="tcp",
                        key="sw%s-%d" % (t0, i)))
    ch.submit(_flow(t0 + 6.0, fused=0.10, src=src, dport="80",
                    proto="tcp", key="swq%s" % t0))


def _beacon_fire(ch, src="10.0.0.9", dst="10.0.0.2"):
    """20 stable in-band flows, 30 s apart (t = 0..570) -> the pair
    fires exactly once: BCN-000001 with [first_ts, last_ts] =
    [0.0, 570.0] (rule pinned by tests/test_correlation_beacon.py)."""
    for i in range(20):
        fused = 0.985 + (0.0005 if i % 2 == 0 else -0.0005)
        ch.submit(_flow(30.0 * i, fused=fused, src=src, dst=dst,
                        key="bcn%d" % i))


def _incident(iid, gk, src="10.0.0.9", dst="10.0.0.2", proto="17",
              first=0.0, last=0.0):
    return {"incident_id": iid, "group_key": gk, "src_ip": src,
            "dst_ip": dst, "protocol": proto, "first_seen": first,
            "last_seen": last}


class HorizonConstant(unittest.TestCase):
    def test_derived_from_the_beacon_cooldown_not_tuned(self):
        # The horizon is DERIVED, never tuned: a persisting beacon/dns
        # pair re-fires at most once per its 900 s cooldown, so a
        # corroborated pair always has an event within that horizon of
        # any incident it covers.
        self.assertEqual(corr_mod.CORROBORATION_HORIZON_S,
                         BEACON_COOLDOWN_S)
        self.assertEqual(corr_mod.CORROBORATION_HORIZON_S, 900.0)


class BeaconCorroboration(unittest.TestCase):
    GK = "10.0.0.9|10.0.0.2|core_threshold|17"

    def _channel(self, td):
        p = Path(td) / "correlation.jsonl"
        ch = CorrelationChannel(p)
        _beacon_fire(ch)
        return p, ch

    def test_long_persistent_with_beacon_in_horizon_not_tagged(self):
        with tempfile.TemporaryDirectory() as td:
            p, ch = self._channel(td)
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         first=0.0, last=0.0))
            # rule would fire: 3200 - group first_seen 0 >= 1800.
            # Corroboration law: beacon.last_ts 570 >= 1400 - 900 = 500.
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               first=1400.0, last=3200.0))
            self.assertEqual(out["correlation"], {
                "background_suspect": False, "rule": None,
                "sweep_event_ids": [],
                "corroborated_by": ["BCN-000001"]})
            # no background_tag line: the exemption suppressed it (the
            # file holds the beacon record only)
            lines = [json.loads(l) for l in p.read_text().splitlines()]
            self.assertEqual([r["type"] for r in lines],
                             ["beacon_pair"])
            self.assertEqual(ch.stop_flush()["background_tags"], 0)

    def test_beacon_older_than_horizon_still_tags(self):
        # Same group, but the incident starts > 900 s after the last
        # beacon fire: 570 < 1500 - 900 -> NOT corroborated.
        with tempfile.TemporaryDirectory() as td:
            p, ch = self._channel(td)
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         first=0.0, last=0.0))
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               first=1500.0, last=3300.0))
            self.assertEqual(out["correlation"], {
                "background_suspect": True, "rule": "long_persistent",
                "sweep_event_ids": []})
            lines = [json.loads(l) for l in p.read_text().splitlines()]
            tags = [r for r in lines if r["type"] == "background_tag"]
            self.assertEqual(len(tags), 1)
            self.assertEqual(tags[0]["tag_id"], "TAG-000001")
            self.assertEqual(tags[0]["incident_id"], "INC-000002")
            self.assertEqual(tags[0]["rule"], "long_persistent")
            self.assertEqual(tags[0]["ts"], 3300.0)

    def test_direction_agnostic_pair_matches(self):
        # incident reversed: src .2 -> dst .9 — the {src,dst} set law.
        with tempfile.TemporaryDirectory() as td:
            p, ch = self._channel(td)
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         src="10.0.0.2", dst="10.0.0.9",
                                         first=0.0, last=0.0))
            out = ch.enrich_incident(_incident(
                "INC-000002", self.GK, src="10.0.0.2", dst="10.0.0.9",
                first=1400.0, last=3200.0))
            self.assertFalse(out["correlation"]["background_suspect"])
            self.assertIsNone(out["correlation"]["rule"])
            self.assertEqual(out["correlation"]["corroborated_by"],
                             ["BCN-000001"])

    def test_different_protocol_does_not_corroborate(self):
        # proto law: the incident's protocol must match the event's.
        with tempfile.TemporaryDirectory() as td:
            p, ch = self._channel(td)
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         proto="6", first=0.0, last=0.0))
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               proto="6", first=1400.0,
                                               last=3200.0))
            self.assertEqual(out["correlation"], {
                "background_suspect": True, "rule": "long_persistent",
                "sweep_event_ids": []})
            self.assertNotIn("corroborated_by", out["correlation"])
            ch.stop_flush()


class SweepCorroboration(unittest.TestCase):
    GK = "10.0.0.9|10.0.0.2|core_threshold|tcp"

    def test_burst_repeat_suppressed_by_overlapping_sweep(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            _sweep_burst(ch, 1000.0)     # COR-000001 [1000.0, 1000.059]
            for i, t in enumerate((500.0, 600.0, 700.0, 800.0), 1):
                out = ch.enrich_incident(_incident(
                    "INC-%06d" % i, self.GK, proto="tcp", first=t,
                    last=t))
                self.assertFalse(out["correlation"]["background_suspect"])
            # 5th close inside W_BG: burst_repeat would fire, the
            # overlapping sweep event (src match + span overlap)
            # exempts it
            out = ch.enrich_incident(_incident(
                "INC-000005", self.GK, proto="tcp", first=1000.03,
                last=1000.03))
            self.assertEqual(out["correlation"], {
                "background_suspect": False, "rule": None,
                "sweep_event_ids": ["COR-000001"],
                "corroborated_by": ["COR-000001"]})
            s = ch.stop_flush()
        self.assertEqual(s["background_tags"], 0)
        self.assertEqual(s["corroborated_exempt"], 1)

    def test_sweep_in_history_but_no_overlap_still_tags(self):
        # A sweep event from the same src that does NOT overlap the
        # incident span is no corroboration (the strict join law).
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            _sweep_burst(ch, 1000.0)
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         proto="tcp", first=0.0,
                                         last=0.0))
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               proto="tcp", first=1400.0,
                                               last=3200.0))
            self.assertEqual(out["correlation"], {
                "background_suspect": True, "rule": "long_persistent",
                "sweep_event_ids": []})
            ch.stop_flush()


class DnsCorroboration(unittest.TestCase):
    GK = "10.0.0.9|10.0.0.2|core_threshold|17"

    def test_dns_unexpected_event_corroborates(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            ch.submit(_flow(5000.0, fused=0.10))   # first sight: DNS-1
            for i, t in enumerate((4900.0, 5000.0, 5100.0, 5200.0), 1):
                ch.enrich_incident(_incident("INC-%06d" % i, self.GK,
                                             first=t, last=t))
            # 5th close: burst_repeat would fire; DNS-000001
            # [5000, 5000] is inside the horizon (5300 - 900 = 4400).
            out = ch.enrich_incident(_incident("INC-000005", self.GK,
                                               first=5300.0, last=5300.0))
            self.assertEqual(out["correlation"], {
                "background_suspect": False, "rule": None,
                "sweep_event_ids": [],
                "corroborated_by": ["DNS-000001"]})
            s = ch.stop_flush()
            lines = [json.loads(l) for l in p.read_text().splitlines()]
        self.assertEqual([r["type"] for r in lines],
                         ["dns_unexpected_server"])
        self.assertEqual(s["background_tags"], 0)
        self.assertEqual(s["corroborated_exempt"], 1)

    def test_dns_event_corroborates_the_other_transport(self):
        """2026-10-07 review fix: a dns pair merges TCP and UDP :53
        and its record's protocol is only the window's first flow, so
        a TCP incident is corroborated by a record stamped "17" — a
        non-TCP/UDP incident on the same pair is not."""
        gk_tcp = "10.0.0.9|10.0.0.2|core_threshold|6"
        gk_icmp = "10.0.0.9|10.0.0.2|core_threshold|1"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            ch.submit(_flow(5000.0, fused=0.10))   # UDP first: DNS-1
            for gk, proto in ((gk_tcp, "6"), (gk_icmp, "1")):
                for i, t in enumerate((4900.0, 5000.0, 5100.0,
                                       5200.0), 1):
                    ch.enrich_incident(_incident(
                        "INC-%s-%d" % (proto, i), gk, proto=proto,
                        first=t, last=t))
            tcp = ch.enrich_incident(_incident(
                "INC-6-5", gk_tcp, proto="6", first=5300.0, last=5300.0))
            icmp = ch.enrich_incident(_incident(
                "INC-1-5", gk_icmp, proto="1", first=5300.0,
                last=5300.0))
            ch.stop_flush()
        self.assertEqual(tcp["correlation"]["corroborated_by"],
                         ["DNS-000001"])
        self.assertFalse(tcp["correlation"]["background_suspect"])
        self.assertTrue(icmp["correlation"]["background_suspect"])
        self.assertEqual(icmp["correlation"]["rule"], "burst_repeat")

    def test_dns_event_outside_horizon_still_tags(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            ch.submit(_flow(1000.0, fused=0.10))   # DNS-000001 [1000]
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         first=0.0, last=300.0))
            # 2100 - 900 = 1200 > 1000: outside the horizon
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               first=2100.0, last=2100.0))
            # burst_repeat: last_seens [300, 2100] -> only 2; the rule is
            # long_persistent (2100 - 0 >= 1800)
            self.assertEqual(out["correlation"], {
                "background_suspect": True, "rule": "long_persistent",
                "sweep_event_ids": []})
            ch.stop_flush()


class Bookkeeping(unittest.TestCase):
    GK = "10.0.0.9|10.0.0.2|core_threshold|tcp"

    def test_exempt_close_still_advances_the_group_state(self):
        # An exempt close updates last_seens exactly as today. The
        # later uncorroborated close is tagged ONLY because the exempt
        # close counted: at t=700 the W_BG window prunes to
        # [100, 200, 300, 400.03(exempt), 700] == 5 -> burst_repeat;
        # without the exempt close in the bookkeeping it would see 4
        # and stay untagged.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            _sweep_burst(ch, 400.0)      # COR-000001 [400.0, 400.059]
            for i, t in enumerate((0.0, 100.0, 200.0, 300.0), 1):
                ch.enrich_incident(_incident("INC-%06d" % i, self.GK,
                                             proto="tcp", first=t,
                                             last=t))
            out = ch.enrich_incident(_incident("INC-000005", self.GK,
                                               proto="tcp", first=400.03,
                                               last=400.03))
            self.assertEqual(out["correlation"]["corroborated_by"],
                             ["COR-000001"])       # exempt (would tag)
            out = ch.enrich_incident(_incident("INC-000006", self.GK,
                                               proto="tcp", first=700.0,
                                               last=700.0))
            self.assertEqual(out["correlation"], {
                "background_suspect": True, "rule": "burst_repeat",
                "sweep_event_ids": []})
            tags = [json.loads(l) for l in p.read_text().splitlines()
                    if '"background_tag"' in l]
            self.assertEqual([r["tag_id"] for r in tags], ["TAG-000001"])
            self.assertEqual(tags[0]["incident_id"], "INC-000006")
            self.assertEqual(tags[0]["ts"], 700.0)
            ch.stop_flush()


class ByteIdentity(unittest.TestCase):
    """With no corroborating events every incident line and
    correlation.jsonl stay byte-identical to the pre-change law."""

    GK = "10.0.0.1|10.0.0.2|core_threshold|tcp"

    def test_incident_lines_and_tag_file_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # The pre-change law for THIS event-less scenario, pinned
            # by tests/test_correlation.py (BackgroundTagger): exactly
            # the 5th close is a burst_repeat tag.
            def pre_change_law(inc):
                suspect = inc["incident_id"] == "INC-000005"
                return {"correlation": {
                    "background_suspect": suspect,
                    "rule": "burst_repeat" if suspect else None,
                    "sweep_event_ids": []}}
            golden = AlertAggregator(d / "golden.jsonl",
                                     enrich=pre_change_law)
            ch = CorrelationChannel(d / "correlation.jsonl")
            real = AlertAggregator(d / "incidents.jsonl",
                                   enrich=ch.enrich_incident)
            decs = [_flow(100.0 * i, fused=0.99, src="10.0.0.1",
                          dst="10.0.0.2", dport="443", proto="tcp",
                          verdict="attack", key="atk%d" % i)
                    for i in range(1, 6)]
            for rec in decs:      # same closes, same group state
                golden.submit(rec)
            golden.stop_flush()
            for rec in decs:
                real.submit(rec)
            real.stop_flush()
            ch.stop_flush()
            self.assertEqual((d / "incidents.jsonl").read_bytes(),
                             (d / "golden.jsonl").read_bytes())
            # correlation.jsonl: exactly the pinned background_tag line
            self.assertEqual(
                (d / "correlation.jsonl").read_text(),
                json.dumps({"type": "background_tag",
                            "tag_id": "TAG-000001",
                            "incident_id": "INC-000005",
                            "group_key": self.GK,
                            "rule": "burst_repeat", "ts": 500.0}) + "\n")

    def test_summary_key_absent_when_zero_and_present_when_exempt(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ch = CorrelationChannel(d / "a.jsonl")
            for i in range(1, 6):     # one tag, no corroboration
                ch.enrich_incident(_incident("INC-%06d" % i, self.GK,
                                             src="10.0.0.1",
                                             dst="10.0.0.2", proto="tcp",
                                             first=100.0 * i,
                                             last=100.0 * i))
            s = ch.stop_flush()
            self.assertNotIn("corroborated_exempt", s)
            ch2 = CorrelationChannel(d / "b.jsonl")
            _sweep_burst(ch2, 1000.0)
            for i, t in enumerate((500.0, 600.0, 700.0, 800.0), 1):
                ch2.enrich_incident(_incident("INC-%06d" % i, self.GK,
                                              proto="tcp", first=t,
                                              last=t))
            ch2.enrich_incident(_incident("INC-000005", self.GK,
                                          proto="tcp", first=1000.03,
                                          last=1000.03))
            s2 = ch2.stop_flush()
            self.assertEqual(s2["corroborated_exempt"], 1)
            # every pre-amendment key/value survives unchanged
            for k in ("sweep_events", "background_tags", "beacon_events",
                      "dns_unexpected_events", "params"):
                self.assertIn(k, s2)


class DnsRetentionBounded(unittest.TestCase):
    def test_dns_join_list_pruned_on_gc_beat_counters_keep_counting(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            ch.submit(_flow(1000.0, fused=0.10))     # DNS-000001
            self.assertEqual(len(ch._dns_events), 1)
            late = 1000.0 + GC_HORIZON_S + 10.0
            for k in range(GC_EVERY):                # drive the beat
                ch.submit(_flow(late + k * 0.001, fused=0.10,
                                src="10.9.%d.%d" % (k // 256, k % 256),
                                dst="10.200.9.9", dport="443",
                                proto="tcp", key="f%d" % k))
            self.assertEqual(ch._dns_events, [])     # join list cut
            self.assertEqual(ch._n_dns_unexpected, 1)  # counter kept
            self.assertEqual(len([l for l in p.read_text().splitlines()
                                  if '"dns_unexpected_server"' in l]),
                             1)                      # file kept
            ch.stop_flush()


# ---------------------------------------------------------------- corr-sim

def _attack_decisions(src, ts_list, dst="10.0.0.2", dport="443",
                      proto="tcp"):
    """Distinct-key attack decisions of ONE group (same src/dst/proto/
    reason), far enough apart (>= 60 s gaps) to close one incident per
    submit at the next arrival (plus the end_of_run close)."""
    return [_flow(t, fused=0.99, src=src, dst=dst, dport=dport,
                  proto=proto, verdict="attack", key="atk%s-%d" % (src, i))
            for i, t in enumerate(ts_list)]


def _write_run(root, name, records, gz_only=False):
    d = root / name
    d.mkdir(parents=True)
    if gz_only:
        with gzip.open(d / "decisions.jsonl.gz", "wt") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return d
    with open(d / "decisions.jsonl", "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return d


def _snapshot(root):
    out = {}
    for p in sorted(Path(root).rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = p.read_bytes()
        else:
            out[str(p.relative_to(root)) + "/"] = b""
    return out


class CorrSim(unittest.TestCase):
    # 5 group closes at 1070/1140/1210/1280/end: last_seens
    # [1000, 1070, 1140, 1210, 1280] -> the 5th close is a
    # burst_repeat demotion, nothing corroborates it.
    TS5 = [1000.0, 1070.0, 1140.0, 1210.0, 1280.0]

    def test_counts_attack_split_and_readonly(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_run(td, "run-a",
                       _attack_decisions("10.9.9.9", self.TS5)
                       + [_flow(2000.0, fused=0.10, src="10.1.1.1",
                                dst="10.0.0.3", dport="443",
                                proto="tcp", key="benign")])
            _write_run(td, "run-gz",
                       _attack_decisions("10.9.9.9", self.TS5),
                       gz_only=True)
            (td / "stray.txt").write_text("not a run")
            before = _snapshot(td)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["corr-sim", "--runs", str(td),
                               "--attack-ip", "10.9.9.9", "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(out.getvalue())
            self.assertEqual(_snapshot(td), before)   # read-only
            runs = {r["run"]: r for r in res["runs"]}
            a = runs["run-a"]
            self.assertEqual(a["decisions"], 6)
            self.assertEqual(a["incidents"], 5)
            self.assertEqual(a["demoted"], {"burst_repeat": 1,
                                            "long_persistent": 0})
            self.assertEqual(a["corroborated_exempt"], 0)
            self.assertEqual(a["correlation_records"],
                             {"sweep_event": 0, "background_tag": 1,
                              "beacon_pair": 0,
                              "dns_unexpected_server": 0})
            self.assertEqual(a["known_attack"],
                             {"incidents": 5, "shown": 4, "demoted": 1})
            self.assertEqual(res["skipped"], ["run-gz"])
            t = res["totals"]
            self.assertEqual(t["incidents"], 5)
            self.assertEqual(t["demoted"], {"burst_repeat": 1,
                                            "long_persistent": 0})
            self.assertEqual(t["corroborated_exempt"], 0)
            self.assertEqual(t["known_attack"],
                             {"incidents": 5, "shown": 4, "demoted": 1})

    def test_exempt_and_span_match(self):
        # Sweep-corroborated long_persistent: i2 [t2, t2] would demote
        # (t2 - (t2-1800) >= 1800) but COR-000002 [t2, t2+0.001]
        # overlaps it -> exempt. i1 (t2-1800 = 01:35 local) sits
        # OUTSIDE the 02:00-02:07 span window, so only i2 is
        # known-attack.
        t2 = datetime.strptime("2026-09-24 02:05",
                               "%Y-%m-%d %H:%M").timestamp()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_run(td, "run-b",
                       [_flow(1000.0 + i * 0.001, fused=0.10,
                              src="10.9.9.9", dport=str(i + 1),
                              proto="tcp", key="sw1-%d" % i)
                        for i in range(60)]
                       + [_flow(1006.0, fused=0.10, src="10.9.9.9",
                                dport="80", proto="tcp", key="sw1q")]
                       + [_flow(t2 + i * 0.001, fused=0.10,
                                src="10.9.9.9", dport=str(i + 101),
                                proto="tcp", key="sw2-%d" % i)
                          for i in range(60)]
                       + [_flow(t2 + 6.0, fused=0.10, src="10.9.9.9",
                                dport="80", proto="tcp", key="sw2q")]
                       + _attack_decisions(
                           "10.9.9.9",
                           [t2 - 1800.0, t2]))
            before = _snapshot(td)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["corr-sim", "--runs", str(td),
                               "--attack-span", "10.9.9.9",
                               "2026-09-24 02:00", "2026-09-24 02:07",
                               "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(out.getvalue())
            self.assertEqual(_snapshot(td), before)
            a = res["runs"][0]
            self.assertEqual(a["incidents"], 2)
            self.assertEqual(a["demoted"], {"burst_repeat": 0,
                                            "long_persistent": 0})
            self.assertEqual(a["corroborated_exempt"], 1)
            self.assertEqual(a["correlation_records"],
                             {"sweep_event": 2, "background_tag": 0,
                              "beacon_pair": 0,
                              "dns_unexpected_server": 0})
            self.assertEqual(a["known_attack"],
                             {"incidents": 1, "shown": 1, "demoted": 0})
            # epoch-seconds START/END give the same span answer
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc = cli.main(["corr-sim", "--runs", str(td),
                               "--attack-span", "10.9.9.9",
                               str(t2 - 300.0), str(t2 + 300.0),
                               "--json"])
            self.assertEqual(rc, 0)
            a2 = json.loads(out2.getvalue())["runs"][0]
            self.assertEqual(a2["known_attack"],
                             {"incidents": 1, "shown": 1, "demoted": 0})

    def test_plain_output_mentions_totals(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_run(td, "run-a",
                       _attack_decisions("10.9.9.9", self.TS5))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["corr-sim", "--runs", str(td),
                               "--attack-ip", "10.9.9.9"])
            self.assertEqual(rc, 0)
            txt = buf.getvalue()
            self.assertIn("run run-a", txt)
            self.assertIn("totals", txt)
            self.assertIn("known-attack", txt)

    def test_attack_named_run_dirs_are_simulated(self):
        # Lab-capture layout (out/gate-test): decisions.jsonl lives in
        # attack-NAMED child dirs, not run-* ones — corr-sim's universe
        # is a superset of the shared _sim_run_dirs law.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_run(td, "nmap-syn-sv-scan",
                       _attack_decisions("172.30.0.50", self.TS5))
            _write_run(td, "run-a",
                       _attack_decisions("10.9.9.9", self.TS5))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["corr-sim", "--runs", str(td),
                               "--attack-ip", "172.30.0.50", "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(out.getvalue())
            runs = {r["run"]: r for r in res["runs"]}
            self.assertEqual(sorted(runs),
                             ["nmap-syn-sv-scan", "run-a"])
            self.assertEqual(runs["nmap-syn-sv-scan"]["known_attack"],
                             {"incidents": 5, "shown": 4, "demoted": 1})
            # run-a's attacker is NOT marked: 5 incidents, none
            # known-attack
            self.assertEqual(runs["run-a"]["incidents"], 5)
            self.assertEqual(runs["run-a"]["known_attack"],
                             {"incidents": 0, "shown": 0, "demoted": 0})

    def test_repeated_mark_flags_accumulate(self):
        """2026-10-07 review fix: repeating --attack-ip/--attack-span
        adds marks (argparse extend) instead of keeping only the last
        flag."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_run(td, "run-a",
                       _attack_decisions("172.30.0.50", self.TS5)
                       + _attack_decisions("10.9.9.9", self.TS5))
            for marks in (["--attack-ip", "172.30.0.50",
                           "--attack-ip", "10.9.9.9"],
                          ["--attack-span", "172.30.0.50", "0", "1e12",
                           "--attack-span", "10.9.9.9", "0", "1e12"]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = cli.main(["corr-sim", "--runs", str(td),
                                   "--json"] + marks)
                self.assertEqual(rc, 0, marks)
                t = json.loads(out.getvalue())["totals"]
                self.assertEqual(t["known_attack"]["incidents"],
                                 t["incidents"], marks)
                self.assertGreater(t["incidents"], 5, marks)

    def test_invalid_args_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_run(td, "run-a",
                       _attack_decisions("10.9.9.9", self.TS5))
            before = _snapshot(td)
            for extra in (
                    ["--attack-span", "10.9.9.9", "2026-09-24 02:00"],
                    ["--attack-span", "10.9.9.9", "not-a-time",
                     "2026-09-24 02:07"],
                    ["--attack-span", "999.9.9.9",
                     "2026-09-24 02:00", "2026-09-24 02:07"],
                    ["--attack-ip", "not-an-ip"],
                    # 2026-10-07 review fix: START after END
                    ["--attack-span", "10.9.9.9",
                     "2026-09-24 02:07", "2026-09-24 02:00"],
                    ["--known-resolvers", "999.1.1.1"]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = cli.main(["corr-sim", "--runs", str(td)] + extra)
                self.assertEqual(rc, 2, extra)
                # V1.11: app-log console lines share stderr (async) —
                # a refusal print is present (log lines are timestamp-
                # prefixed, never "nids:"), it is just not first
                self.assertTrue(any(l.startswith("nids:") for l
                                    in err.getvalue().splitlines()),
                                extra)
            self.assertEqual(_snapshot(td), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
