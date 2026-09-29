#!/usr/bin/env python3
"""V1.10 B3 tests — DnsServerCorrelator (`dns_unexpected_server`
records): disabled-when-unconfigured, qualification/exclusions,
cooldown window counts, episode law, boundedness, resolver-list
validation, CLI refusal, additivity.

Run:  python3 tests/test_dns_unexpected.py -v   (stdlib unittest; no
new deps). Event-time only: no test sleeps for window logic. The
fixture is the orchestrator-built tests/fixtures/beacon_pairs.jsonl
(dnscat2 DNS tunnel to a non-resolver host + mDNS + benign pairs,
each line a decision record plus a `fixture_group` label). Additive
suite: tests/test_correlation.py is NOT touched by B3.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

import nids.correlation as corr_mod  # noqa: E402
from nids.correlation import (  # noqa: E402
    DNS_UNEXPECTED_COOLDOWN_S, GC_EVERY, GC_HORIZON_S, MAX_BEACON_PAIRS,
    CorrelationChannel, parse_known_resolvers)

FIXTURE = HERE / "fixtures" / "beacon_pairs.jsonl"
RESOLVERS = frozenset({"192.168.31.1"})
TUNNEL_PAIR = ("192.168.118.111", "192.168.118.116")

DNS_KEYS = sorted(["type", "event_id", "client_ip", "server_ip",
                   "protocol", "n", "first_ts", "last_ts",
                   "decision_keys", "known_resolvers",
                   "runtime_version"])


def _flow(ts, src="10.0.0.9", sport="50000", dst="10.0.0.2",
          dport="53", proto="17", key=None):
    """Minimal decision record (mirrors tests/test_correlation_beacon.py)."""
    return {
        "type": "decision", "verdict": "normal",
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": "uncertain", "fused": 0.985, "reason": "gray_zone",
        "key": key if key is not None else "k%s-%s-%s" % (ts, src, sport),
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
    }


def _records(path):
    return [json.loads(l) for l in path.read_text().splitlines()]


def _dns(path):
    return [r for r in _records(path)
            if r["type"] == "dns_unexpected_server"]


def _replay_fixture(path, known_resolvers=None):
    ch = CorrelationChannel(path, known_resolvers=known_resolvers)
    with FIXTURE.open() as f:
        for line in f:                 # file order
            ch.submit(json.loads(line))
    return ch


def _fixture_pair_flows():
    """Number of fixture decisions belonging to the tunnel pair
    (:53 service traffic between .111 and .116, both directions)."""
    n = 0
    with FIXTURE.open() as f:
        for line in f:
            a = json.loads(line)["attrs"]
            if {a["src_ip"], a["dst_ip"]} == set(TUNNEL_PAIR) \
                    and min(int(a["src_port"]),
                            int(a["dst_port"])) == 53:
                n += 1
    return n


class Disabled(unittest.TestCase):
    def test_no_resolvers_configured_means_no_records(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = _replay_fixture(p)             # known_resolvers=None
            s = ch.stop_flush()
            self.assertEqual(_dns(p), [])
            self.assertFalse(ch._dns.enabled)
            self.assertFalse(s["params"]["dns_unexpected"]["enabled"])
            self.assertEqual(
                s["params"]["dns_unexpected"]["known_resolvers"], [])
            self.assertEqual(s["params"]["dns_unexpected"]["COOLDOWN_S"],
                             DNS_UNEXPECTED_COOLDOWN_S)
            self.assertEqual(s["dns_unexpected_events"], 0)


class FixtureRule(unittest.TestCase):
    def test_only_the_tunnel_pair_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = _replay_fixture(p, RESOLVERS)
            s = ch.stop_flush()
            recs = _dns(p)
        self.assertTrue(recs)
        self.assertTrue(s["params"]["dns_unexpected"]["enabled"])
        self.assertEqual(s["params"]["dns_unexpected"]["known_resolvers"],
                         ["192.168.31.1"])
        # exactly ONE pair, one protocol, own id sequence, exact schema
        for r in recs:
            self.assertEqual((r["client_ip"], r["server_ip"]),
                             TUNNEL_PAIR)
            self.assertEqual(r["protocol"], "17")
            self.assertEqual(r["known_resolvers"], ["192.168.31.1"])
            self.assertEqual(sorted(r.keys()), DNS_KEYS)
            self.assertEqual(r["runtime_version"], "V1.9")
            self.assertEqual(r["n"], len(r["decision_keys"]))
        self.assertEqual([r["event_id"] for r in recs],
                         ["DNS-%06d" % i
                          for i in range(1, len(recs) + 1)])
        # first sight: n == 1 — the record of the pair's very first
        # fixture flow (a single window)
        self.assertEqual(recs[0]["n"], 1)
        self.assertEqual(recs[0]["first_ts"], recs[0]["last_ts"])
        # the on-flow emits (all records but the END-OF-RUN flush) are
        # >= one cooldown apart in event time
        for prev, cur in zip(recs[:-2], recs[1:-1]):
            self.assertGreaterEqual(
                cur["last_ts"] - prev["last_ts"],
                DNS_UNEXPECTED_COOLDOWN_S)
        # counts CONSERVE: every qualifying fixture flow (request +
        # response directions merged) lands in exactly one record;
        # the mDNS flows (.116 -> 224.0.0.251:5353) and every other
        # pair (router :80, Telegram/Cloudflare :443) produce nothing
        self.assertEqual(sum(r["n"] for r in recs),
                         _fixture_pair_flows())
        self.assertEqual(s["dns_unexpected_events"], len(recs))
        self.assertNotIn("224.0.0.251",
                         {r["server_ip"] for r in recs})


class KnownResolver(unittest.TestCase):
    def test_traffic_to_a_known_resolver_never_reports(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            for i in range(50):
                # request: client -> known resolver :53 ...
                ch.submit(_flow(100.0 + i, src="10.0.0.9",
                                dst="192.168.31.1", key="rq%d" % i))
                # ... and its response direction (resolver serves)
                ch.submit(_flow(100.5 + i, src="192.168.31.1",
                                sport="53", dst="10.0.0.9",
                                dport="40000", key="rs%d" % i))
            s = ch.stop_flush()
            self.assertEqual(_dns(p), [])
        self.assertEqual(s["dns_unexpected_events"], 0)


class Exclusions(unittest.TestCase):
    def test_loopback_multicast_and_mdns_are_outside_the_rule(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            for i in range(30):
                # loopback SERVER (stub resolver shape, 127.0.0.53:53)
                ch.submit(_flow(1000.0 + i, src="10.0.0.9",
                                dst="127.0.0.53", key="srvlo%d" % i))
                # loopback CLIENT toward an unknown server
                ch.submit(_flow(1000.0 + i, src="127.0.0.1",
                                dst="10.0.0.2", key="clilo%d" % i))
                # multicast SERVER on :53 (rule shape)
                ch.submit(_flow(1000.0 + i, src="10.0.0.9",
                                dst="224.0.0.251", key="mc%d" % i))
                # real mDNS shape: UDP/5353 — never port 53
                ch.submit(_flow(1000.0 + i, src="10.0.0.9",
                                sport="5353", dst="224.0.0.251",
                                dport="5353", key="mdns%d" % i))
            self.assertEqual(_dns(p), [])
            # ...while TCP/53 to the same unknown server IS reported
            ch.submit(_flow(2000.0, proto="6", key="tcp53"))
            recs = _dns(p)
            ch.stop_flush()
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["protocol"], "6")
        self.assertEqual((recs[0]["client_ip"], recs[0]["server_ip"]),
                         ("10.0.0.9", "10.0.0.2"))

    def test_unparseable_ts_and_ip_records_are_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            bad_ts = _flow(1000.0, key="badts")
            bad_ts["ts"] = "not-a-ts"
            bad_ts["decision_wall_ts"] = None
            ch.submit(bad_ts)
            ch.submit(_flow(1000.5, sport="http", dport="domain",
                            key="badports"))
            ch.submit(_flow(1001.0, dst="not-an-ip", key="badip"))
            ch.submit(_flow(1001.5, dst="10.0.0.2", key="good"))
            recs = _dns(p)
            ch.stop_flush()
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["decision_keys"], ["good"])


class CooldownCounts(unittest.TestCase):
    def test_counts_partition_the_flows(self):
        # 100 flows, one every 30 s (t = 0..2970): the first emit is
        # the pair's first flow (n == 1); each later emit fires on the
        # first flow at/after its cooldown and carries EXACTLY the
        # flows since the previous emit. The tail (flows after the
        # last on-flow emit) is flushed by stop_flush (end_of_run), so
        # totals over all emits == 100: every flow lands in exactly
        # one record.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            keys = []
            for i in range(100):
                k = "f%03d" % i
                keys.append(k)
                ch.submit(_flow(30.0 * i, key=k))
            s = ch.stop_flush()
            recs = _dns(p)
        self.assertEqual(recs[0]["n"], 1)
        self.assertEqual(recs[0]["decision_keys"], ["f000"])
        seen = []
        for r in recs:
            self.assertEqual(r["n"], len(r["decision_keys"]))
            self.assertEqual(r["decision_keys"],
                             keys[len(seen):len(seen) + r["n"]])
            seen.extend(r["decision_keys"])
        self.assertEqual(seen, keys)                 # partition: 100
        self.assertEqual(sum(r["n"] for r in recs), 100)
        # on-flow emits are >= one cooldown apart in event time
        for prev, cur in zip(recs[:-2], recs[1:-1]):
            self.assertGreaterEqual(
                cur["last_ts"] - prev["last_ts"],
                DNS_UNEXPECTED_COOLDOWN_S)
        self.assertEqual(s["dns_unexpected_events"], len(recs))


class EpisodeGap(unittest.TestCase):
    """A pair silent for longer than GC_HORIZON_S starts a NEW episode:
    its next flow emits immediately again (n == 1), with or without an
    intervening GC beat — the GC is provably inert (same result)."""

    def _run(self, gc_between):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            ch.submit(_flow(1000.0, key="first"))
            self.assertEqual(len(_dns(p)), 1)
            if gc_between:
                ch._dns._max_ts = 1000.0 + GC_HORIZON_S + 1
                ch._dns.gc(ch._emit_dns_locked)
            ch.submit(_flow(1000.0 + GC_HORIZON_S + 60.0, key="fresh"))
            ch.stop_flush()
            return _dns(p)

    def test_gap_restarts_the_pair_with_or_without_gc(self):
        no_gc = self._run(False)
        with_gc = self._run(True)
        for recs in (no_gc, with_gc):
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[1]["n"], 1)       # fresh episode
            self.assertEqual(recs[1]["decision_keys"], ["fresh"])
        self.assertEqual(no_gc, with_gc)

    def _pending_then_gap(self, gc_between):
        """First flow emits; 4 more inside the cooldown stay PENDING;
        then a gap > GC_HORIZON_S. The pending 4 must be reported."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            for i in range(5):
                ch.submit(_flow(1000.0 + 30.0 * i, key="p%d" % i))
            if gc_between:
                ch._dns._max_ts = 1120.0 + GC_HORIZON_S + 1
                ch._dns.gc(ch._emit_dns_locked)
            ch.submit(_flow(1120.0 + GC_HORIZON_S + 60.0, key="fresh"))
            ch.stop_flush()
            return _dns(p)

    def test_pending_window_is_flushed_not_lost(self):
        for gc_between in (False, True):
            recs = self._pending_then_gap(gc_between)
            self.assertEqual([r["n"] for r in recs], [1, 4, 1])
            self.assertEqual(recs[1]["decision_keys"],
                             ["p1", "p2", "p3", "p4"])
            self.assertEqual(sum(r["n"] for r in recs), 6)


class Boundedness(unittest.TestCase):
    def test_50k_unknown_servers_stay_under_the_pair_cap(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p, known_resolvers=RESOLVERS)
            span = 72 * 3600.0
            n = 50000
            for i in range(n):      # ONE flow per distinct server
                ts = span * i / (n - 1)
                ch.submit(_flow(ts, dst="10.%d.%d.%d"
                                % (i // 65536 % 256, i // 256 % 256,
                                   i % 256),
                                key="p%d" % i))
            # the cap holds...
            self.assertLessEqual(len(ch._dns._pairs), MAX_BEACON_PAIRS)
            # ...and the horizon GC actually collects: pair 0 has been
            # idle ~72 h against a 1 h horizon; survivors are the
            # pairs inside the horizon at the last GC beat plus the
            # submits after it — an order of magnitude below the cap
            self.assertNotIn(("10.0.0.9", "10.0.0.0"), ch._dns._pairs)
            self.assertLess(len(ch._dns._pairs), 2 * GC_EVERY)
            s = ch.stop_flush()
            self.assertEqual(s["dns_unexpected_events"], n)
            # first sight emits once per pair; nothing else fires
            self.assertEqual(len(_dns(p)), n)


class ResolverParsing(unittest.TestCase):
    def test_commas_whitespace_and_ipv6_canonicalization(self):
        self.assertEqual(parse_known_resolvers(None), frozenset())
        self.assertEqual(parse_known_resolvers([]), frozenset())
        self.assertEqual(parse_known_resolvers(["", "  "]), frozenset())
        self.assertEqual(
            parse_known_resolvers([" 192.168.31.1 , 10.0.0.2 "]),
            frozenset({"192.168.31.1", "10.0.0.2"}))
        self.assertEqual(
            parse_known_resolvers(
                ["2001:0DB8::0001", "2001:db8:0:0:0:0:0:2"]),
            frozenset({"2001:db8::1", "2001:db8::2"}))

    def test_invalid_value_raises_valueerror_naming_it(self):
        with self.assertRaises(ValueError) as cm:
            parse_known_resolvers(["192.168.31.1", "999.1.1.1"])
        self.assertIn("999.1.1.1", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            parse_known_resolvers(["10.0.0.256"])
        self.assertIn("10.0.0.256", str(cm.exception))


class CliRefusal(unittest.TestCase):
    def test_invalid_ip_refuses_before_the_scorer_load(self):
        from nids.cli import main
        err = io.StringIO()
        with mock.patch("nids.cli._scorer",
                        side_effect=AssertionError("scorer loaded")):
            with contextlib.redirect_stderr(err):
                rc = main(["replay", "x.pcap", "--known-resolvers",
                           "999.1.1.1"])
        self.assertEqual(rc, 2)
        self.assertIn("nids: invalid --known-resolvers:",
                      err.getvalue())
        self.assertIn("999.1.1.1", err.getvalue())

    def test_parse_output_feeds_the_correlator(self):
        # the CLI hands parse_known_resolvers' frozenset to the
        # channel: the correlator accepts it, sorted, enabled
        fs = parse_known_resolvers(["192.168.31.1,10.0.0.2"])
        self.assertEqual(fs, frozenset({"192.168.31.1", "10.0.0.2"}))
        ch = corr_mod.DnsServerCorrelator(fs, "V1.9")
        self.assertTrue(ch.enabled)
        self.assertEqual(ch.resolver_list,
                         ["10.0.0.2", "192.168.31.1"])


class Additivity(unittest.TestCase):
    def test_b3_never_perturbs_existing_records(self):
        outs = []
        for known in (None, RESOLVERS):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "correlation.jsonl"
                _replay_fixture(p, known).stop_flush()
                outs.append([r for r in _records(p)
                             if r["type"] != "dns_unexpected_server"])
        # sweep_event / background_tag / beacon_pair records are
        # byte-for-byte identical, in order — only extra
        # dns_unexpected_server lines exist in the enabled run. (The
        # fixture is known to produce beacon_pair records ONLY —
        # pinned by tests/test_correlation_beacon.py.)
        self.assertEqual(outs[0], outs[1])
        self.assertTrue(outs[0])
        self.assertEqual({r["type"] for r in outs[0]},
                         {"beacon_pair"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
