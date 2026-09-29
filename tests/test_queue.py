#!/usr/bin/env python3
"""V1.10 B5 analyst queue tests — nids/queue.py and the `queue` CLI.

Covers: grouping by service endpoint (request/response direction
merge), ranking (beacon/DNS-annotated first, fully allow-triaged
groups last marked BENIGN), verdict/reason counts, fused mean/sd/max
(Welford vs statistics.mean/pstdev), duplicate-key and unparsable-line
accounting, transparent .gz reading, --top/--min-fused/zero-uncertain,
READ-ONLY behavior (byte snapshot for plain and --json output) and the
CLI --out resolution through latest.json / missing-file exit 2 — plus
the committed dnscat2 fixture replayed through CorrelationChannel.

Run:  python3 tests/test_queue.py -v   (stdlib unittest; temp dirs only)
"""
import contextlib
import gzip
import io
import json
import shutil
import statistics
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.correlation import CorrelationChannel  # noqa: E402
from nids.queue import build_queue               # noqa: E402

FIXTURE = HERE / "fixtures" / "beacon_pairs.jsonl"


def _dec(ts, fused, src="10.0.0.9", sport="50000", dst="10.0.0.2",
         dport="53", proto="17", route="uncertain", verdict="normal",
         reason="gray_zone"):
    """Minimal decision record (contract section 1 shape)."""
    return {
        "type": "decision",
        "key": "%s|%s|%s|%s|%s|%s" % (src, sport, dst, dport, proto,
                                      ts),
        "ts": str(ts),
        "decision_wall_ts": 1_790_000_000.0 + float(ts),
        "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
        "fused": fused, "route": route, "verdict": verdict,
        "reason": reason,
    }


def _write_jsonl(path, records):
    with open(path, "w") as f:
        for r in records:
            f.write((r if isinstance(r, str) else json.dumps(r))
                    + "\n")


def _snapshot(root):
    """Names + bytes of every file/dir below root (read-only check)."""
    out = {}
    for p in sorted(Path(root).rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = p.read_bytes()
        else:
            out[str(p.relative_to(root)) + "/"] = b""
    return out


class _SyntheticRun:
    """One run dir: a stable dnscat2-like :53 pair (beacon + DNS
    annotated), a noisy :443 service (one ioc triage, one sweep
    event), a service fully allow-triaged (BENIGN), confident flows
    that must be ignored, a duplicate emission and an unparsable
    line."""

    @staticmethod
    def build(td):
        td = Path(td)
        tunnel = [_dec(1000.0 + i * 30, 0.983 + (i % 5) * 0.001)
                  for i in range(30)]
        noisy = [_dec(1000.0 + i * 7, 0.5 + (i % 7) * 0.06,
                      src="10.0.0.3", sport=str(40000 + i),
                      dst="10.0.0.4", dport="443", proto="6")
                 for i in range(10)]
        benign = [_dec(1000.0 + i * 11, 0.60,
                       src="10.0.0.5", sport=str(41000 + i),
                       dst="10.0.0.6", dport="5678", proto="17")
                  for i in range(4)]
        confident = [
            _dec(1200.0, 0.30, src="10.0.0.7", sport="5000",
                 dst="10.0.0.8", dport="80", proto="6",
                 route="confident_normal"),
            _dec(1201.0, 0.995, src="10.0.0.7", sport="5001",
                 dst="10.0.0.8", dport="80", proto="6",
                 route="confident_attack", verdict="attack",
                 reason="core_threshold")]
        records = (tunnel + noisy + benign + confident
                   + [dict(tunnel[0]),          # duplicate emission
                      "{broken json"])          # unparsable line
        _write_jsonl(td / "decisions.jsonl", records)
        _write_jsonl(td / "correlation.jsonl", [
            {"type": "beacon_pair", "event_id": "BCN-000001",
             "client_ip": "10.0.0.9", "server_ip": "10.0.0.2",
             "service_port": "53", "protocol": "17", "n": 30,
             "median_fused": 0.985, "sd_fused": 0.001,
             "first_ts": 1000.0, "last_ts": 1870.0,
             "decision_keys": [], "experimental": True,
             "runtime_version": "V1.9"},
            {"type": "beacon_pair", "event_id": "BCN-000002",
             "client_ip": "10.0.0.9", "server_ip": "10.0.0.2",
             "service_port": "53", "protocol": "17", "n": 30,
             "median_fused": 0.985, "sd_fused": 0.001,
             "first_ts": 1000.0, "last_ts": 1870.0,
             "decision_keys": [], "experimental": True,
             "runtime_version": "V1.9"},
            {"type": "dns_unexpected_server", "event_id": "DNS-000001",
             "client_ip": "10.0.0.9", "server_ip": "10.0.0.2",
             "protocol": "17", "n": 30, "first_ts": 1000.0,
             "last_ts": 1870.0, "decision_keys": [],
             "known_resolvers": ["192.168.31.1"],
             "runtime_version": "V1.9"},
            {"type": "sweep_event", "event_id": "COR-000001",
             "kind": "sweep_horizontal", "src_ip": "10.0.0.3",
             "dst_ip": None, "protocol": None, "first_ts": 1000.0,
             "last_ts": 1100.0, "n_distinct_ports": None,
             "n_distinct_ips": 50, "sample_ports": [],
             "n_decisions": 50, "verdict_mix": {},
             "decision_keys": [], "runtime_version": "V1.9"}])
        triage = [{"type": "triage", "key": r["key"], "ts": r["ts"],
                   "rule_id": "mndp-broadcast", "kind": "allow",
                   "raw_route": "uncertain", "raw_verdict": "normal",
                   "triage_route": "confident_normal",
                   "runtime_version": "V1.9"} for r in benign]
        triage.append({"type": "triage", "key": noisy[0]["key"],
                       "ts": noisy[0]["ts"], "rule_id": "bad-host",
                       "kind": "ioc", "raw_route": "uncertain",
                       "raw_verdict": "normal",
                       "triage_route": "confident_attack",
                       "runtime_version": "V1.9"})
        _write_jsonl(td / "triage.jsonl", triage)
        return td


# ----------------------------------------------- groups/ranking/stats


class QueueGroups(unittest.TestCase):
    def test_groups_ranking_annotations_and_stats(self):
        with tempfile.TemporaryDirectory() as td:
            td = _SyntheticRun.build(td)
            res = build_queue(td)
            # unique decisions (30+10+4+2), one duplicate, one bad line
            self.assertEqual(res["decisions"], 46)
            self.assertEqual(res["duplicates_skipped"], 1)
            self.assertEqual(res["unparsable_lines"], 1)
            self.assertEqual(res["uncertain"], 44)   # confident ignored
            self.assertEqual(res["groups"], 3)
            rows = res["rows"]
            self.assertEqual(len(rows), 3)
            self.assertEqual(res["run_dir"], str(td))
            # 1st: the dnscat2-like tunnel (beacon + DNS annotated)
            first = rows[0]
            self.assertEqual(
                (first["client_ip"], first["server_ip"],
                 first["service_port"], first["protocol"]),
                ("10.0.0.9", "10.0.0.2", "53", "17"))
            self.assertEqual(first["flows"], 30)
            self.assertEqual(first["verdicts"], {"normal": 30})
            self.assertEqual(first["reasons"], {"gray_zone": 30})
            fuseds = [0.983 + (i % 5) * 0.001 for i in range(30)]
            self.assertAlmostEqual(first["fused_mean"],
                                   statistics.mean(fuseds))
            self.assertAlmostEqual(first["fused_sd"],
                                   statistics.pstdev(fuseds))
            self.assertAlmostEqual(first["fused_max"], max(fuseds))
            self.assertAlmostEqual(first["first_ts"], 1000.0)
            self.assertAlmostEqual(first["last_ts"], 1000.0 + 29 * 30)
            self.assertEqual(len(first["sample_keys"]), 5)
            self.assertEqual(first["sample_keys"][0],
                             _dec(1000.0, 0.983)["key"])
            self.assertEqual(first["beacon_event_ids"],
                             ["BCN-000001", "BCN-000002"])
            self.assertEqual(first["dns_unexpected_event_ids"],
                             ["DNS-000001"])
            self.assertEqual(first["sweep_events"], 0)
            self.assertEqual(first["triage"], {})
            self.assertFalse(first["triaged_benign"])
            # 2nd: the noisy ioc-triaged service (sweep counted once)
            second = rows[1]
            self.assertEqual(
                (second["client_ip"], second["server_ip"],
                 second["service_port"], second["protocol"]),
                ("10.0.0.3", "10.0.0.4", "443", "6"))
            self.assertEqual(second["triage"], {"ioc": 1})
            self.assertEqual(second["sweep_events"], 1)
            self.assertEqual(second["beacon_event_ids"], [])
            self.assertEqual(second["dns_unexpected_event_ids"], [])
            self.assertFalse(second["triaged_benign"])
            # last: fully allow-triaged group kept, marked BENIGN
            last = rows[2]
            self.assertEqual(last["client_ip"], "10.0.0.5")
            self.assertEqual(last["triage"], {"allow": 4})
            self.assertTrue(last["triaged_benign"])


# ------------------------------------------------------ direction merge


class DirectionMerge(unittest.TestCase):
    def test_request_and_response_merge_into_one_group(self):
        req = _dec(1000.0, 0.98, src="10.0.0.9", sport="50000",
                   dst="10.0.0.2", dport="53", proto="17")
        resp = _dec(1030.0, 0.98, src="10.0.0.2", sport="53",
                    dst="10.0.0.9", dport="50000", proto="17")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_jsonl(td / "decisions.jsonl", [req, resp])
            res = build_queue(td)
            self.assertEqual(res["groups"], 1)
            row = res["rows"][0]
            self.assertEqual(row["flows"], 2)
            self.assertEqual(
                (row["client_ip"], row["server_ip"],
                 row["service_port"], row["protocol"]),
                ("10.0.0.9", "10.0.0.2", "53", "17"))

    def test_placeholder_identity_shares_one_bucket_per_proto(self):
        a = _dec(1000.0, 0.9, src="10.0.0.1", sport="",
                 dst="10.0.0.2", dport="53", proto="6")
        b = _dec(1030.0, 0.9, src="10.0.0.3", sport="",
                 dst="10.0.0.4", dport="99", proto="6")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_jsonl(td / "decisions.jsonl", [a, b])
            res = build_queue(td)
            self.assertEqual(res["groups"], 1)
            row = res["rows"][0]
            self.assertEqual(
                (row["client_ip"], row["server_ip"],
                 row["service_port"], row["protocol"]),
                ("?", "?", "?", "6"))


# ------------------------------------------------- dedup and unparsable


class DedupAndUnparsable(unittest.TestCase):
    def test_duplicate_keys_counted_once_and_reported(self):
        r1 = _dec(1000.0, 0.9)
        dup = dict(r1)
        dup["fused"] = 0.1            # different content, same key
        r2 = _dec(1030.0, 0.9)
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_jsonl(td / "decisions.jsonl",
                         [r1, dup, "{broken json", r2])
            res = build_queue(td)
            self.assertEqual(res["decisions"], 2)
            self.assertEqual(res["duplicates_skipped"], 1)
            self.assertEqual(res["unparsable_lines"], 1)
            self.assertEqual(res["rows"][0]["flows"], 2)


# ------------------------------------------------------ .gz transparent


class GzipTransparent(unittest.TestCase):
    def test_gz_only_decisions_and_correlation_are_read(self):
        dec = [_dec(1000.0 + i * 30, 0.983) for i in range(25)]
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            with gzip.open(td / "decisions.jsonl.gz", "wt") as f:
                for r in dec:
                    f.write(json.dumps(r) + "\n")
            with gzip.open(td / "correlation.jsonl.gz", "wt") as f:
                f.write(json.dumps(
                    {"type": "beacon_pair", "event_id": "BCN-000001",
                     "client_ip": "10.0.0.9", "server_ip": "10.0.0.2",
                     "service_port": "53", "protocol": "17", "n": 25,
                     "median_fused": 0.983, "sd_fused": 0.0,
                     "first_ts": 1000.0, "last_ts": 1720.0,
                     "decision_keys": [], "experimental": True,
                     "runtime_version": "V1.9"}) + "\n")
            res = build_queue(td)
            self.assertEqual(res["decisions"], 25)
            self.assertEqual(res["rows"][0]["flows"], 25)
            self.assertEqual(res["rows"][0]["beacon_event_ids"],
                             ["BCN-000001"])


# ------------------------------------------------------ top / min-fused


class Filters(unittest.TestCase):
    def _run(self, td):
        hi = [_dec(1000.0 + i * 30, 0.99, src="10.0.0.1",
                   sport=str(50000 + i), dst="10.0.0.2", dport="53",
                   proto="17") for i in range(2)]
        mid = [_dec(1000.0 + i * 30, 0.90, src="10.0.1.1",
                    sport=str(50000 + i), dst="10.0.1.2", dport="8080",
                    proto="6") for i in range(2)]
        lo = [_dec(1000.0 + i * 30, 0.30, src="10.0.2.1",
                   sport=str(50000 + i), dst="10.0.2.2", dport="9999",
                   proto="6") for i in range(2)]
        _write_jsonl(Path(td) / "decisions.jsonl", hi + mid + lo)

    def test_top_truncates_rows(self):
        with tempfile.TemporaryDirectory() as td:
            self._run(td)
            res = build_queue(td, top=1)
            self.assertEqual(res["groups"], 3)
            self.assertEqual(len(res["rows"]), 1)
            self.assertEqual(res["rows"][0]["client_ip"], "10.0.0.1")

    def test_min_fused_drops_groups_below_max(self):
        with tempfile.TemporaryDirectory() as td:
            self._run(td)
            res = build_queue(td, min_fused=0.5)
            self.assertEqual([r["client_ip"] for r in res["rows"]],
                             ["10.0.0.1", "10.0.1.1"])
            res = build_queue(td, min_fused=0.95)
            self.assertEqual([r["client_ip"] for r in res["rows"]],
                             ["10.0.0.1"])

    def test_zero_uncertain_decisions_rows_empty(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_jsonl(td / "decisions.jsonl", [
                _dec(1000.0, 0.30, route="confident_normal"),
                _dec(1001.0, 0.995, route="confident_attack",
                     verdict="attack", reason="core_threshold")])
            res = build_queue(td)
            self.assertEqual(res["decisions"], 2)
            self.assertEqual(res["uncertain"], 0)
            self.assertEqual(res["groups"], 0)
            self.assertEqual(res["rows"], [])


# ------------------------------------------------------------ read-only


class ReadOnly(unittest.TestCase):
    def test_never_writes_plain_or_json_output(self):
        import nids.cli as cli
        for extra in ([], ["--json"]):
            with tempfile.TemporaryDirectory() as td:
                td = _SyntheticRun.build(td)
                before = _snapshot(td)
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(["queue", "--run", str(td)] + extra)
                self.assertEqual(rc, 0)
                self.assertTrue(buf.getvalue())
                self.assertEqual(_snapshot(td), before)
                self.assertNotIn(".gz", [p.name for p in td.iterdir()])


# ------------------------------------------------------------------ CLI


class QueueCli(unittest.TestCase):
    def test_out_resolves_active_run_through_latest_json(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            run_a = td / "run-a"
            run_b = td / "run-b"
            for d in (run_a, run_b):
                d.mkdir()
            _write_jsonl(run_a / "decisions.jsonl",
                         [_dec(1000.0, 0.98)])
            _write_jsonl(run_b / "decisions.jsonl",
                         [_dec(2000.0, 0.91, src="10.0.1.1",
                               sport="50001", dst="10.0.1.2",
                               dport="8080", proto="6")])
            (td / "latest.json").write_text(json.dumps(
                {"run_id": "run-b", "run_dir": str(run_b.resolve()),
                 "mode": "live"}))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["queue", "--out", str(td), "--json"])
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertEqual(res["run_dir"], str(run_b.resolve()))
            self.assertEqual(res["rows"][0]["client_ip"], "10.0.1.1")

    def test_missing_decisions_file_exits_2(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "run-empty").mkdir()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["queue", "--run",
                               str(td / "run-empty")])
            self.assertEqual(rc, 2)
            self.assertIn("no decisions.jsonl", err.getvalue())
            self.assertEqual(sorted(p.name for p in td.iterdir()),
                             ["run-empty"])   # nothing written

    def test_zero_uncertain_cli_exits_0(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            _write_jsonl(td / "decisions.jsonl",
                         [_dec(1000.0, 0.30, route="confident_normal")])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["queue", "--run", str(td)])
            self.assertEqual(rc, 0)
            self.assertIn("uncertain 0 in 0 groups, showing 0 rows",
                          buf.getvalue())

    def test_plain_output_annotations_and_totals(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            td = _SyntheticRun.build(td)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["queue", "--run", str(td)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("10.0.0.9", out)
            self.assertIn("10.0.0.2:53/17", out)
            self.assertIn("BEACON×2 DNS×1", out)
            self.assertIn("SWEEP×1", out)
            self.assertIn("BENIGN", out)
            self.assertIn("totals: decisions 46", out)


# ------------------------------------------------- committed fixture run


class FixtureRun(unittest.TestCase):
    """The committed dnscat2 fixture replayed through a REAL
    CorrelationChannel (router as the sole known resolver): the queue's
    first row must be the tunnel with BEACON and DNS annotations."""

    def test_first_row_is_the_dnscat2_tunnel(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            shutil.copyfile(FIXTURE, td / "decisions.jsonl")
            ch = CorrelationChannel(td / "correlation.jsonl",
                                    known_resolvers={"192.168.31.1"})
            with FIXTURE.open() as f:
                for line in f:
                    ch.submit(json.loads(line))
            ch.stop_flush()
            res = build_queue(td)
            # uncertain groups: the tunnel, cloudflare, telegram
            # (router80/mDNS decisions are all confident — ignored)
            self.assertEqual(res["groups"], 3)
            self.assertEqual(res["decisions"], 419)
            self.assertEqual(res["uncertain"], 276)
            row = res["rows"][0]
            self.assertEqual(
                (row["client_ip"], row["server_ip"],
                 row["service_port"], row["protocol"]),
                ("192.168.118.111", "192.168.118.116", "53", "17"))
            self.assertEqual(row["flows"], 121)
            # every uncertain tunnel flow was verdict normal (the
            # fixture's attack verdicts rode confident_attack routes
            # and are correctly excluded from the queue)
            self.assertEqual(row["verdicts"], {"normal": 121})
            self.assertTrue(row["beacon_event_ids"])
            self.assertTrue(row["dns_unexpected_event_ids"])
            self.assertEqual(row["beacon_event_ids"],
                             ["BCN-%06d" % i for i in
                              range(1, len(row["beacon_event_ids"])
                                    + 1)])
            self.assertEqual(row["dns_unexpected_event_ids"][0],
                             "DNS-000001")
            # the benign pairs carry no correlation annotations
            for other in res["rows"][1:]:
                self.assertEqual(other["beacon_event_ids"], [])
                self.assertEqual(other["dns_unexpected_event_ids"], [])
            self.assertFalse(row["triaged_benign"])


if __name__ == "__main__":
    unittest.main()
