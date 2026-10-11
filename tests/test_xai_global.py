"""XAI Task 7 — `nids.cli explain --global` + contract §8.4.

Pins (spec docs/superpowers/specs/2026-10-07-xai-design.md §6.5):
  - reservoir sampling (Algorithm R, seeded): bounded by --sample,
    same seed -> identical report, different seed -> different
    selection (global_report called directly with the seed);
  - groups by service (dst_ip:dst_port/proto) and by reason: counts
    add up to sampled; the GLOBAL_TOP_GROUPS cap is honoured (patched
    small);
  - attack lines without/with-bad x_raw are skipped and counted
    (skipped_bad_x_raw); non-attack lines are never eligible; a
    duplicated key within a run keeps the FIRST emission (A1);
  - refusals (exit 2, "nids: explain: " on stderr, scorer never
    loaded): --global without --runs; --runs without --global;
    --global with --key/--incident/--run/--per-detector; --sample < 1;
    --runs not a directory; an empty readable universe;
  - read-only over the runs root (GateSim._snapshot pattern);
  - a .gz-only run in the universe is listed as skipped (the sims'
    law) and never read; a run holding BOTH forms is read via
    nids.queue._open_stream (plain file preferred);
  - reproducibility: two CLI --json runs -> byte-identical stdout,
    with the scorer-load line forced to stderr;
  - PRODUCT_CONTRACTS.md §8.4 exists and names the pinned surfaces.

Synthetic run dirs land in tempfile dirs only; x_raw rows are REAL fit
rows mapped back to raw (mn + fit_Xs[i]*span). cli._scorer is patched
to return the shared real scorer (no second ~30 s load) and
nids.xai.N_PERM is shrunk to 2 (no test here pins Shapley numbers;
Task 6's reproducibility test already runs the real N_PERM = 256).
"""
import contextlib
import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

from nids.xai import NOTE
from tests.xai_fixtures import real_scorer


class ExplainGlobalTest(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.s = real_scorer()
        cls.mn = np.asarray(cls.s.mn, dtype=np.float64)
        cls.span = np.asarray(cls.s.span, dtype=np.float64)
        cls.fit = np.asarray(cls.s.fit_Xs, dtype=np.float64)

    # -- fixtures ------------------------------------------------------
    def decision(self, key, row=0, fused=0.87, x_raw=True,
                 verdict="attack", dst_ip="10.9.9.9", dst_port="443",
                 reason="core_threshold"):
        rec = {"type": "decision", "key": key, "ts": "1000.0",
               "verdict": verdict, "fused": fused,
               "fusion_pred": True, "core_alert": True,
               "reason": reason, "route": "confident_attack",
               "attrs": {"src_ip": "10.0.0.1", "src_port": "40000",
                         "dst_ip": dst_ip, "dst_port": dst_port,
                         "protocol": "tcp"}}
        if x_raw is True:
            rec["x_raw"] = [float(v) for v in
                            (self.mn + self.fit[row % len(self.fit)]
                             * self.span)]
        elif x_raw is not False:
            rec["x_raw"] = x_raw
        return rec

    def write_run(self, root, name, decisions, gz=False, plain=True):
        d = Path(root) / name
        d.mkdir(parents=True)
        payload = "".join(json.dumps(r) + "\n" for r in decisions)
        if gz:
            with gzip.open(d / "decisions.jsonl.gz", "wt") as f:
                f.write(payload)
        if plain:
            (d / "decisions.jsonl").write_text(payload)
        return d

    def run_cli(self, argv, expect_scorer=True):
        import nids.cli as cli
        out, err = io.StringIO(), io.StringIO()
        if expect_scorer:
            patch = mock.patch.object(cli, "_scorer",
                                      return_value=self.s)
        else:
            patch = mock.patch.object(
                cli, "_scorer",
                side_effect=AssertionError("scorer loaded!"))
        with patch, mock.patch("nids.xai.N_PERM", 2):
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    @staticmethod
    def _snapshot(root):
        out = {}
        for p in sorted(Path(root).rglob("*")):
            if p.is_file():
                out[str(p.relative_to(root))] = p.read_bytes()
            else:
                out[str(p.relative_to(root)) + "/"] = b""
        return out

    # -- reservoir: seeded and bounded ----------------------------------
    def test_reservoir_seeded_bounded_and_reproducible(self):
        with tempfile.TemporaryDirectory() as td:
            for r in range(3):
                decs = [self.decision("k-%d-%02d" % (r, i),
                                      row=r * 20 + i,
                                      dst_port="%05d" % (7000 + r * 20 + i))
                        for i in range(20)]
                self.write_run(td, "run-%d" % r, decs)
            dirs = [Path(td) / ("run-%d" % r) for r in range(3)]
            rc, out, err = self.run_cli(
                ["explain", "--runs", td, "--global", "--sample", "10",
                 "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["sampled"], 10)
            self.assertEqual(res["eligible"], 60)
            self.assertEqual(res["skipped_bad_x_raw"], 0)
            self.assertEqual(res["by"], "service")
            self.assertEqual(res["note"], NOTE)
            from nids.xai import global_report
            with mock.patch("nids.xai.N_PERM", 2):
                a = global_report(self.s, dirs, sample=10, seed=4007)
                b = global_report(self.s, dirs, sample=10, seed=4007)
                c = global_report(self.s, dirs, sample=10, seed=4008)
            self.assertEqual(a, b)             # same seed -> identical
            self.assertEqual([g["count"] for g in a["groups"]],
                             [1] * 10)         # 60 distinct services
            self.assertNotEqual(               # different seed -> diff
                [g["group"] for g in a["groups"]],
                [g["group"] for g in c["groups"]])

    # -- grouping --------------------------------------------------------
    def test_groups_by_service_and_reason(self):
        with tempfile.TemporaryDirectory() as td:
            plan = [("10.0.0.1", "443", 3), ("10.0.0.2", "80", 2),
                    ("10.0.0.3", "22", 1)]
            decs = []
            n = 0
            for ip, port, cnt in plan:
                for _ in range(cnt):
                    decs.append(self.decision("k%02d" % n, row=n,
                                              dst_ip=ip, dst_port=port))
                    n += 1
            self.write_run(td, "run-a", decs)
            rc, out, err = self.run_cli(
                ["explain", "--runs", td, "--global", "--sample", "10",
                 "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["sampled"], 6)
            self.assertEqual([g["count"] for g in res["groups"]],
                             [3, 2, 1])       # count desc
            self.assertEqual(res["groups"][0]["group"],
                             "10.0.0.1:443/tcp")
            self.assertEqual(sum(g["count"] for g in res["groups"]), 6)
            # by=reason over BOTH runs (the second carries new reasons)
            decs2 = [self.decision(
                "r%02d" % i, row=30 + i,
                reason="degraded_escalation" if i >= 4
                else "core_threshold") for i in range(6)]
            self.write_run(td, "run-b", decs2)
            rc, out, err = self.run_cli(
                ["explain", "--runs", td, "--global", "--sample", "20",
                 "--by", "reason", "--json"])
            self.assertEqual(rc, 0, err)
            res2 = json.loads(out)
            self.assertEqual(res2["by"], "reason")
            self.assertEqual([g["count"] for g in res2["groups"]],
                             [10, 2])         # 6 from run-a share the reason
            self.assertEqual(res2["groups"][0]["group"], "core_threshold")
            self.assertEqual(sum(g["count"] for g in res2["groups"]), 12)

    def test_top_groups_cap_honoured(self):
        with tempfile.TemporaryDirectory() as td:
            decs = [self.decision("k%02d" % i, row=i,
                                  dst_port="%04d" % (9000 + i % 5))
                    for i in range(10)]      # 5 services x 2
            self.write_run(td, "run-a", decs)
            with mock.patch("nids.xai.GLOBAL_TOP_GROUPS", 3):
                rc, out, err = self.run_cli(
                    ["explain", "--runs", td, "--global",
                     "--sample", "10", "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["sampled"], 10)
            self.assertEqual(len(res["groups"]), 3)   # cap, not 5
            self.assertEqual([g["count"] for g in res["groups"]],
                             [2, 2, 2])               # ties by name
            names = [g["group"] for g in res["groups"]]
            self.assertEqual(names, sorted(names)[:3])

    # -- eligibility / dedupe / counters ----------------------------------
    def test_skips_bad_x_raw_counts_and_dedupes(self):
        with tempfile.TemporaryDirectory() as td:
            decs = [self.decision("good", row=1),
                    self.decision("nox", x_raw=False),
                    self.decision("nullx", x_raw=None),
                    self.decision("short", x_raw=[0.5] * 58),
                    self.decision("norm", row=2, verdict="normal"),
                    self.decision("dup", row=3, dst_port="1111"),
                    self.decision("dup", row=4, dst_port="2222")]
            self.write_run(td, "run-a", decs)
            rc, out, err = self.run_cli(
                ["explain", "--runs", td, "--global", "--sample", "5",
                 "--json"])
            self.assertEqual(rc, 0, err)
            res = json.loads(out)
            self.assertEqual(res["eligible"], 2)   # good + dup (first)
            self.assertEqual(res["skipped_bad_x_raw"], 3)
            self.assertEqual(res["sampled"], 2)
            groups = {g["group"]: g["count"] for g in res["groups"]}
            self.assertEqual(groups.get("10.9.9.9:1111/tcp"), 1)
            self.assertNotIn("10.9.9.9:2222/tcp", groups)  # 2nd ignored

    # -- refusals (exit 2, scorer never loaded) ---------------------------
    def test_refusals_exit2_without_scorer(self):
        with tempfile.TemporaryDirectory() as td:
            self.write_run(td, "run-a", [self.decision("k0", row=0)])
            empty = Path(td) / "empty-root"
            (empty / "run-x").mkdir(parents=True)  # no decisions inside
            cases = [
                (["explain", "--global"], "requires --runs"),
                (["explain", "--runs", td], "requires --global"),
                (["explain", "--runs", td, "--global", "--key", "k0"],
                 "forbids"),
                (["explain", "--runs", td, "--global",
                  "--incident", "INC-000001"], "forbids"),
                (["explain", "--runs", td, "--global",
                  "--run", str(Path(td) / "run-a")], "forbids"),
                (["explain", "--runs", td, "--global",
                  "--per-detector"], "forbids"),
                (["explain", "--runs", td, "--global",
                  "--sample", "0"], "--sample"),
                (["explain", "--runs", str(Path(td) / "nope"),
                  "--global"], "not a directory"),
                (["explain", "--runs", str(empty), "--global"],
                 "no runs"),
            ]
            for argv, needle in cases:
                rc, out, err = self.run_cli(argv, expect_scorer=False)
                self.assertEqual(rc, 2, (argv, err))
                self.assertEqual(out, "", argv)
                # V1.11: app-log console lines share stderr (async) —
                # the refusal print itself is unchanged, so it is
                # asserted present, not first
                self.assertIn("nids: explain: ", err, argv)
                self.assertIn(needle, err, argv)

    # -- read-only ---------------------------------------------------------
    def test_read_only_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            self.write_run(td, "run-a",
                           [self.decision("k%d" % i, row=i)
                            for i in range(3)])
            before = self._snapshot(td)
            rc, out, err = self.run_cli(
                ["explain", "--runs", td, "--global", "--sample", "2"])
            self.assertEqual(rc, 0, err)
            self.assertEqual(self._snapshot(td), before)

    # -- .gz universe law ---------------------------------------------------
    def test_gz_only_listed_skipped_and_mixed_run_reads_plain(self):
        with tempfile.TemporaryDirectory() as td:
            # .gz-only run: a GOOD attack that must NOT be counted
            self.write_run(td, "run-gzonly",
                           [self.decision("gzgood", row=5)],
                           gz=True, plain=False)
            # BOTH forms in one run: the PLAIN file is the one read
            # (nids.queue._open_stream law) — it holds a BAD attack,
            # the .gz sibling a GOOD one
            d = Path(td) / "run-mixed"
            d.mkdir()
            with gzip.open(d / "decisions.jsonl.gz", "wt") as f:
                f.write(json.dumps(self.decision("gzgood2", row=6))
                        + "\n")
            (d / "decisions.jsonl").write_text(
                json.dumps(self.decision("plainbad", x_raw=False))
                + "\n")
            rc, out, err = self.run_cli(
                ["explain", "--runs", td, "--global", "--sample", "5"])
            self.assertEqual(rc, 0, err)
            self.assertIn("gz-only runs skipped: run-gzonly", out)
            self.assertNotIn("run-mixed  n=", out)     # not a group
            # plain read (bad x_raw), .gz sibling ignored (no good left)
            self.assertIn("0 sampled of 0 eligible attack decisions"
                          " (skipped 1 without usable x_raw)", out)

    # -- reproducibility -----------------------------------------------------
    def test_reproducible_byte_identical_stdout(self):
        import nids.cli as cli
        with tempfile.TemporaryDirectory() as td:
            self.write_run(td, "run-a",
                           [self.decision("k%d" % i, row=i + 3)
                            for i in range(3)])
            argv = ["explain", "--runs", td, "--global", "--sample",
                    "2", "--json"]

            def noisy_scorer():
                print("scorer loaded (promoted models): {'load_s': 31.2}")
                return self.s
            outs = []
            for _ in range(2):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(cli, "_scorer", noisy_scorer), \
                        mock.patch("nids.xai.N_PERM", 2), \
                        contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(err):
                    rc = cli.main(argv)
                self.assertEqual(rc, 0, err.getvalue())
                self.assertIn("scorer loaded", err.getvalue())
                outs.append(out.getvalue())
            self.assertEqual(outs[0], outs[1])     # byte-identical
            self.assertNotEqual(outs[0], "")
            res = json.loads(outs[0])              # pure JSON
            self.assertEqual(res["sampled"], 2)

    # -- contract presence ----------------------------------------------------
    def test_contract_section_8_4_present(self):
        text = (Path(__file__).resolve().parent.parent
                / "PRODUCT_CONTRACTS.md").read_text()
        self.assertIn("### 8.4 Explainable detections", text)
        for needle in ("--explain", "600", "nids.cli explain", "exit"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
