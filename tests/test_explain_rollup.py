#!/usr/bin/env python3
"""XAI Task 3 — incident roll-up with the 600-byte hard cap (spec §5.3).

Pins:
  - bounded counters: at most INC_MAX_NAMES = 16 distinct names each for
    the multimodz top-1 and the ood_features tallies; further new names
    counted under "_other";
  - multimodz_top / ood_top keep at most INC_TOP = 3 [name, count]
    entries, most common first, ties by name ascending;
  - drivers_max: per-detector max percentile (None skipped), rounded to
    4 dp, order lof, gmm_5, gmm_10, gmm_50, multimodz (only seen);
  - the deterministic summary template (first-occurrence normal /
    cluster_constant of the top-1 name; "%.6g" numbers);
  - the 600-byte HARD cap: len(json.dumps(d).encode("utf-8")) <= 600
    ALWAYS, truncation order ood_top tail -> multimodz_top tail ->
    summary bytes (whole characters only, trailing "…"), each step only
    while the previous did not fit; "truncated": true (last key) iff any
    step ran; valid JSON even under absurd 500-char names;
  - aggregator wiring: the incident carries "explanation" (between
    runtime_version and the enrich-added correlation) only when at least
    one explained decision was folded in; decisions without (or with
    error-block) explanations roll up nothing and the incident record is
    byte-identical to the pre-XAI schema.

No real scorer is needed — explanation blocks are built by hand.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.aggregation import AlertAggregator  # noqa: E402
from nids.explain import (INC_CAP_BYTES, INC_MAX_NAMES,  # noqa: E402
                          INC_TOP, IncidentRollup)


def _expl(mm="init_bwd_win_byts", normal=0.0, const=True, alarm=True,
          ood=("fwd_pkts_s",), drivers=None, summary=None, top=None):
    """A hand-built per-decision explanation block (spec §5.2 shape)."""
    return {
        "method": "native-v1",
        "drivers": dict(drivers) if drivers is not None else {
            "lof": 0.81, "gmm_5": 0.995, "gmm_10": 0.98,
            "gmm_50": 0.97, "multimodz": 0.999},
        "fused_terms": {"lof": 0.28, "gmm_5": 0.25, "gmm_10": 0.2,
                        "gmm_50": 0.2},
        "multimodz": {"alarm": alarm, "cluster": 2,
                      "top": top if top is not None else
                      [{"feature": mm, "value": 65535.0,
                        "normal": normal, "cluster_constant": const}]},
        "ood_features": list(ood),
        "feature_attribution": "offline",
        "summary": summary if summary is not None else
                   "multimodz: %s=65535 (normally 0 in this cluster)" % mm,
    }


def _blob(d):
    return len(json.dumps(d).encode("utf-8"))


class RollupCounters(unittest.TestCase):
    """Bounded state and the top-list law (§5.3)."""

    def test_constants_pinned(self):
        self.assertEqual((INC_MAX_NAMES, INC_TOP, INC_CAP_BYTES),
                         (16, 3, 600))

    def test_to_dict_none_when_nothing_explained(self):
        self.assertIsNone(IncidentRollup().to_dict())

    def test_counters_bounded_with_other_overflow(self):
        r = IncidentRollup()
        for i in range(20):                       # 20 distinct top-1 names
            r.add(_expl(mm="n%02d" % i, ood=("w%02d" % i,)))
        d = r.to_dict()
        # all counts tie at 1 -> ties by name ascending; "_other" (the 4
        # overflow names n16..n19) sorts before the n-names
        self.assertEqual(d["multimodz_top"],
                         [["_other", 4], ["n00", 1], ["n01", 1]])
        self.assertEqual(d["ood_top"],
                         [["_other", 4], ["w00", 1], ["w01", 1]])
        # kept names n00..n15 were never demoted to "_other": count them
        # ABOVE the "_other" tally (4) and they own the top list
        r2 = IncidentRollup()
        for i in range(16):
            for _ in range(5):
                r2.add(_expl(mm="n%02d" % i))
        for i in range(16, 20):
            r2.add(_expl(mm="n%02d" % i))
        d2 = r2.to_dict()
        self.assertEqual([n for n, _ in d2["multimodz_top"]],
                         ["n00", "n01", "n02"])   # count 5 each, name asc
        self.assertNotIn("_other", [n for n, _ in d2["multimodz_top"]])

    def test_multimodz_top1_only_and_counted_without_alarm(self):
        r = IncidentRollup()
        r.add(_expl(mm="a", alarm=True,
                    top=[{"feature": "a", "value": 1.0, "normal": 0.0,
                          "cluster_constant": True},
                         {"feature": "b", "value": 1.0, "normal": 0.0,
                          "cluster_constant": True}]))
        r.add(_expl(mm="a", alarm=False))         # alarm irrelevant
        d = r.to_dict()
        self.assertEqual(d["multimodz_top"], [["a", 2]])
        self.assertNotIn("b", [n for n, _ in d["multimodz_top"]])
        self.assertEqual(d["explained"], 2)

    def test_top_lists_keep_three_most_common_first_ties_by_name(self):
        r = IncidentRollup()
        plan = [("e", 1), ("d", 2), ("c", 3), ("b", 3), ("a", 3)]
        for name, n in plan:
            for _ in range(n):
                r.add(_expl(mm=name, ood=(name,)))
        d = r.to_dict()
        self.assertEqual(d["multimodz_top"],
                         [["a", 3], ["b", 3], ["c", 3]])   # tie -> name asc
        self.assertEqual(d["ood_top"],
                         [["a", 3], ["b", 3], ["c", 3]])
        self.assertEqual(len(d["multimodz_top"]), INC_TOP)
        self.assertEqual(len(d["ood_top"]), INC_TOP)

    def test_drivers_max_skip_none_round4dp_pinned_order(self):
        r = IncidentRollup()
        r.add(_expl(drivers={"lof": 0.5, "gmm_5": None,
                             "gmm_10": 0.1234567, "multimodz": 0.9}))
        r.add(_expl(drivers={"lof": 0.9, "gmm_5": None,
                             "gmm_10": 0.11111, "multimodz": 0.99949}))
        d = r.to_dict()
        self.assertEqual(list(d["drivers_max"]),
                         ["lof", "gmm_10", "multimodz"])  # pinned order
        self.assertEqual(d["drivers_max"],
                         {"lof": 0.9, "gmm_10": 0.1235,
                          "multimodz": 0.9995})          # max, 4 dp
        self.assertNotIn("gmm_5", d["drivers_max"])      # None skipped


class RollupSummary(unittest.TestCase):
    """The deterministic summary template (§5.3)."""

    def test_canonical_example_from_the_decisions(self):
        r = IncidentRollup()
        for i in range(42):
            r.add(_expl(mm="init_bwd_win_byts" if i < 30 else "rare_feat",
                        normal=0.0, const=True,
                        drivers={"lof": 0.81, "gmm_5": 0.995,
                                 "gmm_10": 0.9, "gmm_50": 0.8,
                                 "multimodz": 0.999}))
        d = r.to_dict()
        self.assertEqual(
            d["summary"],
            "42 flows; multimodz mostly init_bwd_win_byts (30/42, "
            "normally constant 0); core gmm_5 up to 0.995")

    def test_not_constant_and_unknown_normal(self):
        r = IncidentRollup()
        r.add(_expl(mm="f", normal=5.6, const=False,
                    drivers={"multimodz": 0.9}))
        self.assertEqual(r.to_dict()["summary"],
                         "1 flows; multimodz mostly f (1/1, normally 5.6)")
        r2 = IncidentRollup()
        r2.add(_expl(mm="f", normal=None, const=False,
                     drivers={"multimodz": 0.9}))
        self.assertEqual(r2.to_dict()["summary"],
                         "1 flows; multimodz mostly f (1/1, normally "
                         "unknown)")

    def test_first_occurrence_memory_wins(self):
        r = IncidentRollup()
        r.add(_expl(mm="f", normal=1.0, const=True,
                    drivers={"multimodz": 0.9}))     # first occurrence
        r.add(_expl(mm="f", normal=2.0, const=False,
                    drivers={"multimodz": 0.9}))
        self.assertEqual(r.to_dict()["summary"],
                         "2 flows; multimodz mostly f (2/2, normally "
                         "constant 1)")

    def test_core_only_and_core_tie_break(self):
        r = IncidentRollup()
        r.add(_expl(top=[], ood=(),
                    drivers={"lof": 0.72, "gmm_5": 0.991, "gmm_10": 0.991,
                             "gmm_50": 0.5, "multimodz": 0.5}))
        d = r.to_dict()
        self.assertEqual(d["summary"],
                         "1 flows; core gmm_5 up to 0.991")   # lof < gmm_5
        r2 = IncidentRollup()
        r2.add(_expl(top=[], ood=(),
                     drivers={"gmm_5": 0.9, "lof": 0.9}))
        self.assertEqual(r2.to_dict()["summary"],
                         "1 flows; core lof up to 0.9")       # tie -> order
        r3 = IncidentRollup()
        r3.add(_expl(top=[], ood=(), drivers={"multimodz": 0.9}))
        self.assertEqual(r3.to_dict()["summary"], "1 flows")

    def test_key_order_and_no_truncated_flag_when_it_fits(self):
        r = IncidentRollup()
        r.add(_expl())
        d = r.to_dict()
        self.assertEqual(list(d),
                         ["method", "explained", "multimodz_top", "ood_top",
                          "drivers_max", "summary"])
        self.assertNotIn("truncated", d)
        self.assertEqual(d["method"], "native-v1")
        self.assertEqual(d["explained"], 1)


class RollupCap(unittest.TestCase):
    """The 600-byte hard cap and its exact truncation order (§5.3)."""

    def test_cap_holds_for_adversarial_names_summary_cut(self):
        # 500-char top-1 names flow INTO the roll-up summary template, so
        # after both top lists drain the summary alone breaks the cap:
        # steps run to exhaustion, the summary is cut, cap holds
        r = IncidentRollup()
        for i in range(3):
            r.add(_expl(mm="x" * 500 + str(i), ood=("w%d" % i,)))
        d = r.to_dict()
        self.assertLessEqual(_blob(d), INC_CAP_BYTES)
        self.assertTrue(d["truncated"])
        self.assertEqual(list(d)[-1], "truncated")        # last key
        self.assertEqual(d["ood_top"], [])                # drained first
        self.assertEqual(d["multimodz_top"], [])          # then drained
        self.assertTrue(d["summary"].endswith("…"))       # then cut
        json.loads(json.dumps(d))                         # valid JSON

    def test_ood_top_emptied_before_multimodz_top_touched(self):
        # ood names 300 chars (huge entries), top-1 names 60 chars
        # (small entries): step 1 alone reaches the cap, so ood_top ends
        # drained while multimodz_top is untouched and no summary cut
        # ever ran
        r = IncidentRollup()
        for i in range(3):
            r.add(_expl(mm="m" * 60 + str(i), ood=("o" * 300 + str(i),),
                        drivers={"multimodz": 0.9}))
        d = r.to_dict()
        self.assertLessEqual(_blob(d), INC_CAP_BYTES)
        self.assertTrue(d["truncated"])
        self.assertEqual(d["ood_top"], [])                # fully drained
        self.assertEqual(len(d["multimodz_top"]), 3)      # NOT touched yet
        self.assertFalse(d["summary"].endswith("…"))      # step 3 never ran

    def test_fits_without_truncation_keeps_everything(self):
        r = IncidentRollup()
        for i in range(5):
            r.add(_expl(mm="init_bwd_win_byts", ood=("fwd_pkts_s",)))
        d = r.to_dict()
        self.assertNotIn("truncated", d)
        self.assertEqual(d["multimodz_top"], [["init_bwd_win_byts", 5]])
        self.assertLessEqual(_blob(d), INC_CAP_BYTES)

    def test_absurd_500_char_names_always_valid_json(self):
        huge = "z" * 500
        r = IncidentRollup()
        for i in range(3):
            r.add(_expl(mm=huge + "m%d" % i, ood=(huge + "w%d" % i,),
                        drivers={huge + "d%d" % i: 0.9,
                                 "gmm_5": 0.99}))
        d = r.to_dict()
        self.assertLessEqual(_blob(d), INC_CAP_BYTES)     # ALWAYS
        self.assertTrue(d["truncated"])
        json.loads(json.dumps(d))                         # valid JSON
        # everything bounded was exhausted; the summary (which embeds a
        # 500-char top-1 name) is cut last and carries the fit
        self.assertEqual(d["drivers_max"], {})
        self.assertEqual(d["ood_top"], [])
        self.assertEqual(d["multimodz_top"], [])
        self.assertTrue(d["summary"].endswith("…"))

    def test_summary_cut_on_utf8_boundary(self):
        # multi-byte top-1 name: the summary bytes must be cut on a
        # character boundary (never a lone surrogate/replacement char)
        name = "a" + "\u03b1" * 250 + "0"
        r = IncidentRollup()
        for i in range(3):
            r.add(_expl(mm="a" + "\u03b1" * 250 + str(i), ood=(),
                        drivers={"multimodz": 0.9}))
        d = r.to_dict()
        self.assertLessEqual(_blob(d), INC_CAP_BYTES)
        self.assertTrue(d["truncated"])
        s = d["summary"]
        self.assertTrue(s.endswith("…"))
        self.assertNotIn("\ufffd", s)                     # no split char
        original = ("3 flows; multimodz mostly %s (1/3, normally "
                    "constant 0)" % name)
        self.assertTrue(original.startswith(s[:-1]))      # clean prefix
        json.loads(json.dumps(d, allow_nan=False))        # valid JSON


# --- aggregator wiring ------------------------------------------------------

def _rec(ts, key, explanation=None, src="10.0.0.1", dst="10.0.0.2",
         dport="443", proto="tcp", reason="core_threshold"):
    rec = {
        "type": "decision", "verdict": "attack",
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": "confident_attack", "fused": 0.97, "degraded": False,
        "reason": reason, "key": key,
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
    }
    if explanation is not None:
        rec["explanation"] = explanation
    return rec


# the pre-XAI incident schema, in record order (pinned by
# tests/test_aggregation.py test_summary_block_shape — copied here so a
# no-explanation run proves byte-identical to the pre-change behaviour)
PRE_XAI_KEYS = ["type", "incident_id", "group_key", "src_ip", "dst_ip",
                "protocol", "signature", "first_seen", "last_seen",
                "duration_s", "n_decisions", "n_flows_unique", "score",
                "routes", "specialist_alarms", "dst_ports_seen",
                "ports_truncated", "decision_keys", "keys_truncated",
                "degraded", "close_reason", "runtime_version"]


class AggregatorWiring(unittest.TestCase):
    def _feed(self, td, with_explanation, enrich=None, n=3):
        a = AlertAggregator(Path(td) / "incidents.jsonl", enrich=enrich)
        for i in range(n):
            e = _expl(mm="feat_a") if with_explanation else None
            a.submit(_rec(100.0 + i * 0.01, "k%d" % i, explanation=e))
        a.stop_flush()
        p = Path(td) / "incidents.jsonl"
        return p.read_text().splitlines()

    def test_aggregator_attaches_rollup_only_when_present(self):
        with tempfile.TemporaryDirectory() as td1:
            lines = self._feed(td1, with_explanation=True)
            self.assertEqual(len(lines), 1)
            inc = json.loads(lines[0])
            self.assertIn("explanation", inc)
            e = inc["explanation"]
            self.assertEqual(e["explained"], 3)
            self.assertEqual(e["multimodz_top"], [["feat_a", 3]])
            # key order: explanation right after runtime_version, before
            # anything enrich adds
            keys = list(inc)
            self.assertEqual(keys.index("explanation"),
                             keys.index("runtime_version") + 1)
        with tempfile.TemporaryDirectory() as td2:
            lines2 = self._feed(td2, with_explanation=False)
            self.assertEqual(len(lines2), 1)
            inc2 = json.loads(lines2[0])
            self.assertNotIn("explanation", inc2)
            # byte-identical to the pre-XAI behaviour: exact pre-XAI
            # schema, in order, and stripping the explanation key from
            # the with-explanation run reproduces this line exactly
            self.assertEqual(list(inc2), PRE_XAI_KEYS)
            inc1 = json.loads(lines[0])
            del inc1["explanation"]
            self.assertEqual(json.dumps(inc1), lines2[0])

    def test_explanation_precedes_enrich_correlation(self):
        def enrich(rec):
            return {"correlation": {"matched": 1}}
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl", enrich=enrich)
            a.submit(_rec(100.0, "k0", explanation=_expl()))
            a.stop_flush()
            inc = json.loads((Path(td) / "incidents.jsonl")
                             .read_text().splitlines()[0])
            keys = list(inc)
            self.assertLess(keys.index("explanation"),
                            keys.index("correlation"))

    def test_no_explained_decision_no_key(self):
        # an ioc-copy style incident: decisions carry no explanation
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl")
            a.submit(_rec(100.0, "k0"))
            a.submit(_rec(100.5, "k1"))
            a.stop_flush()
            inc = json.loads((Path(td) / "incidents.jsonl")
                             .read_text().splitlines()[0])
            self.assertNotIn("explanation", inc)
            self.assertEqual(list(inc), PRE_XAI_KEYS)

    def test_error_blocks_not_rolled_up(self):
        err = {"method": "native-v1", "error": "ValueError"}
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl")
            a.submit(_rec(100.0, "k0", explanation=err))
            a.stop_flush()
            inc = json.loads((Path(td) / "incidents.jsonl")
                             .read_text().splitlines()[0])
            self.assertNotIn("explanation", inc)
        # mixed: error blocks count nothing, explained stays honest
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl")
            a.submit(_rec(100.0, "k0", explanation=err))
            a.submit(_rec(100.1, "k1", explanation=_expl(mm="f")))
            a.submit(_rec(100.2, "k2", explanation=err))
            a.stop_flush()
            inc = json.loads((Path(td) / "incidents.jsonl")
                             .read_text().splitlines()[0])
            self.assertEqual(inc["explanation"]["explained"], 1)
            self.assertEqual(inc["explanation"]["multimodz_top"],
                             [["f", 1]])
            self.assertNotIn("truncated", inc["explanation"])

    def test_incident_line_within_cap_with_explanation(self):
        # syslog forwards the WHOLE record: the explanation block itself
        # is capped, the rest of the incident is unchanged
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl")
            for i in range(20):
                a.submit(_rec(100.0 + i * 0.01, "k%d" % i,
                              explanation=_expl(mm="feat_%d" % i,
                                                ood=("w%d" % i,))))
            a.stop_flush()
            line = (Path(td) / "incidents.jsonl").read_text().splitlines()[0]
            inc = json.loads(line)
            e = inc["explanation"]
            self.assertLessEqual(
                len(json.dumps(e).encode("utf-8")), INC_CAP_BYTES)
            self.assertEqual(e["explained"], 20)


    def test_fuzz_random_adversarial_blocks_always_fit(self):
        # seeded sweep over random name lengths/alphabets (ASCII and
        # multi-byte), counts and driver sets: the cap and JSON validity
        # must hold for EVERY shape, truncated iff anything was cut
        import random
        rng = random.Random(20071007)
        for _ in range(300):
            def rand_name():
                alphabet = ("abc0_", "\u03b1\u03b2\u2026\u4e2d",
                            "\U0001f600x")
                alpha = rng.choice(alphabet)
                return "".join(rng.choice(alpha)
                               for _ in range(rng.randrange(0, 620)))
            r = IncidentRollup()
            for _ in range(rng.randrange(1, 8)):
                drv = {rand_name(): rng.choice([0.9, None, 0.12345])
                       for _ in range(rng.randrange(0, 4))}
                drv["gmm_5"] = rng.random()
                r.add(_expl(mm=rand_name(), ood=(rand_name(),),
                            drivers=drv))
            d = r.to_dict()
            self.assertIsNotNone(d)
            self.assertLessEqual(_blob(d), INC_CAP_BYTES)
            json.loads(json.dumps(d, allow_nan=False))
            if "truncated" in d:
                self.assertTrue(d["truncated"])
                self.assertEqual(list(d)[-1], "truncated")


if __name__ == "__main__":
    unittest.main(verbosity=2)
