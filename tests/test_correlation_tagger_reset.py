#!/usr/bin/env python3
"""D30 tagger amendment (owner-approved 2026-12-21).

1. long_persistent measures CONTINUOUS persistence: a group silent for
   longer than BG_IDLE_S starts a new episode.
2. Rule-channel incidents (Suricata / Zeek signatures) are never
   demoted: the tagger exists for the anomaly scorer's recurring noise.

Run:  python3 tests/test_correlation_tagger_reset.py -v
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import nids.correlation as corr_mod  # noqa: E402
from nids.correlation import CorrelationChannel  # noqa: E402

D28 = "core_threshold"


def _incident(first, last=None, signature=D28, iid="INC-000001"):
    return {"incident_id": iid,
            "group_key": "10.0.0.9|10.0.0.2|%s|6" % signature,
            "signature": signature, "src_ip": "10.0.0.9",
            "dst_ip": "10.0.0.2", "protocol": "6",
            "first_seen": float(first),
            "last_seen": float(first if last is None else last)}


class _ChannelCase(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.channel = CorrelationChannel(Path(td.name) / "correlation.jsonl")

    def _rule(self, *args, **kwargs):
        return self.channel.enrich_incident(
            _incident(*args, **kwargs))["correlation"]["rule"]


class IdleReset(_ChannelCase):
    def test_return_after_long_silence_is_shown(self):
        self._rule(0)
        self.assertIsNone(self._rule(7 * 86400))

    def test_new_episode_is_demoted_again_once_it_persists(self):
        self._rule(0)
        start = 86400
        for offset in (0, 900, 1799):
            self.assertIsNone(self._rule(start + offset))
        self.assertEqual(self._rule(start + 1800), "long_persistent")

    def test_silence_of_exactly_the_idle_limit_keeps_the_episode(self):
        self.assertEqual(corr_mod.BG_IDLE_S, 1800.0)
        self._rule(0)
        self.assertEqual(self._rule(1800), "long_persistent")

    def test_silence_counts_from_last_seen_not_first_seen(self):
        self._rule(0, 1000)
        self.assertEqual(self._rule(2500), "long_persistent")


class RuleIncidentsAreNeverDemoted(_ChannelCase):
    def test_persisting_rule_incident_is_shown(self):
        for signature in ("suricata:2520059", "zeek:scan::port_scan"):
            self._rule(0, signature=signature)
            self.assertIsNone(self._rule(1800, signature=signature))

    def test_bursting_rule_incident_is_shown(self):
        rules = [self._rule(t, signature="suricata:2520059")
                 for t in range(0, 100, 10)]
        self.assertEqual(rules, [None] * 10)
        self.assertEqual(self.channel.stop_flush()["background_tags"], 0)

    def test_anomaly_incident_still_bursts(self):
        rules = [self._rule(t) for t in range(0, 50, 10)]
        self.assertEqual(rules[-1], "burst_repeat")


if __name__ == "__main__":
    unittest.main()
