# Temporal / Event Correlation Layer (Step 3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a post-detection correlation channel (D29 SweepCorrelator + D30 BackgroundTagger) that recovers measured FN-side sweep volume and demotes measured FP-dense substrate incidents — additively, without touching a single verdict.

**Architecture:** New module `nids/correlation.py` owns three units: `SweepCorrelator` (consumes EVERY decision line, sliding event-time distinct-count windows with deferred-quiet emission), `CorrelationChannel` (owns `correlation.jsonl`, id sequences, append lock), and the D30 tagger implemented as `CorrelationChannel.enrich_incident` (called by the aggregator via a new optional `enrich` kwarg before each incident line is written). `nids/runtime.py` wires the channel into `Pipeline` (submit-every-decision + `stop_flush` in the common tail); `nids/evaluation.py` gains an additive correlation section with the one event↔window join law and a pinned Step 2 regression block. All window math is event-time on decision `ts`; the channel is thread-free by design (event-driven, no sweeper thread), byte-deterministic in replay.

**Tech Stack:** Python 3 stdlib only (`json`, `threading`, `collections.deque`, `unittest`, `pathlib`). No new dependencies (spec §2).

**Spec:** `docs/superpowers/specs/2026-09-19-temporal-correlation-design.md` (approved 2026-09-19). Parent specs: `2026-09-19-alert-aggregation-design.md` (Step 1), `2026-09-19-aggregation-evaluation-design.md` (Step 2).

## Global Constraints

- NO change to D28, weights, thresholds, feature contract, scoring path.
- NO verdict flipping or re-routing — the channel is additive only.
- NO deletion from `incidents.jsonl` — suppression means "not promoted to the distilled channel", never removal.
- NO generic rule engine: exactly two mechanisms (D29 §4, D30 §5).
- NO parameter sweep of the channel constants — same discipline as Step 2 §2.
- NO new dependencies: Python stdlib only.
- NO S4; D27 acceptance on S1/S2/S3 only (live docker-bridge demo is documented evidence, NOT a gate).
- All window math is event-time on `rec["ts"]` (epoch seconds via `nids.aggregation.parse_ts`, which also accepts ISO-8601 defensively — real S1 decisions carry date strings like `"2026-09-14 22:07:59"`); wall-clock is never a source of truth.
- Per-decision work is O(1) amortized (deque prune + set insert).
- Pinned constants (spec §8 — changing ANY requires an owner-approved spec amendment): `T_V = T_H = 60 s`, `K_V = K_H = 50`, `N_BG = 5`, `W_BG = 600 s`, `L_BG = 1800 s`, `QUIET_S = 5 s`.
- Margin guard (spec §8): substrate max distinct dst ports per (src, dst) in any 60 s, measured from the existing S1 run decisions, must stay < `K_V = 50`. Measured 2026-09-19 during planning: **6** (excluding ±60 s around ground-truth windows to strip the scan bursts themselves; the raw loopback max of 200 IS the PortScan attack, not substrate). Re-verify in Task 7; if ≥ 50 → STOP, owner amendment required.
- Decision numbers: **D29** SweepCorrelator, **D30** BackgroundTagger.
- Id formats: sweep events `COR-%06d`, tags `TAG-%06d` (incidents remain `INC-%06d` from Step 1).
- Test convention: stdlib `unittest`, run per file from the product root (`python3 tests/test_correlation.py -v`); event-time only, no sleeps.

## Review Focus

Failure modes the spec implies but a casual implementation gets wrong; each is pinned by the named test.

1. Decision lines with missing/placeholder attrs (`dst_port`/`dst_ip` = `None` → `str(None)` = `"None"`) must never count as a distinct value toward a sweep threshold — pinned by `test_bad_ts_and_placeholder_ports_ignored` (Task 1).
2. Unparseable/absent `ts` decision lines (and ISO date-string `ts`, which the REAL S1 run uses) must be skipped or parsed without crashing — pinned by `test_bad_ts_and_placeholder_ports_ignored` (Task 1).
3. Out-of-order (non-monotonic) arrival must be deterministic: the same input sequence always produces byte-identical events (replay determinism, spec §3) — pinned by `test_out_of_order_ts_is_deterministic` (Task 1).
4. Incidents closed at `end_of_run` (during `AlertAggregator.stop_flush`) must still be enriched/tagged: the channel stops AFTER the aggregator in `run_common_tail` — pinned by `test_every_decision_submitted_and_report_block` (Task 5).
5. Old run directories without `correlation.jsonl` must yield a null correlation section + note, never a crash (backward compatibility, spec §9) — pinned by `test_missing_correlation_jsonl_null_section` (Task 6).

---

## File Structure

- Create: `nids/correlation.py` — constants, `_SweepKey`, `SweepCorrelator` (D29), `CorrelationChannel` (file owner + D30 tagger). One responsibility: post-detection correlation state and artifacts.
- Modify: `nids/aggregation.py` — optional `enrich` kwarg on `AlertAggregator` (default `None` keeps Step 1 behavior byte-identical).
- Modify: `nids/runtime.py` — `Pipeline` constructs the channel, submits every decision, stops it in `run_common_tail`, adds the additive `"correlation"` report block.
- Modify: `nids/evaluation.py` — join law (`event_keys_bidirectional`, `event_matches_window`), `calculate_correlation_metrics`, `STEP2_SCALARS` + `check_regression` + `PINNED_STEP2_BASELINES`, `evaluate_run`/`run_evaluation` extensions.
- Create: `tests/test_correlation.py` — all synthetic tests (spec §11 items 1–10; no D27 dependency).
- Modify: `PRODUCT_CONTRACTS.md` — new "§7 Correlation Channel Schema (v1)".
- Modify: `README.md` — layout bullet + limitation paragraph references the additive channel.
- Modify: `PRODUCT_MANIFEST.json` — add `product/v1.9/nids/correlation.py`; refresh `runtime.py`, `aggregation.py`, `evaluation.py` SHAs.

---

### Task 1: D29 SweepCorrelator — vertical sweep core

**Files:**
- Create: `nids/correlation.py`
- Test: `tests/test_correlation.py`

**Interfaces:**
- Consumes: `nids.aggregation.parse_ts(ts, fallback=None) -> float|None`, `nids.aggregation.canonical_token(v) -> str` (existing Step 1 helpers).
- Produces: constants `T_V_S=60.0, K_V=50, QUIET_S=5.0, MAX_KEYS_EVIDENCE=256, MAX_PORTS_SAMPLE=64`; `class SweepCorrelator` with `__init__(self, runtime_version="V1.9")`, `submit(self, rec, emit)` (emit: callable taking the event dict), `drain(self, emit)`. Emitted records are dicts matching the §6 `sweep_event` contract (kind `"sweep_vertical"` in this task). Task 2 adds horizontal keys to the same class; Task 4 wraps it in `CorrelationChannel`.

- [ ] **Step 1: Create the test file with a failing vertical-sweep test**

Create `tests/test_correlation.py`:

```python
#!/usr/bin/env python3
"""V1.9 correlation tests — D29 SweepCorrelator, D30 BackgroundTagger,
CorrelationChannel, Pipeline integration, evaluation join law.

Run:  python3 tests/test_correlation.py -v   (stdlib unittest; no new deps)
The channel is EVENT-TIME: no test sleeps for window logic. Wall-clock
is never a source of truth (spec 2026-09-19-temporal-correlation-design
sections 3 and 11).
"""
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.correlation import (  # noqa: E402
    MAX_KEYS_EVIDENCE, MAX_PORTS_SAMPLE, SweepCorrelator)


def _sweep_rec(ts, dport, src="10.0.0.9", dst="10.0.0.2", proto="tcp",
               verdict="normal", route=None, key=None):
    """Minimal decision record. Default verdict normal => the FN-side
    sweep the detector called normal (spec section 4 input scope)."""
    return {
        "type": "decision", "verdict": verdict,
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": route if route is not None else
                 ("confident_attack" if verdict == "attack"
                  else "confident_normal"),
        "fused": 0.97 if verdict == "attack" else 0.10,
        "reason": "core_threshold" if verdict == "attack"
                  else "confident_normal",
        "key": key if key is not None else "k%s-%s" % (ts, dport),
        "specialist_alarms": {},
        "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                  "dst_port": str(dport), "protocol": proto},
    }


class SweepVertical(unittest.TestCase):
    def test_burst_202_decisions_200_ports_fires_once(self):
        c = SweepCorrelator()
        events = []
        for i in range(202):          # W0 shape: 0.06 s, 200 distinct
            c.submit(_sweep_rec(1000.0 + i * 0.0003, (i % 200) + 1),
                     events.append)
        self.assertEqual(events, [])  # armed, NOT yet emitted:
                                      # deferred-quiet emission (spec 4)
        c.submit(_sweep_rec(1010.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["type"], "sweep_event")
        self.assertEqual(e["event_id"], "COR-000001")
        self.assertEqual(e["kind"], "sweep_vertical")
        self.assertEqual(e["src_ip"], "10.0.0.9")
        self.assertEqual(e["dst_ip"], "10.0.0.2")
        self.assertEqual(e["n_distinct_ports"], 200)
        self.assertIsNone(e["n_distinct_ips"])
        self.assertEqual(e["n_decisions"], 202)
        self.assertEqual(e["verdict_mix"],
                         {"attack": 0, "normal": 202, "uncertain": 0})
        self.assertFalse(e["keys_truncated"])
        self.assertEqual(e["first_ts"], 1000.0)
        self.assertEqual(e["last_ts"], 1000.0 + 201 * 0.0003)

    def test_period_expiry_emits_while_still_armed(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):           # armed at ~2000.049
            c.submit(_sweep_rec(2000.0 + i * 0.001, i + 1), events.append)
        self.assertEqual(events, [])
        # ONE decision 61 s later on the same key: quiet is false, but
        # the emission period (T_V = 60 s from arming) has expired.
        c.submit(_sweep_rec(2061.0, 1), events.append)
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual(e["n_decisions"], 61)
        self.assertEqual(e["first_ts"], 2000.0)
        self.assertEqual(e["last_ts"], 2061.0)
        # Window truth at emission: the original burst was pruned
        # (2061 - 60 < 2000.059); only the repeated port remains.
        self.assertEqual(e["n_distinct_ports"], 1)

    def test_cooldown_episode_new_event_after_window(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):           # episode 1
            c.submit(_sweep_rec(1000.0 + i * 0.001, i + 1), events.append)
        c.submit(_sweep_rec(1006.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual([e["event_id"] for e in events], ["COR-000001"])
        # Second burst INSIDE the cooldown window (emit watermark 1006.0
        # + T_V 60 => silent until ts >= 1066): arms nothing.
        for i in range(60):
            c.submit(_sweep_rec(1010.0 + i * 0.001, 101 + i), events.append)
        c.submit(_sweep_rec(1066.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        # A decision on the key after cooldown re-arms the accumulator
        # (burst-2 ports are still inside the 60 s window at 1067).
        c.submit(_sweep_rec(1067.0, 101), events.append)
        c.submit(_sweep_rec(1073.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]["event_id"], "COR-000002")
        self.assertEqual(events[1]["first_ts"], 1010.0)
        self.assertEqual(events[1]["last_ts"], 1067.0)
        self.assertEqual(events[1]["n_distinct_ports"], 60)

    def test_evidence_caps_samples_and_keys(self):
        c = SweepCorrelator()
        events = []
        for i in range(300):          # 300 distinct ports and keys
            c.submit(_sweep_rec(3000.0 + i * 0.0001, i + 1), events.append)
        c.submit(_sweep_rec(3010.0, 80, src="9.9.9.9"), events.append)
        e = events[0]
        self.assertEqual(MAX_PORTS_SAMPLE, 64)
        self.assertEqual(len(e["sample_ports"]), 64)
        self.assertEqual(e["sample_ports"], [str(p) for p in range(1, 65)])
        self.assertEqual(MAX_KEYS_EVIDENCE, 256)
        self.assertEqual(len(e["decision_keys"]), 256)
        self.assertTrue(e["keys_truncated"])

    def test_webscan_and_slowloris_shapes_stay_silent(self):
        c = SweepCorrelator()
        events = []
        for i in range(660):          # WebScan shape: many flows, 3 ports
            c.submit(_sweep_rec(4000.0 + i * 0.09, (i % 3) + 1),
                     events.append)
        for i in range(200):          # Slowloris shape: 3 ports, slow
            c.submit(_sweep_rec(5000.0 + i * 4.5, (i % 3) + 1),
                     events.append)
        c.drain(events.append)
        self.assertEqual(events, [])

    def test_bad_ts_and_placeholder_ports_ignored(self):
        c = SweepCorrelator()
        events = []
        bad = _sweep_rec(9999.0, 80)
        bad["ts"] = "not-a-time"
        bad.pop("decision_wall_ts")
        c.submit(bad, events.append)          # skipped, no crash
        for i in range(49):                   # 49 valid distinct ports
            c.submit(_sweep_rec(6000.0 + i * 0.001, i + 1), events.append)
        for i in range(10):                   # placeholders never count
            rec = _sweep_rec(6000.1 + i * 0.001, 1)
            rec["attrs"]["dst_port"] = None
            c.submit(rec, events.append)
        c.submit(_sweep_rec(6010.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(events, [])          # 49 distinct < K_V: silent
        c.submit(_sweep_rec(6011.0, 50), events.append)   # 50th distinct
        c.submit(_sweep_rec(6020.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        self.assertNotIn("None", events[0]["sample_ports"])
        self.assertEqual(events[0]["n_distinct_ports"], 50)

    def test_out_of_order_ts_is_deterministic(self):
        recs = [_sweep_rec(7000.0 + i * 0.001, i + 1) for i in range(60)]
        recs.append(_sweep_rec(7006.0, 80, src="9.9.9.9"))
        shuffled = list(recs)
        random.Random(7).shuffle(shuffled)
        a, b = [], []
        c1, c2 = SweepCorrelator(), SweepCorrelator()
        for r in shuffled:
            c1.submit(r, a.append)
        for r in shuffled:
            c2.submit(r, b.append)
        self.assertEqual(a, b)        # same input order => byte-identical
        self.assertEqual(len(a), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 tests/test_correlation.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'nids.correlation'`

- [ ] **Step 3: Create `nids/correlation.py` with the vertical core**

```python
"""V1.9 correlation — post-detection temporal/event correlation channel.

Provenance
# origin:   new — V1.9 post-detection correlation layer (no research
#           equivalent)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. SweepCorrelator (D29) consumes EVERY emitted
#           decision (attack + normal + uncertain); BackgroundTagger
#           (D30, CorrelationChannel.enrich_incident) consumes CLOSED
#           incidents via the aggregator's optional enrich callback.
#           Produces additive correlation.jsonl records and the additive
#           incident "correlation" object ONLY: no verdict is created,
#           altered, or suppressed; decisions.jsonl and incidents.jsonl
#           remain complete evidence streams. All window math is
#           event-time on decision ts; wall-clock is never a source of
#           truth; per-decision work is O(1) amortized (deque prune +
#           set insert). Thread-free by design: decision submits run
#           under the channel's lock; incident closes run under the
#           AGGREGATOR's lock and reach the channel only through
#           enrich_incident (lock order: aggregator -> channel).
#           Spec: docs/superpowers/specs/2026-09-19-temporal-correlation-design.md
#           Schema: PRODUCT_CONTRACTS.md section 7.
"""
import json
import threading
from collections import deque
from pathlib import Path

from .aggregation import canonical_token, parse_ts

T_V_S = 60.0               # vertical sweep window (spec section 8)
T_H_S = 60.0               # horizontal sweep window
K_V = 50                   # distinct dst ports that arm a vertical key
K_H = 50                   # distinct dst IPs that arm a horizontal key
N_BG = 5                   # closed incidents inside W_BG => burst_repeat
W_BG_S = 600.0             # burst_repeat lookback window
L_BG_S = 1800.0            # long_persistent persistence bound
QUIET_S = 5.0              # burst quiescence before an armed key emits
MAX_KEYS_EVIDENCE = 256    # decision_keys cap (aggregator parity)
MAX_PORTS_SAMPLE = 64      # sample cap on the counted dimension


class _SweepKey:
    """One sweep-tracking key. Event-time only: a sliding window of
    (ts, value) stamps lazily pruned at ts < watermark - window, with
    per-value reference counts so distinct-count maintenance is
    amortized O(1) per decision."""
    __slots__ = ("window", "threshold", "meta", "stamps", "counts",
                 "vals", "samples", "n_decisions", "verdict_mix",
                 "keys", "key_list", "first_ts", "last_ts",
                 "armed_since", "cooldown_until")

    def __init__(self, window_s, threshold, meta):
        self.window = float(window_s)
        self.threshold = int(threshold)
        self.meta = meta             # {"src_ip", "dst_ip", "protocol"}
        self.stamps = deque()        # (ts, val), oldest first
        self.counts = {}             # val -> occurrences in window
        self.vals = set()            # distinct values in window
        self.samples = []            # first-seen order, capped (evidence)
        self.n_decisions = 0
        self.verdict_mix = {"attack": 0, "normal": 0, "uncertain": 0}
        self.keys = set()
        self.key_list = []           # capped evidence copy
        self.first_ts = None         # first decision of this episode
        self.last_ts = None
        self.armed_since = None      # ts the threshold was crossed
        self.cooldown_until = None   # ts before which re-arming is off

    def observe(self, ts, val, rec):
        self.stamps.append((ts, val))
        self.counts[val] = self.counts.get(val, 0) + 1
        if val not in self.vals:
            self.vals.add(val)
            if len(self.samples) < MAX_PORTS_SAMPLE:
                self.samples.append(val)
        if self.first_ts is None:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts
        self.n_decisions += 1
        if rec.get("verdict") == "attack":
            self.verdict_mix["attack"] += 1
        elif rec.get("route") == "uncertain":
            self.verdict_mix["uncertain"] += 1
        else:
            self.verdict_mix["normal"] += 1
        k = rec.get("key")
        if k is not None and k not in self.keys:
            self.keys.add(k)
            if len(self.key_list) < MAX_KEYS_EVIDENCE:
                self.key_list.append(k)

    def prune(self, watermark):
        horizon = watermark - self.window
        while self.stamps and self.stamps[0][0] < horizon:
            _, val = self.stamps.popleft()
            c = self.counts.get(val, 0) - 1
            if c > 0:
                self.counts[val] = c
            else:
                self.counts.pop(val, None)
                self.vals.discard(val)

    def reset_episode(self):
        """Fresh accumulator for the next episode (the evidence of the
        emitted episode is already in its record)."""
        self.stamps.clear()
        self.counts.clear()
        self.vals.clear()
        self.samples = []
        self.n_decisions = 0
        self.verdict_mix = {"attack": 0, "normal": 0, "uncertain": 0}
        self.keys = set()
        self.key_list = []
        self.first_ts = None
        self.last_ts = None
        self.armed_since = None


class SweepCorrelator:
    """D29 — consumes EVERY decision record (attack + normal +
    uncertain; spec section 4). Vertical key (src_ip, dst_ip, protocol)
    counts DISTINCT dst_port in T_V. A key whose distinct count reaches
    K_V ARMS and emits ONE sweep_event when it goes quiet for QUIET_S
    (event-time: watermark - last_ts) or when its emission period (T_V)
    expires while still armed — checked on every submit and in drain().
    After emitting, the key is silent for its window period (cooldown,
    event-time from the emit); the next threshold crossing after
    cooldown arms a NEW episode. O(1) amortized per submit."""

    def __init__(self, runtime_version="V1.9"):
        self.runtime_version = str(runtime_version)
        self._vert = {}      # (src, dst, proto) -> _SweepKey
        self._watermark = None
        self._seq = 0

    def submit(self, rec, emit):
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        if self._watermark is None or ts > self._watermark:
            self._watermark = ts
        a = rec.get("attrs") or {}
        src = str(a.get("src_ip"))
        dst = str(a.get("dst_ip"))
        proto = canonical_token(a.get("protocol", ""))
        self._feed(self._vert, (src, dst, proto), T_V_S, K_V, ts,
                   str(a.get("dst_port")), rec,
                   {"src_ip": src, "dst_ip": dst, "protocol": proto})
        self._emit_due(emit)

    def _feed(self, table, keyid, window_s, threshold, ts, val, rec, meta):
        # Placeholder values (missing attrs) are not ports or peers and
        # must never count toward a distinct threshold.
        if val in ("", "None"):
            return
        sk = table.get(keyid)
        if sk is None:
            sk = table[keyid] = _SweepKey(window_s, threshold, meta)
        sk.prune(self._watermark)
        sk.observe(ts, val, rec)
        if sk.armed_since is None and len(sk.vals) >= sk.threshold and (
                sk.cooldown_until is None or ts >= sk.cooldown_until):
            sk.armed_since = ts

    def _emit_due(self, emit, final=False):
        w = self._watermark
        if w is None:
            return
        for sk in self._vert.values():
            if sk.armed_since is None:
                continue
            if (final or w - sk.last_ts >= QUIET_S
                    or w - sk.armed_since >= T_V_S):
                emit(self._record(sk, "sweep_vertical"))
                sk.cooldown_until = w + T_V_S   # event-time from emit
                sk.reset_episode()

    def _record(self, sk, kind):
        self._seq += 1
        vertical = kind == "sweep_vertical"
        return {
            "type": "sweep_event",
            "event_id": "COR-%06d" % self._seq,
            "kind": kind,
            "src_ip": sk.meta["src_ip"],
            "dst_ip": sk.meta["dst_ip"],
            "protocol": sk.meta["protocol"],
            "first_ts": sk.first_ts,
            "last_ts": sk.last_ts,
            "n_distinct_ports": len(sk.vals) if vertical else None,
            "n_distinct_ips": None if vertical else len(sk.vals),
            "sample_ports": list(sk.samples),
            "n_decisions": sk.n_decisions,
            "verdict_mix": dict(sk.verdict_mix),
            "decision_keys": list(sk.key_list),
            "keys_truncated": len(sk.keys) > MAX_KEYS_EVIDENCE,
            "runtime_version": self.runtime_version,
        }

    def drain(self, emit):
        """End-of-run flush: every still-armed key emits (end_of_run
        semantics, mirroring the aggregator's stop_flush). Idempotent:
        armed state is cleared on emit."""
        self._emit_due(emit, final=True)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 tests/test_correlation.py -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Commit**

```bash
git add nids/correlation.py tests/test_correlation.py
git commit -m "feat: D29 SweepCorrelator vertical core — deferred-quiet emission, cooldown episodes (Step 3)"
```

### Task 2: D29 horizontal sweep keys

**Files:**
- Modify: `nids/correlation.py`
- Test: `tests/test_correlation.py`

**Interfaces:**
- Consumes: everything from Task 1 (`SweepCorrelator`, `_SweepKey`, `_feed`).
- Produces: constants `T_H_S=60.0, K_H=50`; horizontal key space `(src_ip,)` on `SweepCorrelator`; new event kind `"sweep_horizontal"` with `dst_ip=null`, `protocol=null`, `n_distinct_ports=null`, `n_distinct_ips=<count>`, `sample_ports` = samples of the counted dimension (dst IPs for horizontal — documented in CONTRACTS §7, Task 7). Tasks 4/5 rely on both kinds flowing through the unchanged `submit(rec, emit)` signature.

- [ ] **Step 1: Add the failing horizontal tests**

Append to `tests/test_correlation.py` (before the `if __name__` block):

```python
class SweepHorizontal(unittest.TestCase):
    def test_horizontal_fires_on_many_dst_ips_only(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):       # one src -> 60 distinct dst_ips, 1 port
            c.submit(_sweep_rec(100.0 + i * 0.001, 443,
                                dst="10.1.0.%d" % (i + 1)), events.append)
        self.assertEqual(events, [])
        c.submit(_sweep_rec(110.0, 443, src="9.9.9.9"), events.append)
        self.assertEqual([e["kind"] for e in events], ["sweep_horizontal"])
        e = events[0]
        self.assertIsNone(e["dst_ip"])
        self.assertIsNone(e["protocol"])
        self.assertEqual(e["n_distinct_ips"], 60)
        self.assertIsNone(e["n_distinct_ports"])
        self.assertEqual(e["sample_ports"],
                         ["10.1.0.%d" % (i + 1) for i in range(60)])
        self.assertEqual(e["verdict_mix"],
                         {"attack": 0, "normal": 60, "uncertain": 0})

    def test_vertical_and_horizontal_independent(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):       # 60 ports, ONE dst: vertical only
            c.submit(_sweep_rec(200.0 + i * 0.001, 100 + i), events.append)
        c.submit(_sweep_rec(210.0, 80, src="9.9.9.9"), events.append)
        self.assertEqual([e["kind"] for e in events], ["sweep_vertical"])

    def test_horizontal_cooldown_episode(self):
        c = SweepCorrelator()
        events = []
        for i in range(60):
            c.submit(_sweep_rec(300.0 + i * 0.001, 443,
                                dst="10.2.0.%d" % (i + 1)), events.append)
        c.submit(_sweep_rec(306.0, 443, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        for i in range(60):       # inside T_H cooldown: silent
            c.submit(_sweep_rec(310.0 + i * 0.001, 443,
                                dst="10.3.0.%d" % (i + 1)), events.append)
        c.submit(_sweep_rec(366.0, 443, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 1)
        c.submit(_sweep_rec(367.0, 443, dst="10.3.0.1"),
                 events.append)   # after cooldown: re-arms
        c.submit(_sweep_rec(373.0, 443, src="9.9.9.9"), events.append)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]["kind"], "sweep_horizontal")
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 tests/test_correlation.py SweepHorizontal -v`
Expected: FAIL — no horizontal events (`sweep_horizontal` never appears; `events` stays empty).

- [ ] **Step 3: Wire the horizontal key into `SweepCorrelator`**

In `nids/correlation.py`, `__init__` gains the horizontal table:

```python
    def __init__(self, runtime_version="V1.9"):
        self.runtime_version = str(runtime_version)
        self._vert = {}      # (src, dst, proto) -> _SweepKey
        self._horiz = {}     # (src,) -> _SweepKey
        self._watermark = None
        self._seq = 0
```

`submit` gains the horizontal feed (same mechanics, dst_ip as the counted value):

```python
    def submit(self, rec, emit):
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        if self._watermark is None or ts > self._watermark:
            self._watermark = ts
        a = rec.get("attrs") or {}
        src = str(a.get("src_ip"))
        dst = str(a.get("dst_ip"))
        proto = canonical_token(a.get("protocol", ""))
        self._feed(self._vert, (src, dst, proto), T_V_S, K_V, ts,
                   str(a.get("dst_port")), rec,
                   {"src_ip": src, "dst_ip": dst, "protocol": proto})
        self._feed(self._horiz, (src,), T_H_S, K_H, ts, dst, rec,
                   {"src_ip": src, "dst_ip": None, "protocol": None})
        self._emit_due(emit)
```

`_emit_due` iterates both tables (cooldown uses each key's own window):

```python
    def _emit_due(self, emit, final=False):
        w = self._watermark
        if w is None:
            return
        for table, kind, window_s in (
                (self._vert, "sweep_vertical", T_V_S),
                (self._horiz, "sweep_horizontal", T_H_S)):
            for sk in table.values():
                if sk.armed_since is None:
                    continue
                if (final or w - sk.last_ts >= QUIET_S
                        or w - sk.armed_since >= window_s):
                    emit(self._record(sk, kind))
                    sk.cooldown_until = w + window_s
                    sk.reset_episode()
```

(`_record` is unchanged — it already parameterizes on `kind`.)

- [ ] **Step 4: Run all correlation tests to verify they pass**

Run: `python3 tests/test_correlation.py -v`
Expected: PASS (10 tests)

- [ ] **Step 5: Commit**

```bash
git add nids/correlation.py tests/test_correlation.py
git commit -m "feat: D29 horizontal sweep keys — distinct dst_ip per src, episode cooldown"
```

### Task 3: AlertAggregator optional enrich hook

**Files:**
- Modify: `nids/aggregation.py` (`__init__` at lines 82-97, `_close_locked` at lines 179-215)
- Test: `tests/test_correlation.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `AlertAggregator(incidents_path, gap_s=..., max_lifetime_s=..., runtime_version="V1.9", enrich=None)`. Contract: when `enrich` is not None it is called with the FINAL closed record dict BEFORE the line is written, and its returned dict (if truthy) is merged via `dict.update` — additive keys only. Default `None` keeps the record byte-identical to Step 1. Task 4's `CorrelationChannel.enrich_incident` is the intended caller.

- [ ] **Step 1: Add the failing enrich tests**

In `tests/test_correlation.py`, move the `if __name__ == "__main__":` block to the end of the file after all additions, and add after the imports:

```python
from nids.aggregation import AlertAggregator  # noqa: E402
```

Append (before the `if __name__` block):

```python
class AggregatorEnrich(unittest.TestCase):
    SCHEMA_KEYS = ["type", "incident_id", "group_key", "src_ip", "dst_ip",
                   "protocol", "signature", "first_seen", "last_seen",
                   "duration_s", "n_decisions", "n_flows_unique", "score",
                   "routes", "specialist_alarms", "dst_ports_seen",
                   "ports_truncated", "decision_keys", "keys_truncated",
                   "degraded", "close_reason", "runtime_version"]

    def _attack(self, ts, key):
        return {"type": "decision", "verdict": "attack", "ts": str(ts),
                "decision_wall_ts": 9000.0, "route": "confident_attack",
                "fused": 0.97, "degraded": False,
                "reason": "core_threshold", "key": key,
                "specialist_alarms": {},
                "attrs": {"src_ip": "10.0.0.1", "src_port": "40000",
                          "dst_ip": "10.0.0.2", "dst_port": "443",
                          "protocol": "tcp"}}

    def test_enrich_none_record_schema_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl")
            a.submit(self._attack(100.0, "A"))
            a.stop_flush()
            rec = json.loads(
                (Path(td) / "incidents.jsonl").read_text().splitlines()[0])
            self.assertEqual(sorted(rec.keys()), sorted(self.SCHEMA_KEYS))

    def test_enrich_dict_merged_additively(self):
        seen = []

        def enrich(inc):
            seen.append(inc)
            return {"correlation": {"background_suspect": False,
                                    "rule": None, "sweep_event_ids": []}}

        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl", enrich=enrich)
            a.submit(self._attack(100.0, "A"))
            a.stop_flush()
            rec = json.loads(
                (Path(td) / "incidents.jsonl").read_text().splitlines()[0])
            self.assertEqual(sorted(rec.keys()),
                             sorted(self.SCHEMA_KEYS + ["correlation"]))
            self.assertEqual(rec["correlation"],
                             {"background_suspect": False, "rule": None,
                              "sweep_event_ids": []})
            # enrich sees the FINAL record, before the line is written
            self.assertEqual(seen[0]["close_reason"], "end_of_run")
            self.assertIn("first_seen", seen[0])
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 tests/test_correlation.py AggregatorEnrich -v`
Expected: FAIL with `TypeError: __init__() got an unexpected keyword argument 'enrich'`

- [ ] **Step 3: Add the `enrich` kwarg to `AlertAggregator`**

In `nids/aggregation.py`, `__init__` becomes:

```python
    def __init__(self, incidents_path, gap_s=INACTIVITY_GAP_S,
                 max_lifetime_s=MAX_LIFETIME_S, runtime_version="V1.9",
                 enrich=None):
        self.path = Path(incidents_path)
        self.gap_s = float(gap_s)
        self.max_lifetime_s = float(max_lifetime_s)
        self.runtime_version = str(runtime_version)
        self.enrich = enrich                  # Step 3: additive incident
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.unlink(missing_ok=True)     # one run owns this file
        self._lock = threading.Lock()
        self._open = {}            # group_key -> incident state
        self._watermark = None     # max event ts seen (event-time only)
        self._seq = 0
        self._n_attack = 0
        self._n_incidents = 0      # closed count
        self._by_signature = {}
        self._stopped = False
```

In `_close_locked`, insert between the `out = {...}` literal and the `self.path.parent.mkdir(parents=True, exist_ok=True)` write block:

```python
        if self.enrich is not None:
            extra = self.enrich(out)
            if extra:
                out.update(extra)
```

Append to the module provenance header `delta:` block:

```
#           V1.9 Step 3: optional enrich callback (default None) is
#           called with the closed record BEFORE the line is written;
#           its returned dict is merged additively. Absent => the
#           record is byte-identical to Step 1 (correlation spec
#           section 5).
```

- [ ] **Step 4: Run correlation AND aggregation tests**

Run: `python3 tests/test_correlation.py AggregatorEnrich -v && python3 tests/test_aggregation.py -v`
Expected: PASS (all; Step 1 aggregation behavior unchanged)

- [ ] **Step 5: Commit**

```bash
git add nids/aggregation.py tests/test_correlation.py
git commit -m "feat: AlertAggregator optional enrich hook — additive merge, byte-identical when absent"
```

### Task 4: D30 BackgroundTagger + CorrelationChannel (correlation.jsonl)

**Files:**
- Modify: `nids/correlation.py` (append `CorrelationChannel`)
- Test: `tests/test_correlation.py`

**Interfaces:**
- Consumes: `SweepCorrelator.submit(rec, emit)` / `.drain(emit)` (Tasks 1-2); `AlertAggregator(..., enrich=...)` (Task 3).
- Produces: `class CorrelationChannel` with `__init__(self, path, runtime_version="V1.9")`, `submit(self, rec)` (every decision), `enrich_incident(self, incident) -> {"correlation": {"background_suspect": bool, "rule": str|None, "sweep_event_ids": list}}` (returns the object for EVERY incident closed while the channel is wired — uniform shape; the distilled consumer rule keys on `background_suspect != true`), `stop_flush(self) -> {"sweep_events": int, "background_tags": int, "params": {...}}` (idempotent). Writes `correlation.jsonl` records: `sweep_event` (`COR-%06d`) and `background_tag` (`TAG-%06d`, fields `type, tag_id, incident_id, group_key, rule, ts`). Task 5 wires this into `Pipeline`; Task 6 consumes the file.

- [ ] **Step 1: Add the failing tagger/channel tests**

In `tests/test_correlation.py`, extend the nids.correlation import to:

```python
from nids.correlation import (  # noqa: E402
    MAX_KEYS_EVIDENCE, MAX_PORTS_SAMPLE, CorrelationChannel,
    SweepCorrelator)
```

Append (before the `if __name__` block):

```python
def _incident(inc_id, gk, src="10.0.0.1", first=100.0, last=110.0):
    return {"incident_id": inc_id, "group_key": gk, "src_ip": src,
            "first_seen": first, "last_seen": last}


class BackgroundTagger(unittest.TestCase):
    GK = "10.0.0.1|10.0.0.2|core_threshold|tcp"

    def test_burst_repeat_fifth_incident_tags(self):
        with tempfile.TemporaryDirectory() as td:
            ch = CorrelationChannel(Path(td) / "correlation.jsonl")
            outs = [ch.enrich_incident(
                _incident("INC-%06d" % i, self.GK,
                          first=100.0 * i, last=100.0 * i))
                for i in range(1, 6)]
            self.assertFalse(outs[0]["correlation"]["background_suspect"])
            self.assertFalse(outs[3]["correlation"]["background_suspect"])
            self.assertTrue(outs[4]["correlation"]["background_suspect"])
            self.assertEqual(outs[4]["correlation"]["rule"],
                             "burst_repeat")
            tags = [json.loads(l) for l in
                    (Path(td) / "correlation.jsonl").read_text()
                    .splitlines()]
            self.assertEqual(len(tags), 1)
            self.assertEqual(tags[0]["type"], "background_tag")
            self.assertEqual(tags[0]["tag_id"], "TAG-000001")
            self.assertEqual(tags[0]["incident_id"], "INC-000005")
            self.assertEqual(tags[0]["group_key"], self.GK)
            self.assertEqual(tags[0]["rule"], "burst_repeat")
            self.assertEqual(tags[0]["ts"], 500.0)

    def test_four_incidents_in_window_no_tag(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(1, 5):
                out = ch.enrich_incident(
                    _incident("INC-%06d" % i, self.GK,
                              first=100.0 * i, last=100.0 * i))
                self.assertFalse(out["correlation"]["background_suspect"])
                self.assertIsNone(out["correlation"]["rule"])
            self.assertEqual(p.read_text(), "")

    def test_long_persistent_at_L_BG(self):
        with tempfile.TemporaryDirectory() as td:
            ch = CorrelationChannel(Path(td) / "correlation.jsonl")
            ch.enrich_incident(_incident("INC-000001", self.GK,
                                         first=0.0, last=0.0))
            out = ch.enrich_incident(_incident("INC-000002", self.GK,
                                               first=1800.0, last=1800.0))
            self.assertEqual(out["correlation"]["rule"],
                             "long_persistent")
            self.assertTrue(out["correlation"]["background_suspect"])

    def test_w4_w11_shape_never_tagged(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            o1 = ch.enrich_incident(_incident("INC-000001", self.GK,
                                              first=100.0, last=100.0))
            o2 = ch.enrich_incident(_incident("INC-000002", self.GK,
                                              first=300.0, last=300.0))
            self.assertFalse(o1["correlation"]["background_suspect"])
            self.assertFalse(o2["correlation"]["background_suspect"])
            self.assertEqual(o2["correlation"],
                             {"background_suspect": False, "rule": None,
                              "sweep_event_ids": []})
            self.assertEqual(p.read_text(), "")

    def test_sweep_event_ids_overlap_join(self):
        with tempfile.TemporaryDirectory() as td:
            ch = CorrelationChannel(Path(td) / "correlation.jsonl")
            for i in range(60):
                ch.submit(_sweep_rec(1000.0 + i * 0.001, i + 1,
                                     src="10.0.0.9"))
            ch.submit(_sweep_rec(1006.0, 80, src="9.9.9.9"))  # quiet emit
            hit = ch.enrich_incident(_incident("INC-000001", "g",
                                               src="10.0.0.9",
                                               first=999.5, last=1001.0))
            self.assertEqual(hit["correlation"]["sweep_event_ids"],
                             ["COR-000001"])
            miss = ch.enrich_incident(_incident("INC-000002", "g",
                                                src="8.8.8.8",
                                                first=999.5, last=1001.0))
            self.assertEqual(miss["correlation"]["sweep_event_ids"], [])


class ChannelStopFlush(unittest.TestCase):
    def test_stop_flush_drains_idempotent_and_freezes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(60):       # armed, never quiet before stop
                ch.submit(_sweep_rec(1000.0 + i * 0.001, i + 1))
            s1 = ch.stop_flush()
            self.assertEqual(s1["sweep_events"], 1)
            self.assertEqual(s1["background_tags"], 0)
            self.assertEqual(s1["params"]["K_V"], 50)
            self.assertEqual(s1["params"]["QUIET_s"], 5.0)
            lines = [json.loads(l) for l in p.read_text().splitlines()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["type"], "sweep_event")
            s2 = ch.stop_flush()
            self.assertEqual(s1, s2)  # idempotent
            self.assertEqual(len(p.read_text().splitlines()), 1)
            ch.submit(_sweep_rec(1100.0, 81))    # after stop: ignored
            self.assertEqual(len(p.read_text().splitlines()), 1)

    def test_record_schemas_exact(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "correlation.jsonl"
            ch = CorrelationChannel(p)
            for i in range(60):
                ch.submit(_sweep_rec(1000.0 + i * 0.001, i + 1))
            ch.submit(_sweep_rec(1006.0, 80, src="9.9.9.9"))
            lines = [json.loads(l) for l in p.read_text().splitlines()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(sorted(lines[0].keys()),
                             sorted(["type", "event_id", "kind", "src_ip",
                                     "dst_ip", "protocol", "first_ts",
                                     "last_ts", "n_distinct_ports",
                                     "n_distinct_ips", "sample_ports",
                                     "n_decisions", "verdict_mix",
                                     "decision_keys", "keys_truncated",
                                     "runtime_version"]))
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 tests/test_correlation.py BackgroundTagger ChannelStopFlush -v`
Expected: FAIL with `ImportError: cannot import name 'CorrelationChannel'`

- [ ] **Step 3: Append `CorrelationChannel` to `nids/correlation.py`**

```python
class CorrelationChannel:
    """Owns correlation.jsonl, the COR-/TAG- id sequences, and a
    threading.Lock around file appends (spec section 3). Sweep submits
    run under the channel's lock; incident closes run under the
    AGGREGATOR's lock and reach the channel only through
    enrich_incident, which takes the channel lock (lock order:
    aggregator -> channel; the channel never calls back into the
    aggregator). Event-driven and event-time: no sweeper thread,
    byte-deterministic replay."""

    def __init__(self, path, runtime_version="V1.9"):
        self.path = Path(path)
        self.runtime_version = str(runtime_version)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.unlink(missing_ok=True)      # one run owns this file
        self._lock = threading.Lock()
        self._corr = SweepCorrelator(runtime_version)
        self._tag_seq = 0
        self._n_events = 0
        self._n_tags = 0
        self._events = []          # emitted sweep events (enrich joins)
        self._bg = {}              # group_key -> {"last_seens","first_seen"}
        self._stopped = False

    def submit(self, rec):
        """Feed one decision record (EVERY decision, spec section 7)."""
        with self._lock:
            if self._stopped:
                return
            self._corr.submit(rec, self._emit_locked)

    def _emit_locked(self, event):
        self._append_locked(event)
        self._events.append(event)
        self._n_events += 1

    def _append_locked(self, obj):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as f:
            f.write(json.dumps(obj) + "\n")

    # -- D30 BackgroundTagger -----------------------------------------
    def enrich_incident(self, incident):
        """Called by AlertAggregator BEFORE the incident line is written;
        the returned dict is merged into the record (additive). Two v1
        rules per group_key; the FIRST match records the tag (spec
        section 5):
        1. burst_repeat — >= N_BG incidents of the group closed with
           last_seen inside [t - W_BG, t] (t = this close's last_seen);
        2. long_persistent — t - first_incident_first_seen >= L_BG.
        The "correlation" object is returned for EVERY incident closed
        while the channel is wired (uniform shape; background_suspect
        true iff a rule matched)."""
        with self._lock:
            sweep_ids = [e["event_id"] for e in self._events
                         if e["src_ip"] == incident["src_ip"]
                         and e["first_ts"] <= incident["last_seen"]
                         and incident["first_seen"] <= e["last_ts"]]
            st = self._bg.setdefault(incident["group_key"],
                                     {"last_seens": [],
                                      "first_seen": incident["first_seen"]})
            st["first_seen"] = min(st["first_seen"],
                                   incident["first_seen"])
            t = incident["last_seen"]
            st["last_seens"] = [x for x in st["last_seens"]
                                if x >= t - W_BG_S]
            st["last_seens"].append(t)
            rule = None
            if len(st["last_seens"]) >= N_BG:
                rule = "burst_repeat"
            elif t - st["first_seen"] >= L_BG_S:
                rule = "long_persistent"
            suspect = rule is not None
            if suspect:
                self._tag_seq += 1
                self._n_tags += 1
                self._append_locked({
                    "type": "background_tag",
                    "tag_id": "TAG-%06d" % self._tag_seq,
                    "incident_id": incident["incident_id"],
                    "group_key": incident["group_key"],
                    "rule": rule,
                    "ts": t,
                })
            return {"correlation": {"background_suspect": suspect,
                                    "rule": rule,
                                    "sweep_event_ids": sweep_ids}}

    def stop_flush(self):
        """Idempotent: drain armed sweeps (end_of_run), stop accepting,
        return the live_report summary block (spec section 6)."""
        with self._lock:
            if not self._stopped:
                self._corr.drain(self._emit_locked)
                self._stopped = True
            return {"sweep_events": self._n_events,
                    "background_tags": self._n_tags,
                    "params": {"T_V_s": T_V_S, "T_H_s": T_H_S,
                               "K_V": K_V, "K_H": K_H,
                               "N_BG": N_BG, "W_BG_s": W_BG_S,
                               "L_BG_s": L_BG_S, "QUIET_s": QUIET_S}}
```

- [ ] **Step 4: Run all correlation + aggregation tests**

Run: `python3 tests/test_correlation.py -v && python3 tests/test_aggregation.py -v`
Expected: PASS (19 correlation tests, all aggregation tests)

- [ ] **Step 5: Commit**

```bash
git add nids/correlation.py tests/test_correlation.py
git commit -m "feat: D30 BackgroundTagger + CorrelationChannel — correlation.jsonl, background_tag audit trail"
```

### Task 5: Pipeline integration (nids/runtime.py)

**Files:**
- Modify: `nids/runtime.py` (import at line 41-42, `Pipeline.__init__` at lines 243-246, `handle_flow` tail at lines 308-311, `run_common_tail` at lines 350-372)
- Test: `tests/test_correlation.py`

**Interfaces:**
- Consumes: `CorrelationChannel(path, runtime_version)` with `.submit(rec)`, `.enrich_incident(incident)`, `.stop_flush()` (Task 4); `AlertAggregator(..., enrich=...)` (Task 3).
- Produces: `Pipeline.correlation` attribute; `live_report.json` gains the additive `"correlation"` block `{"sweep_events": N, "background_tags": M, "params": {...}}` (spec §6). `handle_flow` calls `self.correlation.submit(rec)` for EVERY decision after the existing aggregator submit. Task 6 evaluates the resulting artifacts.

- [ ] **Step 1: Add the failing pipeline integration test**

Append to `tests/test_correlation.py` (before the `if __name__` block):

```python
class _StubScorer:
    """Duck-typed scorer for Pipeline integration (no frozen artifacts)."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}

    def score_row(self, x):
        fused = 0.0 if x[0] != x[0] else float(x[0])   # NaN-safe
        pred = fused >= 0.9
        return {"pcts": {}, "fused": fused, "fusion_pred": pred,
                "core_alert": pred,
                "spec_alarms": {"multimodz": fused >= 0.95},
                "route": "confident_attack" if pred else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


def _flow(ts, f1, src="10.0.0.1", dst="10.0.0.2", dport=443):
    return {"timestamp": ts, "src_ip": src, "src_port": 40000,
            "dst_ip": dst, "dst_port": dport, "protocol": "tcp", "f1": f1}


class PipelineCorrelation(unittest.TestCase):
    def test_every_decision_submitted_and_report_block(self):
        with tempfile.TemporaryDirectory() as td:
            from nids.runtime import AuditWorker, Pipeline
            p = Pipeline("replay", _StubScorer(), td)
            p.worker = AuditWorker(p.sink, td)
            p.worker.start()
            for i in range(60):     # normal sweep: verdict normal
                p.handle_flow(_flow(1000.0 + i * 0.001, 0.10,
                                    dport=10000 + i), "gc")
            p.handle_flow(_flow(1005.0, 0.95), "gc")    # attack
            p.handle_flow(_flow(1005.5, 0.95), "gc")    # attack
            p.handle_flow(_flow(1008.0, 0.10), "gc")    # quiet driver
            rep = p.run_common_tail({"packets": 0})
            self.assertEqual(rep["correlation"]["sweep_events"], 1)
            self.assertEqual(rep["correlation"]["background_tags"], 0)
            self.assertEqual(rep["correlation"]["params"]["K_V"], 50)
            lines = [json.loads(l) for l in
                     (Path(td) / "correlation.jsonl").read_text()
                     .splitlines()]
            self.assertEqual(lines[0]["type"], "sweep_event")
            # end-of-run drain: evidence spans normal + attack decisions
            self.assertEqual(lines[0]["n_distinct_ports"], 61)
            self.assertEqual(lines[0]["n_decisions"], 62)
            self.assertEqual(lines[0]["first_ts"], 1000.0)
            self.assertEqual(lines[0]["last_ts"], 1005.5)
            incs = [json.loads(l) for l in
                    (Path(td) / "incidents.jsonl").read_text()
                    .splitlines()]
            self.assertEqual(len(incs), 1)   # closed end_of_run
            # end_of_run incident closes happen BEFORE the channel drain
            # (run_common_tail order is pinned): no event ids yet.
            self.assertEqual(incs[0]["correlation"]["sweep_event_ids"], [])
            self.assertFalse(incs[0]["correlation"]["background_suspect"])
            dec = [json.loads(l) for l in
                   (Path(td) / "decisions.jsonl").read_text()
                   .splitlines()]
            self.assertEqual(len(dec), 63)   # raw log untouched
            self.assertEqual(rep["aggregation"]["incidents"], 1)
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 tests/test_correlation.py PipelineCorrelation -v`
Expected: FAIL — `AttributeError: 'Pipeline' object has no attribute 'correlation'` (first `handle_flow` call; no channel wired yet).

- [ ] **Step 3: Wire the channel into `Pipeline`**

In `nids/runtime.py`:

Import (next to the existing aggregation import):

```python
from .aggregation import AlertAggregator
from .correlation import CorrelationChannel
from .alerts import canon
```

Append to the module provenance header `delta:` block (after item 7):

```
#            (8) post-detection correlation channel layered after the
#                decision log (nids.correlation): consumes EVERY emitted
#                decision and enriches closed incidents additively;
#                never alters a verdict/route/decision line (spec
#                2026-09-19-temporal-correlation-design.md);
```

`Pipeline.__init__` (channel first — the aggregator needs its enrich callback):

```python
        self.corr = {}
        self._lock = threading.Lock()
        self.correlation = CorrelationChannel(
            self.out_dir / "correlation.jsonl",
            runtime_version=RUNTIME_VERSION)
        self.aggregator = AlertAggregator(
            self.out_dir / "incidents.jsonl",
            runtime_version=RUNTIME_VERSION,
            enrich=self.correlation.enrich_incident)
```

`handle_flow` — after the existing aggregator submit block:

```python
        # Post-detection layer (delta 7): consumes the emitted decision;
        # the raw log above is already on disk and is never altered.
        if rec["verdict"] == "attack":
            self.aggregator.submit(rec)
        # Post-detection correlation channel (Step 3, delta 8): consumes
        # EVERY decision (attack + normal + uncertain); additive only.
        self.correlation.submit(rec)
```

`run_common_tail` — stop the channel AFTER the aggregator (incident closes at `end_of_run` must still be enriched):

```python
    def run_common_tail(self, stats):
        agg = self.aggregator.stop_flush()
        correlation = self.correlation.stop_flush()
        teacher_done = time.time()
```

and in the `report` dict, directly after `"aggregation": agg,`:

```python
            "correlation": correlation,
```

- [ ] **Step 4: Run correlation, aggregation, and parity tests**

Run: `python3 tests/test_correlation.py -v && python3 tests/test_aggregation.py -v && python3 tests/test_parity_golden.py -v`
Expected: PASS (all)

- [ ] **Step 5: Commit**

```bash
git add nids/runtime.py tests/test_correlation.py
git commit -m "feat: pipeline correlation wiring — every decision submitted, additive report block"
```

### Task 6: Evaluation harness — join law, correlation metrics, regression block

**Files:**
- Modify: `nids/evaluation.py`
- Test: `tests/test_correlation.py`

**Interfaces:**
- Consumes: `correlation.jsonl` records (Task 4 schema); Step 2 metrics from `calculate_metrics` (existing); `load_windows` (existing, `id = "W<i>:<class>"`); `_r`/`_safe_div` helpers (existing).
- Produces: `event_keys_bidirectional(event) -> list[str]` (benchmark-format `"src:port-dst:port-proto"`, both orientations); `event_matches_window(event, window, tol=DEFAULT_TOL_S) -> bool`; `calculate_correlation_metrics(events, incidents, windows, matched_incident_ids, tol=DEFAULT_TOL_S) -> dict` with keys `sweep_class_windows, sweep_events, sweep_recall, sweep_event_precision, tagged_incidents, tagged_matched, tagged_unmatched, tag_precision`; `STEP2_SCALARS` (tuple of the 14 Step 2 scalar metric names); `check_regression(metrics, baselines) -> dict`; `PINNED_STEP2_BASELINES` (`{"S1": {...}, "S2": {...}, "S3": {...}}`); `evaluate_run(run_dir, scenario, tol=DEFAULT_TOL_S, baseline=None)`; `run_evaluation` marks `regression_failed` and fails `all_ok` on drift.
- The ONE join law (spec §9): event E matches window W IFF some decision key of E is a key of W (bidirectional, Step 2 key law) AND `[E.first_ts, E.last_ts] ∩ [W.start - tol, W.end + tol] != ∅`. Note: flow keys are the canonical SORTED 5-tuple + `"|ts"` (nids.runtime.flow_key via nids.alerts.canon, protocol as number: `"...|6|..."`), so both orientations must be generated; real S1 keys carry a date-string ts suffix, which `rsplit("|", 1)` strips.

- [ ] **Step 1: Add the failing harness tests**

In `tests/test_correlation.py`, add imports after the existing nids imports:

```python
from nids.evaluation import (  # noqa: E402
    STEP2_SCALARS, calculate_correlation_metrics, check_regression,
    event_matches_window, evaluate_run)
```

Append (before the `if __name__` block):

```python
_WIN_KEYS = {"1.1.1.1:5-2.2.2.2:80-6", "9.9.9.9:7-8.8.8.8:9-17"}


def _win(wid, start, end, keys=None):
    return {"id": wid, "start": start, "end": end,
            "keys": _WIN_KEYS if keys is None else keys}


def _ev(first, last, keys):
    return {"type": "sweep_event", "src_ip": "1.1.1.1",
            "first_ts": first, "last_ts": last, "decision_keys": keys}


class JoinLaw(unittest.TestCase):
    W = _win("W1:PortScan", 100.0, 100.5)

    def test_both_orientations_match(self):
        fwd = _ev(100.0, 100.2, ["1.1.1.1|5|2.2.2.2|80|6|100.1"])
        rev = _ev(100.0, 100.2, ["2.2.2.2|80|1.1.1.1|5|6|100.1"])
        self.assertTrue(event_matches_window(fwd, self.W))
        self.assertTrue(event_matches_window(rev, self.W))

    def test_tol_edges(self):
        k = ["1.1.1.1|5|2.2.2.2|80|6|100.1"]
        self.assertTrue(event_matches_window(
            _ev(99.0, 99.95, k), self.W))       # last == start - tol
        self.assertFalse(event_matches_window(
            _ev(99.0, 99.949, k), self.W))      # just outside
        self.assertTrue(event_matches_window(
            _ev(100.55, 101.0, k), self.W))     # first == end + tol
        self.assertFalse(event_matches_window(
            _ev(100.551, 101.0, k), self.W))    # just outside

    def test_key_mismatch_and_malformed_keys(self):
        self.assertFalse(event_matches_window(
            _ev(100.0, 100.2, ["1.1.1.1|5|2.2.2.2|81|6|100.1"]), self.W))
        self.assertFalse(event_matches_window(
            _ev(100.0, 100.2, ["garbage", "a|b"]), self.W))


class CorrelationMetrics(unittest.TestCase):
    def test_portscan_only_and_tagged_split(self):
        windows = [_win("W1:PortScan", 100.0, 100.5),
                   _win("W2:WebScan", 200.0, 200.5,
                        {"3.3.3.3:5-4.4.4.4:80-6"})]
        events = [_ev(100.0, 100.2, ["1.1.1.1|5|2.2.2.2|80|6|100.1"]),
                  _ev(200.0, 200.2, ["3.3.3.3|5|4.4.4.4|80|6|200.1"]),
                  _ev(300.0, 300.2, ["5.5.5.5|5|6.6.6.6|80|6|300.1"])]
        inc_hit = {"incident_id": "INC-000001", "group_key": "g",
                   "correlation": {"background_suspect": True}}
        inc_miss = {"incident_id": "INC-000002", "group_key": "h",
                    "correlation": {"background_suspect": True}}
        inc_clean = {"incident_id": "INC-000003", "group_key": "i",
                     "correlation": {"background_suspect": False}}
        m = calculate_correlation_metrics(
            events, [inc_hit, inc_miss, inc_clean], windows,
            ["INC-000001"])
        self.assertEqual(m["sweep_class_windows"], 1)   # WebScan excluded
        self.assertEqual(m["sweep_events"], 3)
        self.assertEqual(m["sweep_recall"], 1.0)
        self.assertEqual(m["sweep_event_precision"],
                         round(1 / 3, 6))   # WebScan-only hit not counted
        self.assertEqual(m["tagged_incidents"], 2)
        self.assertEqual(m["tagged_matched"], 1)
        self.assertEqual(m["tagged_unmatched"], 1)
        self.assertEqual(m["tag_precision"], 0.5)

    def test_null_rules(self):
        windows = [_win("W1:PortScan", 100.0, 100.5)]
        m = calculate_correlation_metrics([], [], windows, [])
        self.assertEqual(m["sweep_events"], 0)
        self.assertEqual(m["sweep_recall"], 0.0)
        self.assertIsNone(m["sweep_event_precision"])   # zero events
        self.assertEqual(m["tagged_incidents"], 0)
        self.assertIsNone(m["tag_precision"])           # zero tagged
        m2 = calculate_correlation_metrics([], [], [], [])
        self.assertEqual(m2["sweep_class_windows"], 0)
        self.assertIsNone(m2["sweep_recall"])           # zero sweep windows


class RegressionLaw(unittest.TestCase):
    def test_clean_when_equal(self):
        m = {k: 1.0 for k in STEP2_SCALARS}
        self.assertEqual(check_regression(m, m), {})

    def test_drift_reports_pinned_and_got(self):
        base = {k: 1.0 for k in STEP2_SCALARS}
        got = dict(base)
        got["recall_decisions"] = 0.9
        self.assertEqual(check_regression(got, base),
                         {"recall_decisions": {"pinned": 1.0,
                                               "got": 0.9}})

    def test_absent_metric_fails_loudly(self):
        base = {k: 1.0 for k in STEP2_SCALARS}
        self.assertEqual(check_regression({}, base),
                         {k: {"pinned": 1.0, "got": "<absent>"}
                          for k in STEP2_SCALARS})


class EvaluateRunSections(unittest.TestCase):
    SC = {"scenario": "T",
          "shifted_windows": [{"start": 100.0, "end": 100.5,
                               "keys": ["1.1.1.1:5-2.2.2.2:80-6"]}]}

    def _run_dir(self, td, correlation_line=None):
        rd = Path(td)
        (rd / "decisions.jsonl").write_text("")
        (rd / "incidents.jsonl").write_text("")
        (rd / "live_report.json").write_text("{}")
        if correlation_line is not None:
            (rd / "correlation.jsonl").write_text(
                json.dumps(correlation_line) + "\n")
        return rd

    def test_missing_correlation_jsonl_null_section(self):
        with tempfile.TemporaryDirectory() as td:
            rep = evaluate_run(self._run_dir(td), self.SC)
            self.assertIsNone(rep["correlation"])
            self.assertTrue(any("correlation.jsonl absent" in n
                                for n in rep["notes"]))
            self.assertNotIn("regression_drift", rep)

    def test_correlation_section_present(self):
        event = {"type": "sweep_event", "event_id": "COR-000001",
                 "kind": "sweep_vertical", "src_ip": "1.1.1.1",
                 "dst_ip": "2.2.2.2", "protocol": "6",
                 "first_ts": 100.0, "last_ts": 100.2,
                 "n_distinct_ports": 50, "n_distinct_ips": None,
                 "sample_ports": [], "n_decisions": 50,
                 "verdict_mix": {"attack": 0, "normal": 50,
                                 "uncertain": 0},
                 "decision_keys": ["1.1.1.1|5|2.2.2.2|80|6|100.1"],
                 "keys_truncated": False, "runtime_version": "V1.9"}
        with tempfile.TemporaryDirectory() as td:
            rep = evaluate_run(self._run_dir(td, event), self.SC)
            c = rep["correlation"]
            self.assertEqual(c["sweep_events"], 1)
            self.assertEqual(c["sweep_class_windows"], 1)
            self.assertEqual(c["sweep_recall"], 1.0)
            self.assertEqual(c["sweep_event_precision"], 1.0)
            self.assertEqual(c["tagged_incidents"], 0)
            self.assertIsNone(c["tag_precision"])

    def test_regression_block_via_baseline(self):
        full = {"windows_total": 1, "incidents_total": 0,
                "attack_verdict_decisions_total": 0,
                "recall_decisions": None, "recall_incidents": None,
                "recall_preservation": None, "incident_precision": None,
                "incident_f1": None, "reduction_ratio": None,
                "false_aggregation_count": 0,
                "false_aggregation_rate": 0.0,
                "unmatched_incidents_count": 0, "matched_incidents": 0,
                "avg_time_to_first_alert_s": None}
        with tempfile.TemporaryDirectory() as td:
            rd = self._run_dir(td)
            rep = evaluate_run(rd, self.SC, baseline=full)
            self.assertEqual(rep["regression_drift"], {})
            rep2 = evaluate_run(rd, self.SC,
                                baseline=dict(full, windows_total=999))
            self.assertEqual(rep2["regression_drift"],
                             {"windows_total": {"pinned": 999, "got": 1}})
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 tests/test_correlation.py JoinLaw CorrelationMetrics RegressionLaw EvaluateRunSections -v`
Expected: FAIL with `ImportError: cannot import name 'STEP2_SCALARS'`

- [ ] **Step 3: Extend `nids/evaluation.py`**

Add after `is_decision_in_window` (around line 78):

```python
def event_keys_bidirectional(event):
    """Both orientations of every event decision_key in the benchmark
    window-key format 'src:port-dst:port-proto' (Step 2 key law). Flow
    keys are the canonical SORTED 5-tuple + '|ts' (nids.runtime.flow_key
    via nids.alerts.canon, protocol as number), so the pair order is
    already normalized: emit the key as-is and reversed."""
    out = []
    for k in event.get("decision_keys") or []:
        p = str(k).rsplit("|", 1)[0].split("|")
        if len(p) != 5:
            continue
        out.append("{}:{}-{}:{}-{}".format(p[0], p[1], p[2], p[3], p[4]))
        out.append("{}:{}-{}:{}-{}".format(p[2], p[3], p[0], p[1], p[4]))
    return out


def event_matches_window(event, window, tol=DEFAULT_TOL_S):
    """The ONE event<->window join law (correlation spec section 9):
    some decision key of the event is a key of the window (bidirectional,
    Step 2 law) AND the event span [first_ts, last_ts] overlaps
    [start - tol, end + tol]."""
    if event.get("first_ts") is None or event.get("last_ts") is None:
        return False
    if not (window["end"] + tol >= event["first_ts"]
            and event["last_ts"] >= window["start"] - tol):
        return False
    wkeys = window["keys"]
    return any(k in wkeys for k in event_keys_bidirectional(event))
```

Add after `calculate_metrics` (around line 193):

```python
def calculate_correlation_metrics(events, incidents, windows,
                                  matched_incident_ids,
                                  tol=DEFAULT_TOL_S):
    """Correlation section metrics (correlation spec section 9),
    additive to the Step 2 schema. Sweep-class windows are PortScan
    only — WebScan is deliberately excluded (single-port rate scan
    already covered at decision level; counting it would demand a
    volumetric detector this channel refuses to be)."""
    sweep = [e for e in events if e.get("type") == "sweep_event"]
    sweep_windows = [w for w in windows
                     if w["id"].split(":", 1)[-1] == "PortScan"]
    class_hits = [e for e in sweep
                  if any(event_matches_window(e, w, tol)
                         for w in sweep_windows)]
    recall_hits = sum(1 for w in sweep_windows
                      if any(event_matches_window(e, w, tol)
                             for e in sweep))
    tagged = [i for i in incidents
              if (i.get("correlation") or {}).get("background_suspect")]
    mid = set(matched_incident_ids)
    tagged_matched = sum(1 for i in tagged if i["incident_id"] in mid)
    return {
        "sweep_class_windows": len(sweep_windows),
        "sweep_events": len(sweep),
        "sweep_recall": _r(_safe_div(recall_hits, len(sweep_windows))),
        "sweep_event_precision": _r(_safe_div(len(class_hits),
                                              len(sweep))),
        "tagged_incidents": len(tagged),
        "tagged_matched": tagged_matched,
        "tagged_unmatched": len(tagged) - tagged_matched,
        "tag_precision": _r(_safe_div(len(tagged) - tagged_matched,
                                      len(tagged))),
    }


# Step 2 scalar metric names; every one must stay present and equal its
# pinned Step 2 value on the sha-pinned fixtures (zero-regression law).
STEP2_SCALARS = (
    "windows_total", "incidents_total", "attack_verdict_decisions_total",
    "recall_decisions", "recall_incidents", "recall_preservation",
    "incident_precision", "incident_f1", "reduction_ratio",
    "false_aggregation_count", "false_aggregation_rate",
    "unmatched_incidents_count", "matched_incidents",
    "avg_time_to_first_alert_s",
)


def check_regression(metrics, baselines):
    """Every Step 2 scalar must be present and equal its pinned Step 2
    value (correlation spec section 9 regression law). Returns the drift
    dict — empty is clean; any entry fails the run loudly."""
    drift = {}
    for k in STEP2_SCALARS:
        got = metrics.get(k, "<absent>")
        if got != baselines.get(k):
            drift[k] = {"pinned": baselines.get(k), "got": got}
    return drift


# Step 2 scalar baselines, read from out/eval/evaluation_report.json
# (Step 2 run on the sha-pinned fixtures, recorded 2026-09-19). Drift
# aborts the scenario loudly; never re-pinned silently (parity-gate
# philosophy, same as PINNED_FIXTURES above).
PINNED_STEP2_BASELINES = {
    "S1": {
        "windows_total": 12,
        "incidents_total": 6637,
        "attack_verdict_decisions_total": 13887,
        "recall_decisions": 0.75,
        "recall_incidents": 0.75,
        "recall_preservation": 1.0,
        "incident_precision": 0.002109,
        "incident_f1": 0.004207,
        "reduction_ratio": 0.522071,
        "false_aggregation_count": 0,
        "false_aggregation_rate": 0.0,
        "unmatched_incidents_count": 6623,
        "matched_incidents": 14,
        "avg_time_to_first_alert_s": 1.006663,
    },
    "S2": {
        "windows_total": 4,
        "incidents_total": 50,
        "attack_verdict_decisions_total": 261,
        "recall_decisions": 1.0,
        "recall_incidents": 1.0,
        "recall_preservation": 1.0,
        "incident_precision": 0.08,
        "incident_f1": 0.148148,
        "reduction_ratio": 0.808429,
        "false_aggregation_count": 0,
        "false_aggregation_rate": 0.0,
        "unmatched_incidents_count": 46,
        "matched_incidents": 4,
        "avg_time_to_first_alert_s": 1.927571,
    },
    "S3": {
        "windows_total": 1,
        "incidents_total": 46,
        "attack_verdict_decisions_total": 57,
        "recall_decisions": 1.0,
        "recall_incidents": 1.0,
        "recall_preservation": 1.0,
        "incident_precision": 0.021739,
        "incident_f1": 0.042553,
        "reduction_ratio": 0.192982,
        "false_aggregation_count": 0,
        "false_aggregation_rate": 0.0,
        "unmatched_incidents_count": 45,
        "matched_incidents": 1,
        "avg_time_to_first_alert_s": 4.719538,
    },
}
```

Replace `evaluate_run` (lines 247-273) with:

```python
def evaluate_run(run_dir, scenario, tol=DEFAULT_TOL_S, baseline=None):
    """Score one finished replay run (decisions.jsonl + incidents.jsonl
    + correlation.jsonl + live_report.json) against the scenario's
    machine key-truth. A missing correlation.jsonl (pre-Step-3 run) is
    a null section + note, never a crash."""
    run_dir = Path(run_dir)
    decisions = _read_jsonl(run_dir / "decisions.jsonl")
    incidents = _read_jsonl(run_dir / "incidents.jsonl")
    events = _read_jsonl(run_dir / "correlation.jsonl")
    live = {}
    lp = run_dir / "live_report.json"
    if lp.is_file():
        live = json.loads(lp.read_text())
    windows = load_windows(scenario)
    metrics = calculate_metrics(decisions, incidents, windows, tol,
                                run_report=live)
    corr = calculate_correlation_metrics(events, incidents, windows,
                                         metrics["matched_incidents"],
                                         tol)
    teacher = live.get("teacher") or {}
    report = {
        "scenario": scenario.get("scenario"),
        "fixtures_verified": True,
        "run": {
            "flows": live.get("flows"),
            "route_counts": live.get("route_counts"),
            "degraded_teacher": bool(teacher.get("degraded", True)),
            "aggregation_run_report": live.get("aggregation"),
        },
    }
    report.update(metrics)
    if (run_dir / "correlation.jsonl").is_file():
        report["correlation"] = corr
    else:
        report["correlation"] = None
        report["notes"] = list(EVALUATION_NOTES) + [
            "correlation.jsonl absent — pre-Step-3 run; correlation "
            "section is null (backward compatible)"]
        return report
    report["notes"] = list(EVALUATION_NOTES)
    if baseline is not None:
        report["regression_drift"] = check_regression(report, baseline)
    return report
```

In `run_evaluation`, replace the `rep = evaluate_run(...)` / write block with:

```python
        rep = evaluate_run(run_dir, scenario, tol,
                           baseline=PINNED_STEP2_BASELINES.get(name))
        if rep.get("regression_drift"):
            rep["regression_failed"] = True
            all_ok = False
        (out_dir / name / "evaluation.json").write_text(
            json.dumps(rep, indent=2) + "\n")
```

Append to the module provenance header `delta:` block:

```
#           V1.9 Step 3: additive correlation section — the one
#           event<->window join law (decision keys, bidirectional),
#           sweep/tag metrics, pinned Step 2 regression baselines
#           (drift fails the run loudly). Missing correlation.jsonl =>
#           null section + note (backward compatible).
#           Spec: docs/superpowers/specs/2026-09-19-temporal-correlation-design.md
```

- [ ] **Step 4: Run all correlation + evaluation tests**

Run: `python3 tests/test_correlation.py -v && python3 tests/test_evaluation.py -v`
Expected: PASS (30 correlation tests, all evaluation tests)

- [ ] **Step 5: Commit**

```bash
git add nids/evaluation.py tests/test_correlation.py
git commit -m "feat: evaluation correlation section — join law, sweep/tag metrics, pinned Step 2 regression"
```

### Task 7: Margin-guard record, contracts §7, README, manifest, full gates

**Files:**
- Modify: `PRODUCT_CONTRACTS.md` (append §7)
- Modify: `README.md` (Layout bullet + Known-limitations paragraph)
- Modify: `PRODUCT_MANIFEST.json` (add `correlation.py` entry; refresh SHAs)
- Verify: all gates (existing tests + `python3 -m nids.cli verify`) + first measured S1-S3 run with the channel wired

**Interfaces:**
- Consumes: everything from Tasks 1-6.
- Produces: `PRODUCT_CONTRACTS.md` "§7 Correlation Channel Schema (v1)"; refreshed manifest; the acceptance evidence run (spec §10 items 1-4, 6; item 5 is the owner-run live demo, NOT a gate).

- [ ] **Step 1: Re-run the margin-validation guard (spec §8)**

Locate the D27 fixture root if needed, then run the measurement against the existing S1 run decisions. The scenario file lives at the known benchmark root; if missing, locate it with `find / -name scenario.json -path "*S1*" 2>/dev/null`:

```bash
python3 - <<'EOF'
import json, sys
from collections import defaultdict, deque
sys.path.insert(0, ".")
from nids.aggregation import parse_ts
from nids.evaluation import load_windows
sc = json.load(open('/home/ahmed/Documents/myProject/MazeGame/test 10/v19-injection-benchmark/out/scenarios/S1/scenario.json'))
wins = load_windows(sc)
stamps = defaultdict(list)
for line in open("out/eval/S1/run/decisions.jsonl"):
    d = json.loads(line)
    ts = parse_ts(d.get("ts"))
    if ts is None:
        continue
    if any(w["start"] - 60.0 <= ts <= w["end"] + 60.0 for w in wins):
        continue          # attack bursts (+ T_V scan bleed) excluded
    a = d.get("attrs") or {}
    p = str(a.get("dst_port"))
    if p in ("", "None"):
        continue
    stamps[(str(a.get("src_ip")), str(a.get("dst_ip")))].append((ts, p))
best = 0
for items in stamps.values():
    items.sort()
    dq, counts = deque(), {}
    for ts, p in items:
        dq.append((ts, p)); counts[p] = counts.get(p, 0) + 1
        while dq and dq[0][0] < ts - 60.0:
            _, q = dq.popleft()
            counts[q] -= 1
            if not counts[q]:
                del counts[q]
        best = max(best, len(counts))
print("substrate max distinct dst ports / (src,dst) / 60s:", best)
assert best < 50, "MARGIN GUARD TRIPPED - owner amendment required (STOP)"
EOF
```

Expected output: `substrate max distinct dst ports / (src,dst) / 60s: 6` (measured 2026-09-19 during planning; deterministic on the sha-pinned fixtures). If it prints ≥ 50: **STOP** — owner amendment required, a silent retune is a defect.

- [ ] **Step 2: Append "§7 Correlation Channel Schema (v1)" to `PRODUCT_CONTRACTS.md`**

Add at the end of the file:

```markdown
## 7. Correlation Channel Schema (v1)

Post-detection temporal/event correlation (Step 3). Additive only: no
verdict is created, altered, or suppressed; `decisions.jsonl` and
`incidents.jsonl` remain complete evidence streams. Spec:
`docs/superpowers/specs/2026-09-19-temporal-correlation-design.md`
(decision numbers D29 SweepCorrelator, D30 BackgroundTagger).

- `correlation.jsonl` — one JSON line per record, exactly two types:

  `sweep_event` (D29, one per emitted sweep episode): `type`,
  `event_id` (`COR-%06d`), `kind` (`sweep_vertical|sweep_horizontal`),
  `src_ip`, `dst_ip` (`null` for horizontal), `protocol` (`null` for
  horizontal), `first_ts`, `last_ts` (event-time epoch floats),
  `n_distinct_ports` / `n_distinct_ips` (distinct values in the key's
  sliding window at emission; the non-counted dimension is `null`),
  `sample_ports` (≤ 64 first-seen samples of the counted dimension:
  dst ports for vertical, dst IPs for horizontal), `n_decisions`,
  `verdict_mix` (`{attack, normal, uncertain}` over contributing
  decisions; a decision counts as `uncertain` iff `route ==
  "uncertain"`), `decision_keys` (≤ 256), `keys_truncated`,
  `runtime_version`.

  `background_tag` (D30, audit trail of each demotion): `type`,
  `tag_id` (`TAG-%06d`), `incident_id`, `group_key`, `rule`
  (`burst_repeat|long_persistent`), `ts` (event-time epoch float).

- `incidents.jsonl` gains exactly one additive key when the channel is
  wired: `"correlation": {"background_suspect": bool, "rule":
  <rule|null>, "sweep_event_ids": [...]}` — present on EVERY incident
  closed while the channel is wired (`background_suspect` true iff a
  rule matched). Without the channel (`enrich=None`) the record is
  byte-identical to §5. Nothing is ever deleted from `incidents.jsonl`.

- Distilled consumer rule (SOC view): `correlation.jsonl` ∪ {incidents
  with `background_suspect != true`}. Suppression is non-promotion;
  `background_tag` records are the audit trail of what was demoted.

- Parameters (spec §8, pinned; changing ANY requires an owner-approved
  spec amendment): `T_V = T_H = 60 s`, `K_V = K_H = 50`, `N_BG = 5`,
  `W_BG = 600 s`, `L_BG = 1800 s`, `QUIET_S = 5 s`.
  Margin guard, measured 2026-09-19 on the existing S1 run decisions
  (substrate = decisions outside ±60 s of any ground-truth window; raw
  loopback max 200 IS the PortScan attack): substrate max distinct dst
  ports per (src, dst) in any 60 s = **6** ≪ `K_V = 50`. Reaching
  `K_V` is a STOP — owner amendment required, never a silent retune.
```

- [ ] **Step 3: Update `README.md`**

In `## Layout`, directly after the `nids/evaluation.py` bullet, add:

```markdown
- `nids/correlation.py` — post-detection correlation channel
  (`correlation.jsonl` + additive incident `correlation` object; schema
  in PRODUCT_CONTRACTS §7); detector verdicts untouched (spec:
  `docs/superpowers/specs/2026-09-19-temporal-correlation-design.md`).
```

In `## Known limitations`, replace the sentence fragment:

```markdown
bare closed-port scan probes
(2-packet SYN/RST flows) flipped to 6894/6896 scored `normal` — the
per-flow D28 detector does not see raw port-sweep behavior; deep service
probes and request floods remained detected (92–99%).
```

with:

```markdown
bare closed-port scan probes
(2-packet SYN/RST flows) flipped to 6894/6896 scored `normal` — the
per-flow D28 detector does not see raw port-sweep behavior; the
post-detection correlation channel (`nids/correlation.py`, schema in
PRODUCT_CONTRACTS §7) recovers this volume additively — detector
verdicts remain untouched; deep service probes and request floods
remained detected (92–99%).
```

- [ ] **Step 4: Register the module in `PRODUCT_MANIFEST.json` and refresh**

`refresh-manifest` refreshes EXISTING entries only (never creates), so add the entry first, then refresh the byte-changed files:

```bash
python3 - <<'EOF'
import hashlib, json
p = "PRODUCT_MANIFEST.json"
m = json.load(open(p))
key = "product/v1.9/nids/correlation.py"
if key not in m["runtime_sources"]["files"]:
    sha = hashlib.sha256(open("nids/correlation.py", "rb").read()).hexdigest()
    m["runtime_sources"]["files"][key] = {
        "sha256": sha, "state": "extracted",
        "provenance": "header in file (PRODUCT_CONTRACTS.md \u00a74)"}
    open(p, "w").write(json.dumps(m, indent=2) + "\n")
    print("added", key)
EOF
python3 -m nids.cli refresh-manifest
python3 -m nids.cli verify
```

Expected: `added product/v1.9/nids/correlation.py`; refresh prints 3 updated (runtime.py, aggregation.py, evaluation.py), 0 errors; verify prints `INTEGRITY: PASS`.

- [ ] **Step 5: Run the full gate suite**

```bash
python3 tests/test_aggregation.py -v
python3 tests/test_correlation.py -v
python3 tests/test_evaluation.py -v
python3 tests/test_refresh_manifest.py -v
python3 tests/test_parity_golden.py -v
python3 tests/test_release_gates.py -v
python3 -m nids.cli verify
```

Expected: all PASS; verify `INTEGRITY: PASS` (15/15 checks).

- [ ] **Step 6: First measured run with the channel wired (acceptance §10.1-§10.4)**

```bash
python3 -m nids.cli evaluate --fixtures "/home/ahmed/Documents/myProject/MazeGame/test 10/v19-injection-benchmark/out"
python3 - <<'EOF'
import json
r = json.load(open("out/eval/evaluation_report.json"))
for s, rep in r["scenarios"].items():
    c = rep["correlation"]
    print(s, "regression_drift:", rep.get("regression_drift"))
    print(" ", json.dumps({k: c[k] for k in
          ("sweep_events", "sweep_recall", "sweep_event_precision",
           "tagged_incidents", "tagged_matched", "tagged_unmatched")}))
EOF
```

Expected (acceptance §10; each value is a measurement of THIS pinned configuration, authorizing nothing):

- Every scenario: `regression_drift: None` (absent/empty) — zero Step 2 regression.
- S1: `sweep_recall = 1.0` (both PortScan windows W1/W7 recovered), `sweep_event_precision = 1.0`, `tagged_matched = 0`, `tagged_incidents >= 1`.
- S2/S3: `sweep_events = 0`, `tagged_matched = 0`, `tagged_incidents >= 1`.

If S2/S3 produce sweep events or any scenario shows regression drift: treat as a defect against the pinned spec — do NOT retune constants; investigate and, if the pinned parameters are genuinely at fault, STOP for an owner amendment.

- [ ] **Step 7: Commit**

```bash
git add PRODUCT_CONTRACTS.md README.md PRODUCT_MANIFEST.json
git commit -m "docs: correlation channel contract §7 + README + manifest refresh (Step 3)"
```

---

## Post-implementation (not a gate)

Spec §10.5: the live docker-bridge demonstration (≥ 1 sweep event during the measured nmap phase) is a documented evidence session run by the owner against `out/live_runs/`; it is explicitly NOT an acceptance gate and requires the live capture environment. Record the artifact path in the run notes when performed.

## Self-review notes (planning-time checks already done)

- Spec coverage: §4 → Task 1/2; §5 → Tasks 3/4; §6 → Tasks 4/5; §7 → Task 5; §8 → Tasks 1 (constants) + 7 (guard); §9 → Task 6; §10 → Task 7 Step 5-6; §11 items 1-10 → correlation tests (1-5 Tasks 1/2, 6 Task 4, 7 Tasks 3/5, 8 Task 4, 9 Task 5, 10 Task 6); §12 → Task 7; §13 constraints are honored (no W10 claims, loopback join via decision keys only, tags are not verdicts).
- `n_distinct_ports` semantics pinned to window truth at emission (matches the §6 example: 202 decisions / 200 distinct); `sample_ports` on horizontal events carries the counted dst-IP samples (documented in CONTRACTS §7).
- The 256-key cap cannot truncate S1 events (measured max 202 decision keys, spec §9).
