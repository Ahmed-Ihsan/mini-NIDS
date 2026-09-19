# Alert Aggregation Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sessionize attack decisions into SOC-usable incidents via an in-process, event-time Alert Aggregator, without touching the frozen D28 detector.

**Architecture:** New stdlib-only module `nids/aggregation.py` exporting `AlertAggregator` (plain object, O(1) per submit). `Pipeline` feeds it attack decisions after the raw decision log write; `run_common_tail` flushes open incidents and records the aggregation summary in the report. Incidents go to `incidents.jsonl`; raw `decisions.jsonl` is never altered.

**Tech Stack:** Python 3 stdlib only (json, math, threading, datetime, pathlib) for the module; stdlib `unittest` for tests. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-09-19-alert-aggregation-design.md`

**Spec amendment (simplification, flagged to owner):** the spec's §7 sweeper **thread** is dropped as a dead mechanism. In event-time sessionization, a gap close requires `watermark - last_seen >= gap`, and the watermark only ever advances when a decision is submitted — so the polling thread can never close anything that submit-time sweeping doesn't already close. All closes happen (a) opportunistically inside `submit()` (event-driven, deterministic in replay) and (b) in `stop_flush()` (`close_reason="end_of_run"`). Wall-clock is never consulted at all. The §7 *semantics* (event-time close rule, `end_of_run` at flush) are implemented exactly as specced.

## Global Constraints

- **Frozen and untouched:** D28 scorer, model weights, fusion, thresholds, feature contract, training path, feedback/update path (spec §2). No edit to `nids/scoring.py`, `nids/fusion.py`, `nids/features.py`, `models/*`.
- **No external infrastructure** (no Redis/Kafka/DB). `nids/aggregation.py` imports stdlib only.
- **Event-time only:** all window math on decision `ts` (epoch seconds); wall-clock is never a source of truth (spec §6–§7).
- **Constants (exact):** `INACTIVITY_GAP_S = 60.0`, `MAX_LIFETIME_S = 900.0`, evidence caps `MAX_PORTS_EVIDENCE = 64`, `MAX_KEYS_EVIDENCE = 256`.
- **Group key:** `(src_ip, dst_ip, canonical(reason), canonical(protocol))`; canonical = `str(v).strip().lower()`. Score/route/specialists/ports are NEVER in the identity (spec §4).
- **Input scope:** only `verdict == "attack"` decisions (spec §5); the aggregator also enforces this itself.
- **Flow identity (pinned):** the decision record's `key` field (canonical 5-tuple + start ts from `nids.runtime.flow_key`). `n_flows_unique` counts distinct `key` values over the FULL stream, not truncated lists (spec §8).
- **Incident record:** exact field set/order from spec §8; no semantic-enrichment fields (`severity`, `confidence`, `attack_type`, `correlation_score` are forbidden in v1).
- **Raw evidence is never deleted or filtered:** `decisions.jsonl` is written exactly as before; aggregation is a strictly additive layer.
- **Provenance header** required on the new module per `PRODUCT_CONTRACTS.md` §4.
- **NOT a git repo:** this tree has no VCS. Do NOT run `git init`, do NOT commit. "Commit" steps from the general workflow are replaced by "run the full test file".
- **Test runner:** `python3 tests/test_aggregation.py -v` from the product root (`v1.9/`). Stdlib unittest (the repo's existing gates are plain scripts; `requirements-tests.txt` pins pandas for gates only).
- `PRODUCT_MANIFEST.json` refresh is the LAST code-affecting step: P1 verifies every declared file's sha256, so any later `nids/*.py` edit invalidates it.

---

### Task 1: `AlertAggregator` core — identity, windows, lifecycle (TDD)

**Files:**
- Create: `nids/aggregation.py`
- Create: `tests/test_aggregation.py`

**Interfaces:**
- Consumes: nothing from `nids` (stdlib only; avoids import cycles — `runtime.py` will import this module in Task 3).
- Produces (used by Tasks 2–3):
  - `INACTIVITY_GAP_S`, `MAX_LIFETIME_S`, `MAX_PORTS_EVIDENCE`, `MAX_KEYS_EVIDENCE` (float/int constants)
  - `canonical_token(v) -> str`
  - `parse_ts(ts, fallback=None) -> float | None`
  - `group_key_for(rec: dict) -> str`
  - `_p95(sorted_vals: list[float]) -> float | None`
  - `AlertAggregator(incidents_path, gap_s=INACTIVITY_GAP_S, max_lifetime_s=MAX_LIFETIME_S, runtime_version="V1.9")`
    - `submit(rec: dict) -> None` (ignores non-attack verdicts; ignores after stop)
    - `sweep() -> None` (event-time sweep of quiet incidents; public for tests)
    - `stop_flush() -> dict` (closes all open incidents `end_of_run`; idempotent; returns summary)
    - `summary() -> dict` (keys: `raw_attack_decisions`, `incidents`, `reduction_ratio`, `open_at_end`, `gap_s`, `max_lifetime_s`, `by_signature`)

- [ ] **Step 1: Write the failing tests (core behavior)**

Create `tests/test_aggregation.py` with exactly this content:

```python
#!/usr/bin/env python3
"""V1.9 aggregation tests — AlertAggregator unit + Pipeline integration.

Run:  python3 tests/test_aggregation.py -v   (stdlib unittest; no new deps)
The aggregator is EVENT-TIME: no test sleeps for window logic. Wall-clock
is never a source of truth (spec 2026-09-19 §6–§7).
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.aggregation import (AlertAggregator,  # noqa: E402
                              canonical_token, group_key_for, parse_ts,
                              _p95)


def _rec(ts, src="10.0.0.1", dst="10.0.0.2", dport="443", proto="tcp",
         reason="core_threshold", fused=0.97, key=None,
         route="confident_attack", specs=None, degraded=False,
         verdict="attack"):
    return {
        "type": "decision", "verdict": verdict,
        "ts": str(ts), "decision_wall_ts": 9000.0,
        "route": route, "fused": fused, "degraded": degraded,
        "reason": reason, "key": key if key is not None else f"k{ts}",
        "specialist_alarms": specs or {},
        "attrs": {"src_ip": src, "src_port": "40000", "dst_ip": dst,
                  "dst_port": dport, "protocol": proto},
    }


def _agg(td, **kw):
    kw.setdefault("gap_s", 60.0)
    kw.setdefault("max_lifetime_s", 900.0)
    a = AlertAggregator(Path(td) / "incidents.jsonl", **kw)
    return a


def _incidents(td):
    p = Path(td) / "incidents.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


class GroupKey(unittest.TestCase):
    def test_canonicalization_merges_case_and_space_variants(self):
        a = {"attrs": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
             "reason": "Core_Threshold ", "protocol": "TCP"}
        b = {"attrs": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
             "reason": "core_threshold", "protocol": "tcp"}
        self.assertEqual(group_key_for(a), group_key_for(b))

    def test_reason_change_splits_identity(self):
        a = {"attrs": {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2"},
             "reason": "core_threshold", "protocol": "tcp"}
        b = dict(a, reason="specialist_multimodz")
        self.assertNotEqual(group_key_for(a), group_key_for(b))

    def test_score_and_route_never_in_identity(self):
        self.assertEqual(canonical_token("  TCP "), "tcp")
        r = _rec(1.0, fused=0.55, route="confident_normal")
        self.assertNotIn(str(r["fused"]), group_key_for(r))
        self.assertNotIn(r["route"], group_key_for(r))


class ParseTs(unittest.TestCase):
    def test_float_string(self):
        self.assertEqual(parse_ts("1700000000.5"), 1700000000.5)

    def test_iso_fallback(self):
        self.assertIsInstance(parse_ts("2026-09-19T00:00:00+00:00"), float)

    def test_garbage_returns_fallback(self):
        self.assertIsNone(parse_ts("not-a-ts"))
        self.assertEqual(parse_ts("not-a-ts", 7.0), 7.0)
        self.assertIsNone(parse_ts(None))


class Lifecycle(unittest.TestCase):
    def test_attack_only(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, verdict="normal"))
            a.submit(_rec(101.0, verdict="normal"))
            s = a.stop_flush()
            self.assertEqual(s["raw_attack_decisions"], 0)
            self.assertEqual(s["incidents"], 0)
            self.assertEqual(_incidents(td), [])

    def test_gap_close_then_reopen_new_episode(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0)
            a.submit(_rec(100.0, key="A"))
            a.submit(_rec(130.0, key="B"))
            s = a.summary()
            self.assertEqual(s["incidents"], 0)          # still open
            a.submit(_rec(191.0, key="C"))               # 191-130 >= 60
            incs = _incidents(td)
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["close_reason"], "inactivity")
            self.assertEqual(incs[0]["n_decisions"], 2)
            self.assertEqual(incs[0]["incident_id"], "INC-000001")
            a.submit(_rec(200.0, key="C"))               # same episode
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 2)
            incs = _incidents(td)
            self.assertEqual([i["close_reason"] for i in incs],
                             ["inactivity", "end_of_run"])
            self.assertEqual(incs[1]["incident_id"], "INC-000002")
            self.assertEqual(incs[1]["n_decisions"], 2)

    def test_max_lifetime_cap_closes_and_reopens(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0, max_lifetime_s=900.0)
            a.submit(_rec(1000.0, key="A"))
            a.submit(_rec(1500.0, key="B"))
            a.submit(_rec(1900.0, key="C"))   # 1900-1000 >= 900
            a.submit(_rec(1950.0, key="D"))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 2)
            incs = _incidents(td)
            self.assertEqual(incs[0]["close_reason"], "max_lifetime")
            self.assertEqual(incs[0]["n_decisions"], 2)
            self.assertEqual(incs[1]["close_reason"], "end_of_run")
            self.assertEqual(incs[1]["n_decisions"], 2)

    def test_sweep_closes_quiet_group_via_watermark(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0)
            a.submit(_rec(100.0, src="9.9.9.9", key="quiet-1"))
            a.submit(_rec(150.0, src="9.9.9.9", key="quiet-2"))
            # busy group keeps watermark advancing
            for t in (170.0, 180.0):
                a.submit(_rec(t, src="8.8.8.8", key=f"busy{t}"))
            s = a.summary()
            self.assertEqual(s["incidents"], 1)      # quiet group closed
            self.assertEqual(s["open_at_end"], 1)
            a.stop_flush()

    def test_replay_event_time_determinism(self):
        # Two clusters hours apart MUST be two incidents even though a
        # replay compresses wall-clock to seconds (spec §6).
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td, gap_s=60.0)
            for t in (1000.0, 1010.0):
                a.submit(_rec(t, key=f"x{t}"))
            for t in (50000.0, 50010.0):
                a.submit(_rec(t, key=f"y{t}"))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 2)
            incs = _incidents(td)
            self.assertEqual(incs[0]["close_reason"], "inactivity")
            self.assertEqual(incs[1]["close_reason"], "end_of_run")


if __name__ == "__main__":
    unittest.main(verbosity=2)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 tests/test_aggregation.py -v` (workdir: product root)
Expected: FAIL/ERROR with `ModuleNotFoundError: No module named 'nids.aggregation'`

- [ ] **Step 3: Write the module**

Create `nids/aggregation.py` with exactly this content:

```python
"""V1.9 aggregation — post-detection Alert Aggregator (incident layer).

Provenance
# origin:   new — V1.9 post-detection layer (no research equivalent)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. Sessionizes emitted attack decisions
#           (verdict == "attack") into incidents on EVENT TIME. The
#           frozen detector/fusion/thresholds are NOT touched: this
#           layer consumes emitted decisions and never alters a
#           verdict, a route, or the raw decision log. Window close
#           rule: watermark - last_seen >= gap, or lifetime cap, or
#           end-of-run flush. Wall-clock is never a time source.
#           Spec: docs/superpowers/specs/2026-09-19-alert-aggregation-design.md
#           Incident schema: PRODUCT_CONTRACTS.md section 5.
"""
import json
import math
import threading
from datetime import datetime
from pathlib import Path

INACTIVITY_GAP_S = 60.0      # operational sessionization parameter —
MAX_LIFETIME_S = 900.0       # NOT a detection threshold, not a frozen artifact
MAX_PORTS_EVIDENCE = 64
MAX_KEYS_EVIDENCE = 256


def canonical_token(v):
    """Canonical identity token: str(v).strip().lower(). Formatting and
    casing differences must never split one logical cluster (spec §4)."""
    return str(v).strip().lower()


def parse_ts(ts, fallback=None):
    """Decision ts -> event-time epoch float. The live/replay decision
    carries str(float epoch); ISO-8601 is accepted defensively."""
    try:
        return float(ts)
    except (TypeError, ValueError):
        pass
    try:
        return datetime.fromisoformat(str(ts)).timestamp()
    except (TypeError, ValueError):
        return fallback


def group_key_for(rec):
    """Incident grouping identity: (src_ip, dst_ip, canonical reason,
    canonical protocol). Score, route, specialist alarms, ports and
    timestamps are NEVER part of the identity (spec §4)."""
    a = rec.get("attrs") or {}
    return "|".join((
        str(a.get("src_ip")), str(a.get("dst_ip")),
        canonical_token(rec.get("reason", "")),
        canonical_token(a.get("protocol", ""))))


def _p95(sorted_vals):
    """Nearest-rank 95th percentile over ascending values."""
    n = len(sorted_vals)
    if not n:
        return None
    return sorted_vals[max(0, math.ceil(0.95 * n) - 1)]


def _sorted_ports(ports):
    """Numeric-ish sort for evidence display ('80' < '443' < '8080')."""
    def sk(s):
        return (0, int(s), "") if s.isdigit() else (1, 0, s)
    return sorted(ports, key=sk)


class AlertAggregator:
    """Event-time sessionizer: attack decisions -> incidents.

    O(1) per submit. Closes happen (a) opportunistically inside
    submit() — event-driven, deterministic in replay — and (b) in
    stop_flush() with close_reason="end_of_run" (idempotent). Thread-
    safe: submit may be called from the capture thread.
    """

    def __init__(self, incidents_path, gap_s=INACTIVITY_GAP_S,
                 max_lifetime_s=MAX_LIFETIME_S, runtime_version="V1.9"):
        self.path = Path(incidents_path)
        self.gap_s = float(gap_s)
        self.max_lifetime_s = float(max_lifetime_s)
        self.runtime_version = str(runtime_version)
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

    # -- ingestion ----------------------------------------------------
    def submit(self, rec):
        if rec.get("verdict") != "attack":
            return
        ts = parse_ts(rec.get("ts"), fallback=rec.get("decision_wall_ts"))
        if ts is None:
            return
        gk = group_key_for(rec)
        with self._lock:
            if self._stopped:
                return
            self._n_attack += 1
            if self._watermark is None or ts > self._watermark:
                self._watermark = ts
            inc = self._open.get(gk)
            if inc is not None:
                if ts - inc["last_seen"] >= self.gap_s:
                    self._close_locked(gk, inc, "inactivity")
                    inc = None
                elif ts - inc["first_seen"] >= self.max_lifetime_s:
                    self._close_locked(gk, inc, "max_lifetime")
                    inc = None
            if inc is None:
                self._seq += 1
                a = rec.get("attrs") or {}
                inc = {
                    "incident_id": "INC-%06d" % self._seq,
                    "src_ip": str(a.get("src_ip")),
                    "dst_ip": str(a.get("dst_ip")),
                    "protocol": canonical_token(a.get("protocol", "")),
                    "signature": canonical_token(rec.get("reason", "")),
                    "first_seen": ts, "last_seen": ts,
                    "n": 0, "fused": [], "keys": set(), "key_list": [],
                    "ports": set(), "routes": {}, "specs": {},
                    "degraded": False,
                }
                self._open[gk] = inc
            self._add_locked(inc, rec, ts)
            self._sweep_locked()

    def _add_locked(self, inc, rec, ts):
        inc["n"] += 1
        if ts > inc["last_seen"]:
            inc["last_seen"] = ts
        try:
            inc["fused"].append(float(rec.get("fused")))
        except (TypeError, ValueError):
            pass
        k = rec.get("key")
        if k is not None and k not in inc["keys"]:
            inc["keys"].add(k)
            if len(inc["key_list"]) < MAX_KEYS_EVIDENCE:
                inc["key_list"].append(k)
        a = rec.get("attrs") or {}
        p = str(a.get("dst_port"))
        if p:
            inc["ports"].add(p)
        r = str(rec.get("route"))
        inc["routes"][r] = inc["routes"].get(r, 0) + 1
        for name, fired in (rec.get("specialist_alarms") or {}).items():
            if fired:
                inc["specs"][name] = inc["specs"].get(name, 0) + 1
        if rec.get("degraded"):
            inc["degraded"] = True

    # -- closing ------------------------------------------------------
    def sweep(self):
        """Event-time sweep: close incidents quiet relative to the
        watermark. Public for tests; submit() calls this too."""
        with self._lock:
            self._sweep_locked()

    def _sweep_locked(self):
        if self._watermark is None:
            return
        expired = [gk for gk, inc in self._open.items()
                   if self._watermark - inc["last_seen"] >= self.gap_s]
        for gk in expired:
            self._close_locked(gk, self._open[gk], "inactivity")

    def _close_locked(self, gk, inc, reason):
        del self._open[gk]
        vals = sorted(inc["fused"])
        out = {
            "type": "incident",
            "incident_id": inc["incident_id"],
            "group_key": gk,
            "src_ip": inc["src_ip"],
            "dst_ip": inc["dst_ip"],
            "protocol": inc["protocol"],
            "signature": inc["signature"],
            "first_seen": inc["first_seen"],
            "last_seen": inc["last_seen"],
            "duration_s": round(inc["last_seen"] - inc["first_seen"], 6),
            "n_decisions": inc["n"],
            "n_flows_unique": len(inc["keys"]),
            "score": {
                "max": vals[-1] if vals else None,
                "mean": round(sum(vals) / len(vals), 6) if vals else None,
                "p95": _p95(vals),
            },
            "routes": inc["routes"],
            "specialist_alarms": inc["specs"],
            "dst_ports_seen": _sorted_ports(inc["ports"])[:MAX_PORTS_EVIDENCE],
            "ports_truncated": len(inc["ports"]) > MAX_PORTS_EVIDENCE,
            "decision_keys": inc["key_list"],
            "keys_truncated": len(inc["keys"]) > MAX_KEYS_EVIDENCE,
            "degraded": inc["degraded"],
            "close_reason": reason,
            "runtime_version": self.runtime_version,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a") as f:
            f.write(json.dumps(out) + "\n")
        self._n_incidents += 1
        sig = inc["signature"]
        self._by_signature[sig] = self._by_signature.get(sig, 0) + 1

    # -- shutdown / metrics -------------------------------------------
    def stop_flush(self):
        """Stop accepting, close every open incident as end_of_run,
        return the run summary. Idempotent."""
        with self._lock:
            self._stopped = True
            for gk, inc in list(self._open.items()):
                self._close_locked(gk, inc, "end_of_run")
        return self.summary()

    def summary(self):
        with self._lock:
            n, m = self._n_attack, self._n_incidents
            return {
                "raw_attack_decisions": n,
                "incidents": m,
                "reduction_ratio": (round(1.0 - m / n, 6) if n else None),
                "open_at_end": len(self._open),
                "gap_s": self.gap_s,
                "max_lifetime_s": self.max_lifetime_s,
                "by_signature": dict(self._by_signature),
            }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 tests/test_aggregation.py -v`
Expected: all tests PASS (12 tests: 3 GroupKey, 3 ParseTs, 6 Lifecycle)

- [ ] **Step 5: Full-file regression check**

Run: `python3 tests/test_aggregation.py` (no -v; exit 0)
(no VCS — no commit; proceed to Task 2)

---

### Task 2: Evidence caps, stats, degraded, stop_flush idempotence (TDD)

**Files:**
- Modify: `tests/test_aggregation.py` (append test classes)
- Modify: `nids/aggregation.py` (only if a test exposes a defect)

**Interfaces:**
- Consumes: everything from Task 1.
- Produces: verified evidence-cap and stats behavior for the record schema (Task 3/4 rely on it).

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_aggregation.py` (before the `if __name__` block):

```python
class Evidence(unittest.TestCase):
    def test_p95_nearest_rank(self):
        self.assertIsNone(_p95([]))
        self.assertEqual(_p95([0.5]), 0.5)
        vals = sorted([0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.16,
                       0.17, 0.18, 0.19])
        self.assertEqual(_p95(vals), 0.19)   # ceil(0.95*10)-1 = idx 9

    def test_score_stats_in_record(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            for i, v in enumerate([0.90, 0.92, 0.94, 0.96, 0.98]):
                a.submit(_rec(100.0 + i, key=f"k{i}", fused=v))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 1)
            sc = _incidents(td)[0]["score"]
            self.assertEqual(sc["max"], 0.98)
            self.assertAlmostEqual(sc["mean"], 0.94, places=6)
            self.assertEqual(sc["p95"], 0.98)

    def test_key_cap_and_unique_flows(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            n = 257
            for i in range(n):
                # same 0.01-step ts keeps all events in ONE episode
                a.submit(_rec(100.0 + i * 0.01, key=f"flow-{i}"))
            s = a.stop_flush()
            self.assertEqual(s["incidents"], 1)
            inc = _incidents(td)[0]
            self.assertEqual(inc["n_decisions"], n)        # full stream
            self.assertEqual(inc["n_flows_unique"], n)     # full stream
            self.assertEqual(len(inc["decision_keys"]), 256)
            self.assertTrue(inc["keys_truncated"])

    def test_port_cap_and_sorting(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            for i in range(65):
                a.submit(_rec(100.0 + i * 0.01, dport=str(1000 + i),
                              key=f"k{i}"))
            a.stop_flush()
            ports = _incidents(td)[0]["dst_ports_seen"]
            self.assertEqual(len(ports), 64)
            self.assertTrue(_incidents(td)[0]["ports_truncated"])
            self.assertEqual(ports[0], "1000")

    def test_routes_specialists_degraded_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, key="a", specs={"multimodz": True}))
            a.submit(_rec(105.0, key="b", route="confident_attack",
                          specs={"multimodz": True}, degraded=True))
            a.stop_flush()
            inc = _incidents(td)[0]
            self.assertEqual(inc["routes"],
                             {"confident_attack": 2})
            self.assertEqual(inc["specialist_alarms"], {"multimodz": 2})
            self.assertTrue(inc["degraded"])


class Shutdown(unittest.TestCase):
    def test_stop_flush_idempotent_and_blocks_late_submits(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, key="A"))
            s1 = a.stop_flush()
            self.assertEqual(s1["incidents"], 1)
            self.assertEqual(s1["open_at_end"], 0)
            s2 = a.stop_flush()
            self.assertEqual(s2["incidents"], 1)
            self.assertEqual(_incidents(td)[-1]["close_reason"],
                             "end_of_run")
            a.submit(_rec(200.0, key="B"))          # ignored after stop
            self.assertEqual(a.summary()["incidents"], 1)

    def test_summary_block_shape(self):
        with tempfile.TemporaryDirectory() as td:
            a = _agg(td)
            a.submit(_rec(100.0, key="A"))
            a.submit(_rec(130.0, key="B"))
            a.submit(_rec(191.0, key="C"))          # new episode
            s = a.stop_flush()
            self.assertEqual(s["raw_attack_decisions"], 3)
            self.assertEqual(s["incidents"], 2)
            self.assertEqual(s["open_at_end"], 0)
            self.assertEqual(s["gap_s"], 60.0)
            self.assertEqual(s["max_lifetime_s"], 900.0)
            self.assertEqual(s["by_signature"], {"core_threshold": 2})
            self.assertAlmostEqual(s["reduction_ratio"],
                                   round(1 - 2 / 3, 6), places=6)
            self.assertEqual(sorted(_incidents(td)[0].keys()),
                             sorted(["type", "incident_id", "group_key",
                                     "src_ip", "dst_ip", "protocol",
                                     "signature", "first_seen", "last_seen",
                                     "duration_s", "n_decisions",
                                     "n_flows_unique", "score", "routes",
                                     "specialist_alarms", "dst_ports_seen",
                                     "ports_truncated", "decision_keys",
                                     "keys_truncated", "degraded",
                                     "close_reason", "runtime_version"]))

    def test_runtime_version_injected(self):
        with tempfile.TemporaryDirectory() as td:
            a = AlertAggregator(Path(td) / "incidents.jsonl",
                                runtime_version="V1.9-test")
            a.submit(_rec(100.0, key="A"))
            a.stop_flush()
            self.assertEqual(_incidents(td)[0]["runtime_version"],
                             "V1.9-test")
```

- [ ] **Step 2: Run tests**

Run: `python3 tests/test_aggregation.py -v`
Expected: PASS (if any evidence test fails, fix `nids/aggregation.py` — expected defects: port evidence when `dst_port` arrives as int from attrs in real decisions (str() already handles), or episode-split arithmetic — fix and re-run until green)

- [ ] **Step 3: Regression run**

Run: `python3 tests/test_aggregation.py` (exit 0)
(no VCS — no commit)

---

### Task 3: Pipeline integration (`runtime.py`)

**Files:**
- Modify: `nids/runtime.py` (module header delta, imports, `Pipeline.__init__`, `Pipeline.handle_flow`, `Pipeline.run_common_tail`)
- Modify: `tests/test_aggregation.py` (append integration test class)

**Interfaces:**
- Consumes: `AlertAggregator(incidents_path, runtime_version=...)` with `submit`/`stop_flush` from Tasks 1–2.
- Produces: `Pipeline.aggregator`; `live_report.json["aggregation"]` block (shape per `summary()`); `incidents.jsonl` next to `decisions.jsonl`.

- [ ] **Step 1: Write the failing integration test**

Append to `tests/test_aggregation.py` (before the `if __name__` block):

```python
class _StubScorer:
    """Duck-typed scorer for Pipeline integration (no frozen artifacts)."""
    features = ["f1"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}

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


class PipelineIntegration(unittest.TestCase):
    def test_attacks_aggregated_normals_not_raw_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            from nids.runtime import AuditWorker, Pipeline
            p = Pipeline("replay", _StubScorer(), td)
            p.worker = AuditWorker(p.sink, td)
            for ts, f1 in [(1000.0, 0.95), (1005.0, 0.97),
                           (2000.0, 0.10), (2010.0, 0.96)]:
                p.handle_flow(_flow(ts, f1), "gc")
            p.worker.stop()
            p.worker.join()
            rep = p.run_common_tail({"packets": 0})
            agg = rep["aggregation"]
            self.assertEqual(agg["raw_attack_decisions"], 3)
            self.assertEqual(agg["incidents"], 2)      # gap 1005 -> 2010
            self.assertAlmostEqual(agg["reduction_ratio"],
                                   round(1 - 2 / 3, 6), places=6)
            self.assertEqual(agg["gap_s"], 60.0)
            incs = _incidents(td)
            self.assertEqual(len(incs), 2)
            self.assertEqual(incs[0]["dst_ports_seen"], ["443"])
            # raw decision log untouched: 4 decisions incl. the normal one
            dec = [json.loads(l) for l in
                   (Path(td) / "decisions.jsonl").read_text().splitlines()]
            self.assertEqual(len(dec), 4)
            self.assertTrue(all(d["type"] == "decision" for d in dec))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 tests/test_aggregation.py PipelineIntegration -v`
Expected: FAIL — `KeyError: 'aggregation'` (report has no aggregation block yet)

- [ ] **Step 3: Implement the Pipeline wiring**

Edit `nids/runtime.py`:

3a. Module header — append to the `# delta:` list (after item (6)):

```python
#            (7) post-detection Alert Aggregator layered after the raw
#                decision log (nids.aggregation): consumes emitted attack
#                decisions, never alters a verdict/route/the decision
#                stream (spec 2026-09-19-alert-aggregation-design.md);
```

3b. Imports — after `from .alerts import canon` add:

```python
from .aggregation import AlertAggregator
```

3c. `Pipeline.__init__` — after the line `self._lock = threading.Lock()` add:

```python
        self.aggregator = AlertAggregator(self.out_dir / "incidents.jsonl",
                                          runtime_version=RUNTIME_VERSION)
```

3d. `Pipeline.handle_flow` — replace the final two lines:

```python
        with self._lock:
            self.decisions.append(rec)
        self.fused_sample.append(s["fused"])
        jappend(self.decisions_path, rec)
```

with:

```python
        with self._lock:
            self.decisions.append(rec)
        self.fused_sample.append(s["fused"])
        jappend(self.decisions_path, rec)
        # Post-detection layer (delta 7): consumes the emitted decision;
        # raw log above is already on disk and is never altered.
        if rec["verdict"] == "attack":
            self.aggregator.submit(rec)
```

3e. `Pipeline.run_common_tail` — add as the FIRST statement of the method body:

```python
        agg = self.aggregator.stop_flush()
```

and in the returned `report` dict, add `"aggregation": agg,` immediately after the `"queue": {...},` entry:

```python
            "queue": {"n_cases": len(self.worker.cases),
                      "update": self.worker.update_result},
            "aggregation": agg,
```

Also update the `handle_flow` docstring's boundary sentence from
`No teacher/audit/update call here (verifier-checked boundary).` to
`No teacher/audit/update call here; the post-detection aggregator (delta 7) consumes the emitted decision without altering it.`

- [ ] **Step 4: Run the full aggregation test file**

Run: `python3 tests/test_aggregation.py -v`
Expected: all PASS (unit + evidence + shutdown + integration)

- [ ] **Step 5: Existing-gate smoke (pre-manifest)**

Run: `python3 tests/test_parity_golden.py`
Expected: `PARITY GATE: PASS` (scorer path untouched; fixtures are sibling research artifacts — if a fixture is missing on this machine, record the failure verbatim and continue; do NOT fabricate fixtures)
(no VCS — no commit)

---

### Task 4: Contracts doc, README, manifest refresh, release gates, verify

**Files:**
- Modify: `PRODUCT_CONTRACTS.md` (append §5; one binding bullet in §3)
- Modify: `README.md` (one Layout line)
- Modify: `PRODUCT_MANIFEST.json` (runtime.py sha256 update + aggregation.py entry)
- No new tests

**Interfaces:**
- Consumes: final content-hash state of `nids/aggregation.py` and `nids/runtime.py` (all code edits from Tasks 1–3 must be complete — P1 verifies per-file sha256).
- Produces: `verify` PASS with the new module declared.

- [ ] **Step 1: Append the Incident Log Schema to PRODUCT_CONTRACTS.md**

Append at the end of `PRODUCT_CONTRACTS.md`:

```markdown

## 5. Incident Log Schema (v1)

One JSON object per line in `incidents.jsonl` (post-detection layer,
`nids/aggregation.py`; spec `docs/superpowers/specs/2026-09-19-alert-aggregation-design.md`):

| Field | Type | Meaning |
|---|---|---|
| `type` | string | always `incident` |
| `incident_id` | string | `INC-` + 6-digit sequence, assigned at open time, monotonic within the run |
| `group_key` | string | `src_ip\|dst_ip\|canonical(reason)\|canonical(protocol)`; canonical = `str(v).strip().lower()`; score/route/ports are NEVER part of the identity |
| `src_ip` / `dst_ip` / `protocol` | string | identity context (protocol canonicalized) |
| `signature` | string | canonicalized decision `reason` |
| `first_seen` / `last_seen` | number | event-time epoch seconds of first/last contributing decision |
| `duration_s` | number | `last_seen - first_seen` |
| `n_decisions` | number | contributing decisions (FULL stream, never truncated) |
| `n_flows_unique` | number | DISTINCT decision `key` values (canonical 5-tuple + start ts, `nids.runtime.flow_key`) over the FULL stream |
| `score` | object | `{max, mean, p95}` of contributing `fused` scores (p95 = nearest-rank); evidence only, never identity |
| `routes` | object | route -> count |
| `specialist_alarms` | object | specialist name -> fired count |
| `dst_ports_seen` | array[string] | distinct destination ports, numeric-sorted, capped at 64 |
| `ports_truncated` | bool | true if more than 64 distinct ports were seen |
| `decision_keys` | array[string] | first 256 flow keys in arrival order (evidence references into `decisions.jsonl`) |
| `keys_truncated` | bool | true if more than 256 distinct keys were seen |
| `degraded` | bool | any contributing decision was degraded |
| `close_reason` | string | `inactivity` \| `max_lifetime` \| `end_of_run` |
| `runtime_version` | string | product version (`V1.9`) |

Binding statements:

- **Aggregation is post-detection.** It consumes emitted decisions and
  NEVER alters a verdict, a route, or `decisions.jsonl`. It is not a
  detector and adds no detection behavior.
- **Windows are event-time.** Gap `60s` and lifetime cap `900s` are
  operational sessionization parameters, NOT detection thresholds;
  they live as documented module constants and never alter detection.
- **No semantic enrichment in v1** (`severity`, `confidence`,
  `attack_type`, `correlation_score` are deliberately absent).
- **Raw decisions are never deleted or filtered**; `incidents.jsonl` is
  strictly additive evidence.
```

Also add this bullet to the §3 "Binding statements" list (after the
"No training path exists" bullet):

```markdown
- **Aggregation is post-detection layering** (schema §5): incidents are
  derived from emitted decisions and never feed back into detection.
```

- [ ] **Step 2: README Layout line**

In `README.md`, after the `config/` bullet in **Layout**, add:

```markdown
- `nids/aggregation.py` — post-detection Alert Aggregator
  (`incidents.jsonl`, schema in PRODUCT_CONTRACTS §5); detector untouched
  (spec: `docs/superpowers/specs/2026-09-19-alert-aggregation-design.md`).
```

- [ ] **Step 3: Refresh PRODUCT_MANIFEST.json**

Run (workdir: product root):

```bash
NEW_RT=$(sha256sum nids/runtime.py | cut -d" " -f1)
NEW_AG=$(sha256sum nids/aggregation.py | cut -d" " -f1)
python3 - "$NEW_RT" "$NEW_AG" <<'EOF'
import json
import sys

path = "PRODUCT_MANIFEST.json"
with open(path) as fh:
    m = json.load(fh)
files = m["runtime_sources"]["files"]
files["product/v1.9/nids/runtime.py"]["sha256"] = sys.argv[1]
files["product/v1.9/nids/aggregation.py"] = {
    "sha256": sys.argv[2],
    "state": "extracted",
    "provenance": "header in file (PRODUCT_CONTRACTS.md \u00a74)",
}
with open(path, "w") as fh:
    json.dump(m, fh, indent=2)
    fh.write("\n")
print("manifest refreshed:",
      "runtime.py", sys.argv[1][:16] + "...",
      "| aggregation.py", sys.argv[2][:16] + "...")
EOF
```

Expected: `manifest refreshed: runtime.py … | aggregation.py …`

- [ ] **Step 4: Run the release gates**

Run: `python3 tests/test_parity_golden.py`
Expected: `PARITY GATE: PASS`

Run: `python3 tests/test_release_gates.py`
Expected: overall PASS (replay smoke now also produces `incidents.jsonl` + the `aggregation` report block; existing checks are unaffected)

- [ ] **Step 5: Product integrity verification**

Run: `python3 -m nids.cli verify`
Expected: `verdict: PASS` (P1 sha parity with refreshed manifest; P6 declares the new module)

- [ ] **Step 6: Record results**

Run: `python3 tests/test_aggregation.py` (final regression, exit 0)

If any gate fails: fix the cause (never re-pin fixtures, never weaken a gate), re-run Step 3 (manifest refresh) if any `nids/*.py` byte changed, then re-run Steps 4–5.

---

## Self-Review Notes (done at plan time)

- Spec §1–§3 → Tasks 1/3; §4 → Task 1 (`group_key_for` + tests); §5 → Task 1 (`submit` filter + test); §6 → Task 1 tests (gap/lifetime/reopen/event-time determinism); §7 → plan-header amendment (thread dropped, semantics kept, flagged to owner); §8 → Tasks 1–2 (schema test asserts exact field set); §9 → Task 3; §10 → Tasks 2–3 (summary block shape + report integration); §11 → idempotence test; §12 → all test classes; §13 → Task 4; §14 → task order.
- No placeholders; all code shown in full; types/signatures consistent across tasks (`summary()` dict keys used verbatim in Task 3's assertions).
- Test count totals: Task 1 = 12, Task 2 = +8 (20), Task 3 = +1 (21).
