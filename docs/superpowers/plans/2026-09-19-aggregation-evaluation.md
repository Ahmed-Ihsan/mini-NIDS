# Aggregation Evaluation Implementation Plan (Step 2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure — not assume — aggregation quality: score product incidents against D27 machine key-truth (S1–S3) via a new offline `evaluate` CLI, plus a guarded `refresh-manifest` command.

**Architecture:** `nids/evaluation.py` holds pure scoring functions + one orchestration entry (fresh `run_replay` per scenario, fixture SHAs verified BEFORE any run directory is created; a failed scenario never blocks the others). `nids/cli.py` wires `evaluate` and `refresh-manifest`. `nids/integrity.py` gains `refresh_manifest` (existing entries only, loud old→new printing).

**Tech Stack:** Python stdlib (hashlib, json, statistics, pathlib) + existing `nids.aggregation` / `nids.runtime` / scapy (tests only, already a product dep). No new dependencies.

**Spec:** `docs/superpowers/specs/2026-09-19-aggregation-evaluation-design.md`

## Global Constraints

- NO parameter sweep; `INACTIVITY_GAP_S=60.0` / `MAX_LIFETIME_S=900.0` unchanged.
- NO change to D28, weights, thresholds, feature contract, `runtime.py` pipeline logic.
- Evaluation is offline; NO evaluation logic inside `runtime.py`; NO cache (fresh replay per scenario).
- S4 excluded (failed gate, research-only). Default scenarios exactly `S1 S2 S3`.
- Spec example numeric values are illustrative ONLY — never test assertions.
- Strict definitions (spec §7): false aggregation = ONE incident with decisions from ≥2 DISTINCT windows; rate denominator = `matched_incidents` (null when 0); `reduction_ratio = 1 - incidents_total / attack_verdict_decisions_total`; unmatched incidents count in `incidents_total` but never in false aggregation; `recall_preservation` null when `recall_decisions == 0` or `windows_total == 0`; `time_to_first_alert_s` is the RAW event-time delta, never clamped.
- `refresh-manifest` guardrails (spec §8): existing `runtime_sources.files[*]` ONLY — no entries created, deleted or renamed; never touches `immutable_artifacts`, `config_schema`, `dependency_lock_hash`; prints `old sha → new sha` for every change.
- Provenance header on `nids/evaluation.py` per PRODUCT_CONTRACTS §4.
- Test runner: `python3 tests/test_evaluation.py -v` and `python3 tests/test_refresh_manifest.py -v` from the product root (stdlib unittest, mirroring `tests/test_aggregation.py`).
- Real fixture root on this machine: `/home/ahmed/Documents/myProject/MazeGame/test 10/v19-injection-benchmark/out` (path contains a space — always quote).
- Commits: repo is git (branch `main`). If identity is unset, use `git -c user.name="ahmed" -c user.email="ahmed@local" commit`.

---

### Task 1: Evaluation core — pure functions (TDD)

**Files:**
- Create: `nids/evaluation.py`
- Create: `tests/test_evaluation.py`

**Interfaces:**
- Consumes: `nids.aggregation.group_key_for(rec) -> str`, `nids.aggregation.parse_ts(ts, fallback=None) -> float | None` (existing, do not modify).
- Produces (Tasks 2–3 rely on exact names):
  - `DEFAULT_TOL_S = 0.05`
  - `sha256_of(path) -> str`, `verify_sha(path, expected) -> bool`
  - `get_bidirectional_key(decision) -> tuple[str, str]`
  - `load_windows(scenario: dict) -> list[dict]` (`{"id": "W<i>:<class>", "start": float, "end": float, "keys": set}`)
  - `is_decision_in_window(decision, window, tol=DEFAULT_TOL_S) -> bool`
  - `is_decision_in_incident(decision, incident) -> bool`
  - `find_incident_for(decision, incidents) -> dict | None`
  - `calculate_metrics(decisions, incidents, windows, tol=DEFAULT_TOL_S, run_report=None) -> dict`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_evaluation.py` with exactly this content:

```python
#!/usr/bin/env python3
"""V1.9 evaluation tests — pure metric functions + orchestration.

Run:  python3 tests/test_evaluation.py -v   (stdlib unittest; no new deps)
Spec: docs/superpowers/specs/2026-09-19-aggregation-evaluation-design.md
Spec example values are illustrative ONLY; assertions below are computed
from the pinned definitions (spec §7).
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.evaluation import (calculate_metrics, get_bidirectional_key,  # noqa: E402
                             is_decision_in_incident, is_decision_in_window,
                             load_windows, sha256_of, verify_sha)


def _dec(ts, src="10.0.0.1", sport="40000", dst="10.0.0.2", dport="80",
         proto="6", verdict="attack", reason="core_threshold", key="k"):
    return {"verdict": verdict, "ts": str(ts), "reason": reason, "key": key,
            "attrs": {"src_ip": src, "src_port": sport, "dst_ip": dst,
                      "dst_port": dport, "protocol": proto}}


def _win(i, start, end, keys, cls="TestAttack"):
    return {"id": f"W{i}:{cls}", "start": float(start), "end": float(end),
            "keys": set(keys)}


def _inc(inc_id="INC-000001", gk="10.0.0.1|10.0.0.2|core_threshold|6",
         first=100.0, last=110.0):
    return {"incident_id": inc_id, "group_key": gk,
            "first_seen": first, "last_seen": last}


class VerifySha(unittest.TestCase):
    def test_match_and_drift_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f.bin"
            p.write_bytes(b"attack-window-packets")
            good = sha256_of(p)
            self.assertTrue(verify_sha(p, good))
            self.assertFalse(verify_sha(p, "0" * 64))          # drift
            self.assertFalse(verify_sha(Path(td) / "nope", good))  # missing


class BidirectionalKey(unittest.TestCase):
    def test_both_orientations_in_window_format(self):
        k1, k2 = get_bidirectional_key(_dec(100.0))
        self.assertEqual(k1, "10.0.0.1:40000-10.0.0.2:80-6")
        self.assertEqual(k2, "10.0.0.2:80-10.0.0.1:40000-6")


class InWindow(unittest.TestCase):
    def test_time_and_key_both_required(self):
        w = _win(1, 90.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        self.assertTrue(is_decision_in_window(_dec(100.0), w))
        self.assertFalse(is_decision_in_window(_dec(111.0), w))    # time out
        self.assertFalse(is_decision_in_window(
            _dec(100.0, dport="443"), w))                          # key out

    def test_reverse_orientation_matches(self):
        w = _win(1, 90.0, 110.0, ["10.0.0.2:80-10.0.0.1:40000-6"])
        self.assertTrue(is_decision_in_window(_dec(100.0), w))

    def test_tol_boundaries_inclusive(self):
        w = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        self.assertTrue(is_decision_in_window(_dec(99.95), w))     # start-tol
        self.assertTrue(is_decision_in_window(_dec(110.05), w))    # end+tol
        self.assertFalse(is_decision_in_window(_dec(110.06), w))
        self.assertFalse(is_decision_in_window(_dec(99.94), w))


class InIncident(unittest.TestCase):
    def test_group_key_and_inclusive_time(self):
        inc = _inc(first=100.0, last=110.0)
        self.assertTrue(is_decision_in_incident(_dec(100.0), inc))
        self.assertTrue(is_decision_in_incident(_dec(110.0), inc))   # boundary
        self.assertFalse(is_decision_in_incident(_dec(110.001), inc))

    def test_same_ts_different_group_key_rejected(self):
        inc = _inc(gk="10.0.0.1|10.0.0.2|core_threshold|6")
        other = _dec(105.0, reason="specialist_multimodz")
        self.assertFalse(is_decision_in_incident(other, inc))


class LoadWindows(unittest.TestCase):
    def test_ids_by_index_and_class_and_key_sets(self):
        sc = {"shifted_windows": [
            {"class": "SqlInjection", "start": 1.0, "end": 2.0,
             "keys": ["a:1-b:2-6"]},
            {"class": "PortScan", "start": 3.0, "end": 4.0,
             "keys": ["a:1-b:3-6", "a:1-b:4-6"]},
        ]}
        ws = load_windows(sc)
        self.assertEqual([w["id"] for w in ws],
                         ["W1:SqlInjection", "W2:PortScan"])
        self.assertEqual(ws[1]["keys"], {"a:1-b:3-6", "a:1-b:4-6"})
        self.assertIsInstance(ws[0]["keys"], set)


class CalculateMetrics(unittest.TestCase):
    def test_basic_split_detected_missed_unmatched(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"],
                  cls="SqlInjection")
        w2 = _win(2, 200.0, 210.0, ["10.0.0.7:1-10.0.0.9:2-6"],
                  cls="PortScan")
        d1 = _dec(100.0, key="f1")
        d2 = _dec(105.0, sport="40001", key="f2")   # same gk, inside W1
        d3 = _dec(150.0, src="10.0.0.5", dst="10.0.0.6",
                  key="f3")                          # outside all windows
        d4 = _dec(101.0, verdict="normal", key="f4")  # never counted
        incs = [_inc("INC-000001", "10.0.0.1|10.0.0.2|core_threshold|6",
                     100.0, 105.0),
                _inc("INC-000002", "10.0.0.5|10.0.0.6|core_threshold|6",
                     150.0, 150.0)]
        m = calculate_metrics([d1, d2, d3, d4], incs, [w1, w2])
        self.assertEqual(m["windows_total"], 2)
        self.assertEqual(m["incidents_total"], 2)            # incl. unmatched
        self.assertEqual(m["attack_verdict_decisions_total"], 3)
        self.assertEqual(m["recall_decisions"], 0.5)         # W1 only
        self.assertEqual(m["recall_incidents"], 0.5)
        self.assertEqual(m["recall_preservation"], 1.0)
        self.assertEqual(m["incident_precision"], 0.5)       # 1 matched / 2
        self.assertEqual(m["incident_f1"], 0.5)
        self.assertEqual(m["false_aggregation_count"], 0)
        self.assertEqual(m["false_aggregation_rate"], 0.0)   # 0 / matched=1
        self.assertEqual(m["unmatched_incidents_count"], 1)  # INC-000002
        self.assertEqual(m["missed_windows"], ["W2:PortScan"])
        self.assertEqual(m["reduction_ratio"], round(1 - 2 / 3, 6))
        pw1 = m["per_window"][0]
        self.assertEqual(pw1["n_decisions"], 2)
        self.assertTrue(pw1["detected"])
        self.assertEqual(pw1["time_to_first_alert_s"], 0.0)
        self.assertEqual(pw1["incident_ids"], ["INC-000001"])
        self.assertEqual(m["avg_time_to_first_alert_s"], 0.0)
        self.assertEqual(m["false_aggregation_detail"], [])

    def test_false_aggregation_needs_two_distinct_windows(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"], cls="A")
        w2 = _win(2, 200.0, 210.0, ["10.0.0.1:40001-10.0.0.2:80-6"], cls="B")
        d1 = _dec(100.0, key="f1")
        d2 = _dec(205.0, sport="40001", key="f2")
        incs = [_inc("INC-000001",
                     "10.0.0.1|10.0.0.2|core_threshold|6", 100.0, 205.0)]
        m = calculate_metrics([d1, d2], incs, [w1, w2])
        self.assertEqual(m["false_aggregation_count"], 1)
        self.assertEqual(m["false_aggregation_rate"], 1.0)   # 1 / matched=1
        self.assertEqual(m["false_aggregation_detail"],
                         [{"incident_id": "INC-000001",
                           "window_ids": ["W1:A", "W2:B"],
                           "decision_count": 2}])
        self.assertEqual(m["unmatched_incidents_count"], 0)
        self.assertEqual(m["incident_precision"], 1.0)
        self.assertEqual(m["incident_f1"], 1.0)
        self.assertEqual(m["recall_preservation"], 1.0)

    def test_many_decisions_same_window_never_false_aggregate(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        decs = [_dec(100.0 + i, key=f"f{i}") for i in range(10)]
        incs = [_inc("INC-000001",
                     "10.0.0.1|10.0.0.2|core_threshold|6", 100.0, 109.0)]
        m = calculate_metrics(decs, incs, [w1])
        self.assertEqual(m["false_aggregation_count"], 0)
        self.assertEqual(m["false_aggregation_rate"], 0.0)
        self.assertEqual(m["incident_precision"], 1.0)

    def test_null_rules(self):
        w1 = _win(1, 100.0, 110.0, ["10.0.0.1:40000-10.0.0.2:80-6"])
        # no windows at all
        m = calculate_metrics([], [], [])
        self.assertIsNone(m["recall_decisions"])
        self.assertIsNone(m["recall_incidents"])
        self.assertIsNone(m["recall_preservation"])
        self.assertIsNone(m["incident_precision"])
        self.assertIsNone(m["incident_f1"])
        self.assertIsNone(m["reduction_ratio"])
        self.assertIsNone(m["avg_time_to_first_alert_s"])
        # windows exist, detector found nothing -> preservation null, not 1.0
        m = calculate_metrics([], [], [w1])
        self.assertEqual(m["recall_decisions"], 0.0)
        self.assertEqual(m["recall_incidents"], 0.0)
        self.assertIsNone(m["recall_preservation"])
        self.assertIsNone(m["reduction_ratio"])              # 0 attack decs
        self.assertEqual(m["missed_windows"], ["W1:TestAttack"])
        # matched == 0 -> false_aggregation_rate null
        d3 = _dec(150.0, src="10.0.0.5", dst="10.0.0.6", key="f3")
        incs = [_inc("INC-000002", "10.0.0.5|10.0.0.6|core_threshold|6",
                     150.0, 150.0)]
        m = calculate_metrics([d3], incs, [w1])
        self.assertIsNone(m["false_aggregation_rate"])
        self.assertEqual(m["incident_precision"], 0.0)       # 0 matched / 1
        self.assertIsNone(m["incident_f1"])                  # P+R == 0


if __name__ == "__main__":
    unittest.main(verbosity=2)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 tests/test_evaluation.py -v` (product root)
Expected: FAIL/ERROR — `ModuleNotFoundError: No module named 'nids.evaluation'`

- [ ] **Step 3: Write the module**

Create `nids/evaluation.py` with exactly this content:

```python
"""V1.9 evaluation — offline aggregation evaluation on D27 (S1-S3).

Provenance
# origin:   new — V1.9 audit tooling (no research equivalent)
# baseline: 66b3228addabecccf828e79f4517cdbd06252aac
# delta:    new module. Scores a replay run's incidents against the
#           machine key-truth of the v19-injection-benchmark windows.
#           Pure functions plus one orchestration entry (fresh replay
#           per scenario, no cache). Never mutates detection, the
#           aggregator, or any frozen artifact. Metric definitions and
#           null rules are pinned in the spec (§7); the spec's example
#           numbers are illustrative only.
#           Spec: docs/superpowers/specs/2026-09-19-aggregation-evaluation-design.md
"""
import hashlib
import json
import statistics
from pathlib import Path

from .aggregation import group_key_for, parse_ts

DEFAULT_TOL_S = 0.05   # same tolerance as the D27 injection benchmark


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha(path, expected):
    """Recompute a fixture sha; False on any mismatch or absence."""
    p = Path(path)
    if not p.is_file():
        return False
    return sha256_of(p) == expected


def get_bidirectional_key(decision):
    """Both orientations of the decision 5-tuple, in the benchmark's
    window-key format 'src:port-dst:port-proto'."""
    a = decision.get("attrs") or {}
    fwd = "{}:{}-{}:{}-{}".format(a.get("src_ip"), a.get("src_port"),
                                  a.get("dst_ip"), a.get("dst_port"),
                                  a.get("protocol"))
    rev = "{}:{}-{}:{}-{}".format(a.get("dst_ip"), a.get("dst_port"),
                                  a.get("src_ip"), a.get("src_port"),
                                  a.get("protocol"))
    return fwd, rev


def load_windows(scenario):
    """scenario.json -> window dicts; ids 'W<i>:<class>' by index (the
    benchmark carries no explicit window ids)."""
    out = []
    for i, w in enumerate(scenario.get("shifted_windows", []), start=1):
        out.append({
            "id": "W{}:{}".format(i, w.get("class", "Unknown")),
            "start": float(w["start"]),
            "end": float(w["end"]),
            "keys": set(w.get("keys") or []),
        })
    return out


def is_decision_in_window(decision, window, tol=DEFAULT_TOL_S):
    """Key membership (either orientation) AND event-time overlap in
    [start - tol, end + tol]."""
    ts = parse_ts(decision.get("ts"))
    if ts is None:
        return False
    if not (window["start"] - tol <= ts <= window["end"] + tol):
        return False
    fwd, rev = get_bidirectional_key(decision)
    return fwd in window["keys"] or rev in window["keys"]


def is_decision_in_incident(decision, incident):
    """IFF same grouping law (aggregator's group_key) AND the decision
    ts lies within the incident's inclusive [first_seen, last_seen]."""
    ts = parse_ts(decision.get("ts"))
    if ts is None:
        return False
    if group_key_for(decision) != incident.get("group_key"):
        return False
    return incident["first_seen"] <= ts <= incident["last_seen"]


def find_incident_for(decision, incidents):
    for inc in incidents:
        if is_decision_in_incident(decision, inc):
            return inc
    return None


def _safe_div(num, den):
    return None if not den else num / den


def _r(x):
    return None if x is None else round(x, 6)


def calculate_metrics(decisions, incidents, windows, tol=DEFAULT_TOL_S,
                      run_report=None):
    """Pure scoring of one run against ground-truth windows. All
    definitions/null rules per spec §7; spec example numbers are
    illustrative only and never asserted."""
    attacks = [d for d in decisions if d.get("verdict") == "attack"]

    rows = []   # (decision, window_ids, incident_id-or-None)
    for d in attacks:
        wids = [w["id"] for w in windows
                if is_decision_in_window(d, w, tol)]
        inc = find_incident_for(d, incidents)
        rows.append((d, wids, inc["incident_id"] if inc else None))

    per_window = []
    for w in windows:
        hit = [(d, wids, iid) for d, wids, iid in rows if w["id"] in wids]
        tss = [parse_ts(d["ts"]) for d, _, _ in hit]
        iids = sorted({iid for _, _, iid in hit if iid})
        ttfa = (min(tss) - w["start"]) if tss else None
        per_window.append({
            "id": w["id"], "start": w["start"], "end": w["end"],
            "n_decisions": len(hit),
            "n_incidents": len(iids),
            "detected": bool(iids),
            "time_to_first_alert_s": _r(ttfa),   # RAW delta; never clamped
            "incident_ids": iids,
        })

    inc_windows = {inc["incident_id"]: set() for inc in incidents}
    for d, wids, iid in rows:
        if iid is not None and wids:
            inc_windows[iid].update(wids)
    matched_ids = sorted(iid for iid, ws in inc_windows.items() if ws)
    false_ids = sorted(iid for iid, ws in inc_windows.items() if len(ws) > 1)

    incidents_total = len(incidents)
    matched_incidents = len(matched_ids)
    windows_total = len(windows)
    n_attack = len(attacks)

    recall_decisions = _safe_div(
        sum(1 for w in per_window if w["n_decisions"] > 0), windows_total)
    recall_incidents = _safe_div(
        sum(1 for w in per_window if w["detected"]), windows_total)
    preservation = (None if not recall_decisions
                    else recall_incidents / recall_decisions)
    precision = _safe_div(matched_incidents, incidents_total)
    if precision is None or recall_incidents is None \
            or (precision + recall_incidents) == 0:
        f1 = None
    else:
        f1 = 2 * precision * recall_incidents / (precision + recall_incidents)

    ttfas = [w["time_to_first_alert_s"] for w in per_window
             if w["time_to_first_alert_s"] is not None]
    inc_by_id = {inc["incident_id"]: inc for inc in incidents}
    false_detail = []
    for iid in false_ids:
        cnt = sum(1 for d, wids, x in rows if x == iid and wids)
        false_detail.append({
            "incident_id": iid,
            "window_ids": sorted(inc_windows[iid]),
            "decision_count": cnt,
        })
    false_detail.sort(key=lambda e: e["incident_id"])

    return {
        "windows_total": windows_total,
        "incidents_total": incidents_total,          # incl. unmatched
        "attack_verdict_decisions_total": n_attack,
        "recall_decisions": _r(recall_decisions),
        "recall_incidents": _r(recall_incidents),
        "recall_preservation": _r(preservation),
        "incident_precision": _r(precision),
        "incident_f1": _r(f1),
        "reduction_ratio": _r(None if not n_attack
                              else 1 - incidents_total / n_attack),
        "false_aggregation_count": len(false_ids),
        "false_aggregation_rate": _r(_safe_div(len(false_ids),
                                               matched_incidents)),
        "unmatched_incidents_count": incidents_total - matched_incidents,
        "matched_incidents": matched_incidents,
        "missed_windows": [w["id"] for w in per_window if not w["detected"]],
        "avg_time_to_first_alert_s": (_r(statistics.fmean(ttfas))
                                      if ttfas else None),
        "per_window": per_window,
        "false_aggregation_detail": false_detail,
    }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 tests/test_evaluation.py -v`
Expected: all PASS (15 tests)

- [ ] **Step 5: Commit**

```bash
git add nids/evaluation.py tests/test_evaluation.py
git -c user.name="ahmed" -c user.email="ahmed@local" commit -m "feat: evaluation core — pure key-truth scoring functions (spec step 2)"
```

---

### Task 2: `evaluate_run` + orchestration + pinned fixtures (TDD)

**Files:**
- Modify: `nids/evaluation.py` (append)
- Modify: `tests/test_evaluation.py` (append integration tests)

**Interfaces:**
- Consumes: everything from Task 1; `nids.runtime.run_replay(pcaps, out_dir, scorer, teacher=None) -> dict`.
- Produces (Task 3 relies on):
  - `PINNED_FIXTURES: dict` (scenario → `{"mixed_pcap_sha256", "scenario_json_sha256"}`)
  - `verify_scenario_fixtures(fixtures_root, scenario) -> tuple[bool, str]`
  - `evaluate_run(run_dir, scenario: dict, tol=DEFAULT_TOL_S) -> dict`
  - `run_evaluation(fixtures_root, scenarios, out_dir, tol=DEFAULT_TOL_S, scorer=None) -> dict` (merged report with `all_fixtures_verified: bool` and per-scenario entries under `scenarios`)

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_evaluation.py` (before the `if __name__` block):

```python
def _flow_pkts(base_t):
    """4 synthetic TCP flows (scapy): f1/f2 attacks inside W1,
    f3 attack far outside every window, f4 normal (single packet)."""
    from scapy.all import Ether, IP, TCP

    def pkt(t, sport):
        p = Ether() / IP(src="10.0.0.9", dst="10.0.0.2") / \
            TCP(sport=sport, dport=80, flags="S")
        p.time = t
        return p

    t0 = 1789413000.0
    out = []
    out += [pkt(t0, 44444), pkt(t0 + 1.0, 44444)]          # f1: dur 1.0
    out += [pkt(t0, 44445), pkt(t0 + 1.1, 44445)]          # f2: dur 1.1
    out += [pkt(t0 + 200.0, 44446), pkt(t0 + 201.2, 44446)]  # f3 (unmatched)
    out += [pkt(t0 + 0.5, 44447)]                          # f4: dur 0 normal
    return out


class _FlowDurationScorer:
    """Duck-typed scorer: attack iff flow_duration >= 0.9 (real contract
    feature 'flow_duration' from models/feature_contract.json)."""
    features = ["flow_duration"]
    model_set = {"payload_sha256": "stub", "fusion_artifact_sha256": None}
    load_info = {"stub": True}
    tau = {}

    def score_row(self, x):
        fused = 0.0 if x[0] != x[0] else float(x[0])
        pred = fused >= 0.9
        return {"pcts": {}, "fused": fused, "fusion_pred": pred,
                "core_alert": pred,
                "spec_alarms": {"multimodz": False},
                "route": "confident_attack" if pred else "confident_normal",
                "gray": False, "dispersion": 0.0, "ood_frac": 0.0,
                "scoring_latency_ms": 0.01}


class Orchestration(unittest.TestCase):
    T0 = 1789413000.0

    def _write_fixture(self, td):
        from scapy.all import wrpcap
        base = Path(td)
        sdir = base / "scenarios" / "S1"
        sdir.mkdir(parents=True)
        wrpcap(str(sdir / "mixed.pcap"), _flow_pkts(self.T0))
        scenario = {"scenario": "S1", "shifted_windows": [
            {"class": "SqlInjection", "start": self.T0 - 0.5,
             "end": self.T0 + 2.5,
             "keys": ["10.0.0.9:44444-10.0.0.2:80-6",
                      "10.0.0.9:44445-10.0.0.2:80-6"]},
            {"class": "PortScan", "start": self.T0 + 1000.0,
             "end": self.T0 + 1002.0,
             "keys": ["10.0.0.9:99999-10.0.0.2:80-6"]},
        ]}
        (sdir / "scenario.json").write_text(json.dumps(scenario))
        return base

    def test_end_to_end_synthetic(self):
        from nids.evaluation import PINNED_FIXTURES, run_evaluation
        with tempfile.TemporaryDirectory() as td:
            fixtures = self._write_fixture(td)
            pin = {"mixed_pcap_sha256": sha256_of(fixtures / "scenarios"
                                                  / "S1" / "mixed.pcap"),
                   "scenario_json_sha256": sha256_of(
                       fixtures / "scenarios" / "S1" / "scenario.json")}
            PINNED_FIXTURES["S1"] = pin
            try:
                rep = run_evaluation(fixtures, ["S1"], Path(td) / "out",
                                     scorer=_FlowDurationScorer())
            finally:
                PINNED_FIXTURES.pop("S1", None)
            self.assertTrue(rep["all_fixtures_verified"])
            m = rep["scenarios"]["S1"]
            self.assertEqual(m["windows_total"], 2)
            self.assertEqual(m["attack_verdict_decisions_total"], 3)
            self.assertEqual(m["incidents_total"], 2)     # INC(f1,f2), INC(f3)
            self.assertEqual(m["recall_decisions"], 0.5)
            self.assertEqual(m["recall_incidents"], 0.5)
            self.assertEqual(m["recall_preservation"], 1.0)
            self.assertEqual(m["incident_precision"], 0.5)
            self.assertEqual(m["unmatched_incidents_count"], 1)
            self.assertEqual(m["missed_windows"], ["W2:PortScan"])
            self.assertEqual(m["false_aggregation_count"], 0)
            self.assertEqual(m["reduction_ratio"], round(1 - 2 / 3, 6))
            self.assertTrue(m["run"]["degraded_teacher"])
            self.assertTrue((Path(td) / "out" / "S1" / "evaluation.json")
                            .is_file())
            self.assertTrue((Path(td) / "out" / "evaluation_report.json")
                            .is_file())

    def test_sha_drift_aborts_before_run_dir(self):
        from nids.evaluation import PINNED_FIXTURES, run_evaluation
        with tempfile.TemporaryDirectory() as td:
            fixtures = self._write_fixture(td)
            PINNED_FIXTURES["S1"] = {
                "mixed_pcap_sha256": "0" * 64,
                "scenario_json_sha256": "0" * 64}
            try:
                rep = run_evaluation(fixtures, ["S1"], Path(td) / "out",
                                     scorer=_FlowDurationScorer())
            finally:
                PINNED_FIXTURES.pop("S1", None)
            self.assertFalse(rep["all_fixtures_verified"])
            self.assertIn("error", rep["scenarios"]["S1"])
            self.assertFalse((Path(td) / "out" / "S1" / "run").exists())
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 tests/test_evaluation.py Orchestration -v`
Expected: FAIL/ERROR — `ImportError: cannot import name 'PINNED_FIXTURES'`

- [ ] **Step 3: Implement**

Append to `nids/evaluation.py`:

```python
# Pinned read-only research evidence (v19-injection-benchmark/out),
# recorded 2026-09-19; drift aborts the scenario loudly (never re-pinned
# silently — parity-gate philosophy).
PINNED_FIXTURES = {
    "S1": {
        "mixed_pcap_sha256":
            "5e4e8d37a377e84453085cc70f5ad4d93684592fc06088a7eb6e2a5535be36b6",
        "scenario_json_sha256":
            "170b7fb1a0ea325f01120ef786c7f636e933d0e040475bece99c350a4b3df092",
    },
    "S2": {
        "mixed_pcap_sha256":
            "c294630ae9da0c162aa92f5e158b0ece8b1cb50e403b3e86a7ee69c4be7651e0",
        "scenario_json_sha256":
            "154e61488fd1a753e02a71616e5580db9ddb477f7d0adfddd0f488f15d8e1541",
    },
    "S3": {
        "mixed_pcap_sha256":
            "0c1e7c66548b4323c2e3ca4f5653afd92e8790ee62d096718d7973ad8fe64ca4",
        "scenario_json_sha256":
            "41e11d8e14daa399d8c722a8a0a155ec8284ca70ec2967b36cd96b81f3773d13",
    },
}

EVALUATION_NOTES = [
    "degraded teacher (replay has no teacher): every flow escalated; "
    "verdicts remain gated by fusion_pred",
    "S4 excluded (failed gate, research-only)",
    "spec example values are illustrative, never expected results",
]


def verify_scenario_fixtures(fixtures_root, scenario):
    """Both pinned SHAs, before ANY run directory is created."""
    sdir = Path(fixtures_root) / "scenarios" / scenario
    pin = PINNED_FIXTURES.get(scenario, {})
    ok_pc = verify_sha(sdir / "mixed.pcap", pin.get("mixed_pcap_sha256"))
    ok_sj = verify_sha(sdir / "scenario.json",
                       pin.get("scenario_json_sha256"))
    return (ok_pc and ok_sj), (
        f"fixture sha drift: mixed.pcap ok={ok_pc} "
        f"scenario.json ok={ok_sj}")


def _read_jsonl(path):
    p = Path(path)
    if not p.is_file():
        return []
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def evaluate_run(run_dir, scenario, tol=DEFAULT_TOL_S):
    """Score one finished replay run (decisions.jsonl + incidents.jsonl
    + live_report.json) against the scenario's machine key-truth."""
    run_dir = Path(run_dir)
    decisions = _read_jsonl(run_dir / "decisions.jsonl")
    incidents = _read_jsonl(run_dir / "incidents.jsonl")
    live = {}
    lp = run_dir / "live_report.json"
    if lp.is_file():
        live = json.loads(lp.read_text())
    metrics = calculate_metrics(decisions, incidents,
                                load_windows(scenario), tol,
                                run_report=live)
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
    report["notes"] = list(EVALUATION_NOTES)
    return report


def run_evaluation(fixtures_root, scenarios, out_dir, tol=DEFAULT_TOL_S,
                   scorer=None):
    """Fresh replay per scenario (no cache). Fixture verification
    happens BEFORE creating any run directory; a failed scenario is
    recorded and never blocks the others."""
    from .runtime import run_replay
    root = Path(fixtures_root)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    merged = {"tool": "nids.evaluation", "scenarios": {}}
    all_ok = True
    for name in scenarios:
        ok, detail = verify_scenario_fixtures(root, name)
        if not ok:
            merged["scenarios"][name] = {
                "scenario": name, "fixtures_verified": False,
                "error": detail}
            all_ok = False
            continue
        sdir = root / "scenarios" / name
        run_dir = out_dir / name / "run"
        run_replay([sdir / "mixed.pcap"], run_dir, scorer)
        scenario = json.loads((sdir / "scenario.json").read_text())
        rep = evaluate_run(run_dir, scenario, tol)
        (out_dir / name / "evaluation.json").write_text(
            json.dumps(rep, indent=2) + "\n")
        merged["scenarios"][name] = rep
    merged["all_fixtures_verified"] = all_ok
    (out_dir / "evaluation_report.json").write_text(
        json.dumps(merged, indent=2) + "\n")
    return merged
```

- [ ] **Step 4: Run the full evaluation test file**

Run: `python3 tests/test_evaluation.py -v`
Expected: all PASS (17 tests)

- [ ] **Step 5: Regression + commit**

Run: `python3 tests/test_aggregation.py` (must stay green)

```bash
git add nids/evaluation.py tests/test_evaluation.py
git -c user.name="ahmed" -c user.email="ahmed@local" commit -m "feat: evaluation orchestration — fresh replay per D27 scenario, pinned fixtures"
```

---

### Task 3: CLI `evaluate` + `refresh-manifest` (TDD)

**Files:**
- Modify: `nids/integrity.py` (append `refresh_manifest`)
- Modify: `nids/cli.py` (two subcommands)
- Create: `tests/test_refresh_manifest.py`

**Interfaces:**
- Consumes: `run_evaluation(fixtures_root, scenarios, out_dir, tol, scorer)` from Task 2; `nids.integrity._load_manifest(root)`, `nids.integrity.sha256(path)` (existing).
- Produces:
  - `nids.integrity.refresh_manifest(root=None) -> tuple[list, list]` — `(changes, errors)`; each change is `(path, old_sha, new_sha)`
  - CLI: `python -m nids.cli evaluate --fixtures ROOT [--scenarios S1 S2 S3] [--out DIR] [--tol 0.05]`; `python -m nids.cli refresh-manifest`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_refresh_manifest.py` with exactly this content:

```python
#!/usr/bin/env python3
"""V1.9 refresh-manifest tests — guardrails (spec §8).

Run:  python3 tests/test_refresh_manifest.py -v
"""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRODUCT = HERE.parent
sys.path.insert(0, str(PRODUCT))

from nids.integrity import refresh_manifest  # noqa: E402


def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class RefreshManifest(unittest.TestCase):
    def _mk_tree(self, root):
        v19 = root / "product" / "v1.9"
        (v19 / "nids").mkdir(parents=True)
        a = v19 / "nids" / "a.py"
        a.write_text("A = 1\n")
        manifest = {
            "version": "T",
            "runtime_sources": {"files": {
                "product/v1.9/nids/a.py": {
                    "sha256": _sha(a), "state": "extracted"}},
                "baseline_commit": "x"},
            "immutable_artifacts": {"m.pkl": {"sha256": "deadbeef"}},
            "config_schema": {"sha256": "cafe"},
            "dependency_lock_hash": "lockhash",
        }
        (v19 / "PRODUCT_MANIFEST.json").write_text(json.dumps(manifest))
        return v19

    def test_updates_changed_file_and_prints_old_new(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "a.py").write_text("A = 2\n")   # drift
            changes, errors = refresh_manifest(root)
            self.assertEqual(len(changes), 1)
            path, old, new = changes[0]
            self.assertEqual(path, "product/v1.9/nids/a.py")
            self.assertEqual(old, _sha_of_old_a1())
            self.assertEqual(new, _sha(root / "nids" / "a.py"))
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertEqual(
                m["runtime_sources"]["files"]
                ["product/v1.9/nids/a.py"]["sha256"], new)

    def _sha_of_old_a1(self):
        import hashlib as h
        return h.sha256(b"A = 1\n").hexdigest()

    def test_no_new_entries_no_deletions(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "b.py").write_text("B = 1\n")   # undeclared
            (root / "nids" / "a.py").write_text("A = 3\n")
            changes, errors = refresh_manifest(root)
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertEqual(list(m["runtime_sources"]["files"]),
                             ["product/v1.9/nids/a.py"])   # b.py NOT added
            self.assertEqual(len(changes), 1)
            self.assertEqual(errors, [])

    def test_immutable_and_lock_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "a.py").write_text("A = 4\n")
            refresh_manifest(root)
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertEqual(m["immutable_artifacts"]["m.pkl"]["sha256"],
                             "deadbeef")
            self.assertEqual(m["config_schema"]["sha256"], "cafe")
            self.assertEqual(m["dependency_lock_hash"], "lockhash")

    def test_missing_source_is_error_entry_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._mk_tree(Path(td))
            (root / "nids" / "a.py").unlink()
            changes, errors = refresh_manifest(root)
            self.assertEqual(changes, [])
            self.assertEqual(len(errors), 1)
            self.assertIn("missing runtime source", errors[0])
            m = json.loads((root / "PRODUCT_MANIFEST.json").read_text())
            self.assertIn("product/v1.9/nids/a.py",
                          m["runtime_sources"]["files"])   # NOT deleted


if __name__ == "__main__":
    unittest.main(verbosity=2)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 tests/test_refresh_manifest.py -v`
Expected: FAIL — `ImportError: cannot import name 'refresh_manifest'`

- [ ] **Step 3: Implement `refresh_manifest` in `nids/integrity.py`**

Append to `nids/integrity.py` (before the `if __name__` block):

```python
def refresh_manifest(root=None):
    """Deliberate, LOUD re-pinning of runtime source SHAs (spec
    2026-09-19-aggregation-evaluation-design.md §8). Guardrails:
    existing runtime_sources.files[*] entries ONLY — no entries are
    created, deleted or renamed; immutable_artifacts, config_schema and
    dependency_lock_hash are structurally never written. Missing
    sources are reported as errors and left untouched.
    Returns (changes, errors); each change is (path, old_sha, new_sha)."""
    root = Path(root) if root else Path(__file__).resolve().parent.parent
    repo = root.parent.parent
    m = _load_manifest(root)
    files = m["runtime_sources"]["files"]
    changes, errors = [], []
    for path, rec in files.items():
        full = repo / path
        if not full.is_file():
            errors.append(f"missing runtime source (left untouched): {path}")
            continue
        new = sha256(full)
        old = rec.get("sha256")
        if new != old:
            rec["sha256"] = new
            changes.append((path, old, new))
    if changes:
        (root / "PRODUCT_MANIFEST.json").write_text(
            json.dumps(m, indent=2) + "\n")
    for path, old, new in changes:
        print(f"  {path}: {str(old)[:16]}... -> {new[:16]}...")
    for e in errors:
        print(f"  ERROR {e}")
    print(f"refresh-manifest: {len(changes)} updated, {len(errors)} errors")
    return changes, errors
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 tests/test_refresh_manifest.py -v`
Expected: 4 tests PASS

- [ ] **Step 5: Wire the two CLI subcommands**

Edit `nids/cli.py`:

5a. Module docstring "Usage:" block — add lines:

```
  python3 -m nids.cli evaluate --fixtures ROOT [--scenarios S1 S2 S3]
                               [--out DIR] [--tol 0.05]
  python3 -m nids.cli refresh-manifest
```

5b. Command handlers — add after `cmd_verify`:

```python
def cmd_evaluate(args):
    from .evaluation import run_evaluation
    rep = run_evaluation(args.fixtures, args.scenarios, args.out,
                         tol=args.tol, scorer=_scorer())
    summary = {}
    for name, r in rep["scenarios"].items():
        summary[name] = {k: r.get(k) for k in
                         ("recall_decisions", "recall_incidents",
                          "recall_preservation", "incident_precision",
                          "incident_f1", "reduction_ratio",
                          "false_aggregation_count",
                          "false_aggregation_rate",
                          "unmatched_incidents_count", "missed_windows")
                         } if "error" not in r else {"error": r["error"]}
    print(json.dumps(summary, indent=2))
    return 0 if rep["all_fixtures_verified"] else 1


def cmd_refresh_manifest(args):
    from .integrity import refresh_manifest
    _, errors = refresh_manifest(PRODUCT)
    return 0 if not errors else 1
```

5c. In `main()`, register both parsers (after the `vf` parser):

```python
    ev = sub.add_parser(
        "evaluate", help="score aggregation vs D27 truth (S1-S3)")
    ev.add_argument("--fixtures", required=True,
                    help="v19-injection-benchmark/out directory")
    ev.add_argument("--scenarios", nargs="+", default=["S1", "S2", "S3"])
    ev.add_argument("--out", default=str(PRODUCT / "out" / "eval"))
    ev.add_argument("--tol", type=float, default=0.05)

    rf = sub.add_parser("refresh-manifest",
                        help="re-pin runtime source SHAs (loud, "
                             "existing entries only)")
```

5d. Update the dispatch dict:

```python
    return {"replay": cmd_replay, "live": cmd_live, "status": cmd_status,
            "doctor": cmd_doctor, "verify": cmd_verify,
            "evaluate": cmd_evaluate,
            "refresh-manifest": cmd_refresh_manifest}[args.cmd](args)
```

- [ ] **Step 6: CLI smoke**

Run: `python3 -m nids.cli evaluate --help && python3 -m nids.cli refresh-manifest --help`
Expected: both print usage, exit 0

Run: `python3 -m nids.cli refresh-manifest`
Expected: reports updates for `cli.py` and `integrity.py` (their bytes changed in this task), exit 0. **NOTE:** `nids/evaluation.py` is still undeclared — P6 would fail. The deliberate INITIAL entry creation happens in Task 4 Step 1 (refresh-manifest never creates entries, by design).

- [ ] **Step 7: Full regression + commit**

Run: `python3 tests/test_evaluation.py && python3 tests/test_refresh_manifest.py && python3 tests/test_aggregation.py`
Expected: all green

```bash
git add nids/cli.py nids/integrity.py tests/test_refresh_manifest.py PRODUCT_MANIFEST.json
git -c user.name="ahmed" -c user.email="ahmed@local" commit -m "feat: evaluate + refresh-manifest CLI (guarded re-pinning)"
```

---

### Task 4: Manifest declaration, real D27 run, verify, docs

**Files:**
- Modify: `PRODUCT_MANIFEST.json` (one deliberate NEW entry for `evaluation.py`)
- Modify: `README.md` (Quick start lines)
- Generated (not hand-edited): `out/eval/evaluation_report.json`

**Interfaces:**
- Consumes: everything from Tasks 1–3.
- Produces: the first MEASURED aggregation report on D27 S1–S3.

- [ ] **Step 1: Declare `evaluation.py` in the manifest (one-off, deliberate)**

```bash
NEW_AG=$(sha256sum nids/evaluation.py | cut -d" " -f1)
python3 - "$NEW_AG" <<'EOF'
import json
import sys

path = "PRODUCT_MANIFEST.json"
with open(path) as fh:
    m = json.load(fh)
m["runtime_sources"]["files"]["product/v1.9/nids/evaluation.py"] = {
    "sha256": sys.argv[1],
    "state": "extracted",
    "provenance": "header in file (PRODUCT_CONTRACTS.md \u00a74)",
}
with open(path, "w") as fh:
    json.dump(m, fh, indent=2)
    fh.write("\n")
print("manifest entry created for evaluation.py", sys.argv[1][:16] + "...")
EOF
```

- [ ] **Step 2: Refresh remaining SHAs via the new command**

Run: `python3 -m nids.cli refresh-manifest`
Expected: `refresh-manifest: 1 updated, 0 errors` (evaluation.py already correct; nothing else drifted since Task 3)

- [ ] **Step 3: Integrity verification**

Run: `python3 -m nids.cli verify`
Expected: P1, P6, P7, P8 PASS (the tree now lives at the release layout `<repo>/product/v1.9/`). P2–P5 may still FAIL on this machine because the research fixture trees are not at the repo root (they live under `MazeGame/test 10/`) — a PRE-EXISTING layout gap; record verbatim, do not fabricate or re-pin anything. Report this to the owner (optional fix later: root-level symlinks to the research trees — owner decision, out of scope here).

- [ ] **Step 4: README Quick start**

Add to the Quick start code block:

```bash
python3 -m nids.cli evaluate --fixtures ROOT [--scenarios S1 S2 S3]
python3 -m nids.cli refresh-manifest
```

And one Layout line after the aggregation bullet:

```markdown
- `nids/evaluation.py` — offline aggregation evaluation on the D27
  benchmark (`evaluate` command); audit tooling, detector untouched.
```

- [ ] **Step 5: THE REAL RUN — first measured aggregation report**

Run (quote the path — it contains a space; ~2M packets per scenario, minutes total):

```bash
python3 -m nids.cli evaluate \
  --fixtures "/home/ahmed/Documents/myProject/MazeGame/test 10/v19-injection-benchmark/out" \
  --out out/eval
```

Expected: exit 0; `out/eval/evaluation_report.json` written with S1 (12 windows), S2 (4), S3 (1). Sanity checks before accepting the numbers:
- S1/S2/S3 `fixtures_verified: true` and `all_fixtures_verified: true`
- `run.degraded_teacher: true` in every scenario (replay has no teacher)
- `attack_verdict_decisions_total` > 0 in each scenario (the detector does fire on injected attacks); if any scenario reports 0 attack decisions, STOP and investigate with the owner — do not silently publish a zero-recall table
- `windows_total` values exactly 12 / 4 / 1

- [ ] **Step 6: Record and commit**

```bash
git add PRODUCT_MANIFEST.json README.md
git -c user.name="ahmed" -c user.email="ahmed@local" commit -m "feat: D27 aggregation evaluation — first measured S1-S3 report (out/eval)"
```

Do NOT commit `out/` contents (gitignored) — if the owner wants the report in-tree, copy `evaluation_report.json` to `docs/superpowers/evidence/2026-09-19-d27-evaluation.json` and commit that copy in the same or a follow-up commit.

If any step fails: fix the cause; if any `nids/*.py` byte changed, re-run Task 4 Step 2 (refresh) before re-running verify. Never re-pin fixtures; never touch the frozen detector.

---

## Self-Review Notes (done at plan time)

- Spec §3 CLI → Task 3; §4 pinning → Task 2 (constants) + Task 1 `verify_sha`; §5 truth binding/join → Task 1; §6 schema → Task 1 `calculate_metrics` (exact field names used verbatim in tests) + Task 2 `evaluate_run` (run block, notes); §7 all strict definitions → Task 1 tests (denominators, null rules, raw ttfa, distinct-window false aggregation, unmatched counted but separate); §8 module layout → Tasks 1–3 (`refresh_manifest` in `integrity.py`, CLI wiring only in `cli.py`); §9 manifest impact → Task 4 (deliberate entry + guarded refresh); §10 testing → Task 1 (tests 1–8), Task 2 (orchestration + sha-drift abort), Task 3 (guardrails), Task 4 Step 5 (real D27 run); §11 honest-measurement notes → `EVALUATION_NOTES` in Task 2.
- No placeholders; every code step is complete; types/signatures consistent across tasks (`run_evaluation(..., scorer=None)` consumed by `cmd_evaluate`; `refresh_manifest(root=None) -> (changes, errors)` consumed by `cmd_refresh_manifest` and tests).
- Test totals: Task 1 = 15, Task 2 = +2 (17), Task 3 = +4 (`test_refresh_manifest.py`).
