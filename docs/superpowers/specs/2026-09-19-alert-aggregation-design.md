# Alert Aggregation Layer — Design (V1.9)

Date: 2026-09-19
Status: **approved (with 4 pinned amendments), ready for implementation planning**

---

## 1. Context and goal

V1.9 emits one decision line per flow (`decisions.jsonl`). Under attack
traffic this is per-flow alert noise: an SOC consumer sees thousands of
individual `attack` verdicts for what is operationally ONE incident.

This design adds a **post-detection layer**: an in-process Alert
Aggregator that sessionizes attack decisions into **incidents**
(`incidents.jsonl`) using event-time windows. It changes nothing about
detection: D28, model weights, fusion, thresholds, feature contract,
training and the feedback/update path remain frozen and untouched.

## 2. Non-goals (explicitly frozen)

- Detection algorithm / D28 scorer / model weights / thresholds.
- Feature contract (59 features) and preprocessing.
- Training, promotion, feedback/update path (V1.9 audit-only invariant).
- Redis / Kafka / any external infrastructure.
- Semantic enrichment of incidents (no `severity`, `confidence`,
  `attack_type`, `correlation_score` in v1 — that would turn the
  aggregator into a detection/correlation engine, which is not the
  V1.9 goal).
- Raw decisions are NEVER deleted, filtered or replaced —
  `decisions.jsonl` remains the complete evidence stream.

## 3. Architecture

- New module: `nids/aggregation.py` with the standard provenance header
  (`origin: new — V1.9 post-detection layer; delta: documented`).
- Class `AlertAggregator`: plain in-process object (no processing
  thread — per-decision work is O(1) dict/state update). Owns ONE
  lightweight sweeper thread (5 s wall-clock tick), following the
  existing `LiveTeacher` start/stop pattern.
- Output: `out_dir / "incidents.jsonl"` — one JSON line per closed
  incident.

## 4. Grouping identity

Group key = `(src_ip, dst_ip, signature, protocol)` built from the
decision record:

- `src_ip`, `dst_ip` — from `rec["attrs"]`.
- `signature` = **canonicalized** `rec["reason"]`:
  `str(reason).strip().lower()`. Casing/formatting differences must not
  split one logical cluster into multiple incidents.
- `protocol` = canonicalized `rec["attrs"]["protocol"]`:
  `str(protocol).strip().lower()`.

**Never part of the identity:** `fused` score, `route`, specialist
alarms, score buckets, ports, timestamps. Score becomes evidence
statistics inside the incident.

## 5. Input scope

Only decisions with `rec["verdict"] == "attack"` (i.e. `fusion_pred`
true) are submitted to the aggregator. Gray-zone, `uncertain_ood` and
normal decisions stay raw in `decisions.jsonl` and never form incidents.

## 6. Incident lifecycle (event-time)

All window math is **event-time** on the decision timestamp (epoch
seconds; `rec["ts"]` is `str(float)` from the flow engine). Wall-clock
is NEVER a source of truth for windowing — this is what makes replay
deterministic (two attack clusters hours apart in a PCAP produce two
incidents, because wall-clock compresses replay to seconds).

- **Watermark** = max event `ts` seen so far by the aggregator.
- **Open:** first matching decision opens an incident.
- **Close:**
  - inactivity: `watermark - last_seen >= INACTIVITY_GAP_S` (60 s), or
  - lifetime cap: `last_seen - first_seen >= MAX_LIFETIME_S` (900 s) at
    the moment an event arrives (incident closes; a later event for the
    same key opens a NEW incident).
- **Re-open:** a matching decision after close opens a new incident
  (distinct episode; episode counting is a metric, not a heuristic).
- `INACTIVITY_GAP_S = 60`, `MAX_LIFETIME_S = 900` — module-level
  constants, documented. These are **operational sessionization
  parameters, not detection thresholds** (the frozen-thresholds rule is
  not engaged).

## 7. Sweeper semantics

- The sweeper thread ticks every 5 s **wall-clock**, but wall-clock is
  only the polling mechanism. The close decision is always:
  `watermark - incident.last_seen >= INACTIVITY_GAP_S` (plus lifetime
  cap check), in event-time.
- In live mode this gives near-real-time incident emission; in replay
  it is harmless (end-of-run flush does the work).
- `stop_flush()` (called from `run_common_tail`): stops the sweeper and
  closes every still-open incident with `close_reason = "end_of_run"`,
  regardless of gap/lifetime, then returns the aggregation summary.

## 8. Incident record schema (`incidents.jsonl`, v1)

```json
{
  "type": "incident",
  "incident_id": "INC-000001",
  "group_key": "src|dst|signature|proto",
  "src_ip": "…", "dst_ip": "…", "protocol": "…",
  "signature": "core_threshold",
  "first_seen": 123.4,
  "last_seen": 180.2,
  "duration_s": 56.8,
  "n_decisions": 42,
  "n_flows_unique": 42,
  "score": {"max": 0.98, "mean": 0.91, "p95": 0.97},
  "routes": {"confident_attack": 42},
  "specialist_alarms": {"multimodz": 40},
  "dst_ports_seen": ["80", "443"],
  "ports_truncated": false,
  "decision_keys": ["…"],
  "keys_truncated": false,
  "degraded": false,
  "close_reason": "inactivity|max_lifetime|end_of_run",
  "runtime_version": "V1.9"
}
```

Field contracts:

- `incident_id`: `INC-` + 6-digit sequence, assigned at OPEN time
  (monotonic within the run).
- **Flow identity (pinned):** the stable flow identity is the decision
  record's `key` field — the canonical bidirectional 5-tuple + flow
  start ts emitted by `nids.runtime.flow_key`. `n_flows_unique` counts
  DISTINCT `key` values over ALL contributing decisions (not over the
  truncated `decision_keys` evidence list). The canonical key
  definition is asserted in tests and will be written into
  PRODUCT_CONTRACTS.md.
- `dst_ports_seen` / `decision_keys`: evidence lists capped at 64
  ports / 256 keys, with explicit `ports_truncated` / `keys_truncated`
  flags. Counters and `n_flows_unique` are computed over the FULL
  stream, never over truncated lists.
- `degraded`: true if ANY contributing decision was degraded.
- `close_reason`: `inactivity` | `max_lifetime` | `end_of_run`.
- NO semantic enrichment fields (§2).

## 9. Pipeline integration

- `Pipeline.__init__`: construct `AlertAggregator(incidents_path)`,
  start sweeper.
- `Pipeline.handle_flow`: after the existing `jappend(decisions)`, if
  `rec["verdict"] == "attack"` → `self.aggregator.submit(rec)`.
  This is a post-detection evidence layering step; the decision itself,
  its verdict and the scoring path are unchanged. Documented in the
  module header next to the existing boundary note.
- `Pipeline.run_common_tail`: call `aggregator.stop_flush()` before
  building the report; add the returned summary to the report dict.
- CLI: no new flags (YAGNI). Windows are constants for this iteration.

## 10. Metrics (basic; full evaluation harness is a follow-up)

`live_report.json` gains:

```json
"aggregation": {
  "raw_attack_decisions": N,
  "incidents": M,
  "reduction_ratio": 1 - M/N,
  "open_at_end": 0,
  "gap_s": 60,
  "max_lifetime_s": 900,
  "by_signature": {"core_threshold": m1, "specialist_multimodz": m2}
}
```

`reduction_ratio` is a measured value, not a claimed result. Recall /
F1 / false-aggregation evaluation against known attack windows is the
next iteration (explicitly out of scope here).

## 11. Error handling

- Aggregator logic is pure state math; no silent exception swallowing.
- The scoring path is untouched: if the aggregator raised, that is a
  bug surfaced by tests, not a runtime contingency to hide behind.
- End-of-run flush is idempotent (safe against double-stop in tests).

## 12. Testing plan

New `tests/test_aggregation.py`:

1. Grouping identity: same host-pair/different reason → 2 incidents;
   casing variants of reason/protocol → 1 incident; score variation
   never splits.
2. Gap close: events 10 s apart stay together; watermark+60 s closes;
   later event opens a NEW incident (episode count = 2).
3. Lifetime cap: sustained traffic ≥ 900 s closes at cap; continuation
   opens a new incident with `close_reason` correct on both.
4. Input scope: gray/normal/uncertain decisions never aggregated.
5. Evidence: `n_flows_unique` = distinct `key` count; truncation flags
   at 257 keys / 65 ports; stats computed over full stream.
6. Event-time replay determinism: two clusters hours apart → 2
   incidents; sweeper wall-clock never merges them.
7. `stop_flush` → all open incidents closed `end_of_run`; idempotent.
8. Metrics block values (counts, reduction, by_signature).

Regression: `test_parity_golden.py` and `test_release_gates.py` must
remain green (report gains a key; gates don't pin the full report
shape). Then `python3 -m nids.cli verify` after manifest refresh.

## 13. Contract/manifest impact (explicit steps)

1. `PRODUCT_CONTRACTS.md`: add "Incident Log Schema (v1)" section
   (schema above + canonical flow-identity definition + non-enrichment
   note).
2. `PRODUCT_MANIFEST.json` refresh: update `runtime.py` entry sha256;
   add `aggregation.py` entry (P1 verifies per-file sha; P6 requires
   every `nids/*.py` declared — `verify` fails otherwise).
3. README: add one line under Layout pointing to the aggregation layer
   as post-detection, detector untouched.

## 14. Implementation order (as pinned by the owner)

```text
aggregation.py  (TDD: tests written alongside/first per unit)
tests/test_aggregation.py
Pipeline integration (runtime.py)
PRODUCT_CONTRACTS.md
PRODUCT_MANIFEST.json refresh
test_parity_golden.py / test_release_gates.py
python3 -m nids.cli verify
```
