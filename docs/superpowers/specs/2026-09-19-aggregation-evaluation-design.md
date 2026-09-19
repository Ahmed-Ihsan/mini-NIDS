# Aggregation Evaluation — Design (V1.9, Step 2)

Date: 2026-09-19
Status: **approved (owner plan + 4 pinned corrections), ready for implementation planning**
Parent spec: `2026-09-19-alert-aggregation-design.md` (Step 1)

---

## 1. Goal

Measure — not assume — what the Alert Aggregator does to attack evidence:
run the frozen product over the accepted D27 injection benchmark
(S1/S2/S3 `mixed.pcap` with machine key-truth windows) and score
incidents vs raw decisions against ground truth. S4 is excluded
(failed gate, research-only, per README boundary).

## 2. Non-goals (pinned)

- NO parameter sweep of `INACTIVITY_GAP_S` (60s) / `MAX_LIFETIME_S`
  (900s) — values unchanged.
- NO change to D28, weights, thresholds, feature contract.
- NO evaluation logic inside `runtime.py` — evaluation is offline.
- NO cache: every scenario re-runs the pipeline from scratch.
- NO S4.

## 3. CLI

```
python -m nids.cli evaluate --fixtures ROOT
                            [--scenarios S1 S2 S3]
                            [--out DIR] [--tol 0.05]
```

- `--fixtures` REQUIRED: path to `v19-injection-benchmark/out`
  (machine-specific; no default baked into the tree).
- Default scenarios: `S1 S2 S3`. Default tol: `0.05` (same as D27).
- Per scenario: verify pinned SHAs **before creating the run directory
  or starting replay** → fail loudly on drift (abort that scenario,
  record error, continue the remaining scenarios) → fresh replay into
  `<out>/<scenario>/run` via `run_replay` (degraded teacher — replay
  has no teacher; documented in every report) → evaluate artifacts.
- Writes `<out>/<scenario>/evaluation.json` + merged
  `<out>/evaluation_report.json` + console table.

## 4. SHA pinning

Module constants pin, per scenario: `mixed_pcap` sha256 and
`scenario.json` sha256 (values recorded from the research tree).
`verify_sha(path, expected)` recomputes before any run; mismatch
→ recorded scenario error, no evaluation for that scenario.

## 5. Truth binding (pure functions)

- `get_bidirectional_key(decision)`:
  `f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"` from
  `attrs`; both orientations are produced and checked against
  `window["keys"]` (windows store `"src:port-dst:port-proto"`).
- `is_decision_in_window(decision, window, tol)`: decision `ts`
  (event-time float) within `[start - tol, end + tol]` AND key
  membership in either orientation.
- `is_decision_in_incident(decision, incident)`: IFF
  `group_key_for(decision) == incident["group_key"]` AND
  `incident["first_seen"] <= decision_ts <= incident["last_seen"]`
  (inclusive both ends). Reuses the aggregator's own `group_key_for`
  — one grouping law everywhere.
- Window ids: assigned `W1..Wn` by `shifted_windows` index + class
  (scenario.json carries no ids).

## 6. Report schema (per scenario; superset of owner schema)

> Example numeric values are illustrative only and MUST NOT be used as
> expected results or test assertions.

```json
{
  "scenario": "S2",
  "fixtures_verified": true,
  "run": {"flows": 0, "route_counts": {}, "degraded_teacher": true},
  "windows_total": 4,
  "incidents_total": 0,
  "recall_decisions": 0.95,
  "recall_incidents": 0.95,
  "recall_preservation": 1.0,
  "incident_precision": 0.98,
  "incident_f1": 0.96,
  "reduction_ratio": 0.9997,
  "false_aggregation_count": 0,
  "false_aggregation_rate": 0.0,
  "unmatched_incidents_count": 2,
  "missed_windows": ["W3:PasswordAttack"],
  "avg_time_to_first_alert_s": 0.15,
  "per_window": [
    {"id": "W1:SqlInjection", "start": 0.0, "end": 0.0,
     "n_decisions": 0, "n_incidents": 0, "detected": true,
     "time_to_first_alert_s": 0.1, "incident_ids": ["INC-000001"]}
  ],
  "false_aggregation_detail": [
    {"incident_id": "INC-000007", "window_ids": ["W2:PortScan", "W4:SqlInjection"],
     "decision_count": 42}
  ],
  "notes": ["degraded teacher (replay); S4 excluded (failed gate)"]
}
```

`incidents_total` counts ALL produced incidents — matched AND
unmatched (the precision denominator).

## 7. Strict definitions (owner's 5 rules, made exact)

- **Window decision**: an attack-verdict decision with key membership
  in window W (either orientation) and `ts` in `[start-tol, end+tol]`.
- **Matched incident**: contains ≥1 window decision (via the join of
  §5). An incident may match >1 window, yet still counts ONCE as a
  matched incident (incidents are counted, never incident-window
  pairs).
- **False Aggregation**: ONE incident containing decisions from ≥2
  DISTINCT ground-truth windows. Multiple flows/decisions from the
  SAME window never count.
- **Unmatched incident**: contains no window decision. Counted
  separately; NEVER added to false aggregation — but ALWAYS included
  in `incidents_total`. (Expected > 0 on benign anomaly spikes —
  acceptable and recorded.)
- **recall_decisions**: windows_with_≥1_window_decision / windows_total.
- **recall_incidents**: windows_with_≥1_matched_incident / windows_total.
- **recall_preservation**: recall_incidents / recall_decisions;
  **null** when recall_decisions == 0 (with note) — never a
  misleading 1.0; also null when windows_total == 0.
- **incident_precision**: matched_incidents / incidents_total
  (null when incidents_total == 0).
- **incident_f1**: 2PR/(P+R); null when either input is null or P+R==0.
- **false_aggregation_rate**: false_aggregation_count /
  matched_incidents — NOT / incidents_total (unmatched incidents are
  not false aggregation). **null** when matched_incidents == 0.
- **reduction_ratio**: `1 - incidents_total /
  attack_verdict_decisions_total`, where the denominator is the count
  of `verdict == "attack"` lines in the run's `decisions.jsonl`
  (computed by the evaluator; the run report's own
  `aggregation.reduction_ratio` is recorded in `run` for
  cross-checking). **null** when the denominator is 0.
- **time_to_first_alert_s** (per window): min ts of window decisions
  − window.start. This is the RAW event-time delta — it may be
  negative when `tol` admitted a decision from before the window
  start, and is NEVER clamped (clamping would hide the tolerance's
  effect). Aggregate field = mean over detected windows (null if none
  detected).

## 8. Module layout

`nids/evaluation.py` — pure functions only (provenance header):
`verify_sha`, `get_bidirectional_key`, `is_decision_in_window`,
`is_decision_in_incident`, `calculate_metrics(decisions, incidents,
windows, tol, run_report)`, `evaluate_run(run_dir, scenario, tol)`,
`run_evaluation(fixtures_root, scenarios, out_dir, tol)` (orchestration:
fresh `run_replay` per scenario, no cache).

`nids/cli.py` — `evaluate` subcommand wiring only.

`nids/cli.py` also gains `refresh-manifest`. Guardrails (all pinned):
- recomputes sha256 for EXISTING `runtime_sources.files[*]` entries
  ONLY — no new entries, no deletions, no renames;
- NEVER touches `immutable_artifacts`, `config_schema`, or
  `dependency_lock_hash`;
- prints `old sha → new sha` for every changed file (loud, deliberate
  re-pinning; a silent manifest change is a defect).

## 9. Manifest impact

After all code edits: `PRODUCT_MANIFEST.json` refresh for
`evaluation.py` (new entry) and `cli.py`/`runtime.py` (sha updates).
`PRODUCT_CONTRACTS.md` unchanged (audit tooling, not a runtime
contract; schema lives here + module docstring).

## 10. Testing

`tests/test_evaluation.py` (synthetic fixtures in tmp dirs; no D27
dependency, no long runtimes):

1. `get_bidirectional_key`: both orientations recognized.
2. `is_decision_in_incident`: same ts + different group_key → reject;
   boundary ts (== first_seen / == last_seen) → accept (inclusive).
3. False aggregation fires ONLY for ≥2 distinct windows, never for
   many decisions/flows of one window.
4. `recall_preservation` == null when `recall_decisions == 0` (and
   when windows_total == 0); precision/f1 null rules;
   `false_aggregation_rate` uses `matched_incidents` as denominator
   and is null when there are no matched incidents;
   `reduction_ratio` uses the `verdict == "attack"` line count.
5. Unmatched incidents counted separately from false aggregation.
6. tol edge: decision at exactly `end + tol` in, `end + tol + ε` out.
7. `verify_sha`: match passes, drift aborts scenario (recorded error).
8. Orchestration integration: tiny synthetic pcap + matching synthetic
   `scenario.json` through the real CLI replay → end-to-end metrics.

Real run (owner-invoked, also executed once during implementation):
`python -m nids.cli evaluate --fixtures "<test 10>/v19-injection-benchmark/out"`
— produces the first measured report (minutes per scenario;
~1.8M-packet substrates).

## 11. Honest-measurement notes

- Replay runs degraded (no teacher): every flow escalated, verdicts
  still gated by `fusion_pred`; recorded in every report.
- All metrics are measurements of THIS gap/cap configuration; they
  authorize nothing and tune nothing (no sweep).
