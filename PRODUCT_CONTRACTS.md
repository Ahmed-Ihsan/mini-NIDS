# V1.9 Product Contracts (Phase 2 Step 3)

Status: **defined, not implemented.** These contracts bind the later runtime
steps; no runtime code exists yet. Machine schemas live beside this file
(`config/config.schema.json`, `models/feature_contract.json`).

---

## 1. Decision Log Schema (v1)

One JSON object per line in `decisions.jsonl`. Field definitions the runtime
logger MUST emit (no invention of values here — the logger is a later step):

| Field | Type | Meaning |
|---|---|---|
| `ts` | string | ISO-8601 UTC timestamp of the decision |
| `type` | string | event/record type (`decision`, `teacher_warning`, `d7_trigger`, `update_attempt_denied`, …) |
| `key` | string | canonical bidirectional 5-tuple + start ts (D1) |
| `detector_context` | object | per-detector ECDF percentiles actually used (core-4 + multimodz), detector names only |
| `fused` | number | D28 core-4 weighted percentile score |
| `verdict` | string | `attack` \| `normal` |
| `route` | string | `confident_attack` \| `confident_normal` \| `uncertain` |
| `core_alert` | bool | fused >= tau_deployed (from promoted artifact) |
| `specialist_alarms` | object | detector-name → bool (multimodz; rrcf_native absent from V1.9) |
| `degraded` | bool | teacher/correlation unavailable (D20) |
| `gray` | bool | fused in [tau_norm, tau_deployed) |
| `ood_frac` | number | fraction of raw features outside the frozen scaler range |
| `reason` | string | event/decision code (e.g. `core_threshold`, `specialist_multimodz`, `degraded_escalation`) |
| `scoring_latency_ms` | number | measured scoring latency (evidence) |
| `runtime_version` | string | product version (`V1.9`) |
| `provenance` | object | `{model_sha256, fusion_sha256, manifest_ref}` binding the decision to PRODUCT_MANIFEST |

Teacher fields (`teacher_label`, `teacher_confidence`) MAY be back-filled as
**metadata**; the teacher is never a detector input.

## 2. Health / Status Schema (v1)

Health reports distinguish exactly three states:

| State | Meaning |
|---|---|
| `healthy` | artifacts verified, feature contract matched, runtime scoring |
| `degraded` | scoring continues with reduced support (e.g. teacher unavailable → every flow escalated, never silently passed) |
| `failed` | runtime cannot start or cannot continue (artifact/contract mismatch, missing payload) |

Mandatory report fields:

| Field | Type | Meaning |
|---|---|---|
| `state` | string | `healthy` \| `degraded` \| `failed` |
| `artifact_integrity` | string | `verified` \| `mismatch` \| `unverified` |
| `feature_contract_state` | string | `matched` \| `FEATURE_CONTRACT_MISMATCH` \| `unverified` |
| `last_decision_age_s` | number \| null | seconds since the last emitted decision |
| `degraded_reasons` | array[string] | active degradation causes (empty when healthy) |
| `runtime_readiness` | string | `ready` \| `not_ready` |

Validated performance budgets (e.g. scoring p99 ≤ 5 s) may appear in health
output **as recorded evidence only** (read from PRODUCT_MANIFEST.evidence).
They are never runtime configuration, never enforced as automatic runtime
limits, and never re-measured against live traffic as a control loop.

## 3. Runtime Dependency Graph

```text
PRODUCT_MANIFEST  (integrity root — verified first)
        │
        ├── feature_contract.json   (ordering + preprocessing law)
        ├── d28_fusion.json         (weights, thresholds, specialists)
        └── live_trial payload      (features, scaler, fit_sorted, fit_X)
                │
                ▼
          D28 scorer            <-- THE detector (core-4 + multimodz OR-gate)
                │
                ▼
          flow features         (59-feature contract, clip-scale)
                │
                ▼
          flow engine           (cicflowmeter FlowSession + D9 sweeper)
                │
                ▼
            capture             (dumpcap stream or FIFO producer)

Detector
   ├── decisions  (decision log, schema §1)
   └── health/status  (schema §2)
```

Binding statements:

- **D28 is the only detector.** The teacher (Suricata eve tail) is
  metadata/correlation support and degraded-state signalling. It MUST NEVER
  become an alternative detector or a scoring input.
- **No update/promotion path exists** in V1.9. D7/PSI conditions may be
  logged as events; no executor exists.
- **No training path exists** in V1.9. Models are rebuilt deterministically
  from the promoted payload + D16 seeds; nothing is fitted from live traffic.
- **Aggregation is post-detection layering** (schema §5): incidents are
  derived from emitted decisions and never feed back into detection.
- Detection configuration flows ONLY from the promoted artifacts; operational
  `config.yaml` can never alter detection behavior.

## 4. Provenance Rules for Extracted Runtime Files

Every future `nids/*.py` extracted from research code MUST begin with a
provenance header:

```python
# origin:   <research repo path relative to test 10/>  (e.g. v13-live-inline/scripts/ingest.py)
# source:   <module / function names or line range taken>
# baseline: <Git SHA of the research baseline the extraction was reviewed against>
# delta:    none  |  <explicit, itemized deviations from the source>
```

Rules:

1. `delta: none` is the default; any behavioral deviation must be itemized
   and justified in the header.
2. PRODUCT_MANIFEST.runtime_sources records each file's SHA-256; the
   verifier recomputes them (release-blocking).
3. Research files are never modified to ease extraction (research tree is
   read-only).
4. Extraction must preserve validated behavior; parity is proven by gates
   (algorithmic parity + parity-golden), not asserted.

## 5. Incident Log Schema (v1)

One JSON object per line in `incidents.jsonl` (post-detection layer,
`nids/aggregation.py`; spec
`docs/superpowers/specs/2026-09-19-alert-aggregation-design.md`):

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

## 6. Known Limitations (v1.9)

v1.9 models are validated on external-topology traffic (CICIDS manifold).
Loopback (127.0.0.1) self-directed traffic is currently treated as OOD and
will yield high false positives. Real-interface validation is required for
production FP rate assessment.

Binding statements:

- This limitation is documented, not repaired: the frozen model artifacts,
  weights, thresholds and feature contract MUST NOT be altered to suppress
  loopback false positives (no in-field tuning path exists, §3).
- Loopback evidence (recorded 2026-09-19, live session on `lo`, artifact
  `out/live_runs/realtest`): 20/20 baseline normal flows escalated to
  `attack`; 6999/7018 (99.7%) of attack-window flows flagged on the same
  session. Evidence only — not a validation gate.
- Real-topology evidence (recorded 2026-09-19, docker bridge with distinct
  IPs/MACs, artifact `out/live_runs/realiface`): baseline interactive
  sessions still 15/15 false positives; bare closed-port sweep probes
  (2-packet SYN/RST flows) scored `normal` in 6894/6896 cases (per-flow
  detector is blind to raw sweep behavior — volume-level scan detection is
  out of scope for the per-flow D28 contract); service probes / floods
  stayed detected at 92–99%. Both regimes are part of the documented
  limitation; neither authorizes artifact/threshold changes.
