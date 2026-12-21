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
| `type` | string | event/record type (`decision`, `teacher_warning`, `ingest_error`, …) |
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

### 1.1 P0 Hardening Addendum (V1.9)

Four owner-approved hardening deltas extend this contract without touching
the frozen detector (weights/thresholds/calibration/artifacts unchanged):

1. **Run lifecycle (P0-1).** Startup NEVER deletes evidence: `decisions.jsonl`,
   `incidents.jsonl`, `correlation.jsonl` are append-only across restarts.
   Every live run (and default replay) is allocated a fresh `run-<id>`
   directory under the runs root with a `latest.json` pointer
   (`run_id`, `run_dir`, `mode`, `started_utc`, `pid`); `status` and
   `doctor` resolve through the pointer. An explicit `--out` with
   `replay` remains an exact directory (evaluation/gates contract); the
   `live` subcommand always allocates a fresh run directory under its
   `--out` runs root.
2. **Per-flow fault isolation (P0-2).** A flow whose feature validation or
   scoring fails yields ONE error decision (`route: "uncertain"` — audit-
   escalated, never normal; `verdict: "error"` — never aggregated as an
   attack; `reason: "ingest_error"`; `fused: null`; `ingest_error: {class:
   nan_feature|scoring_error, message}`), ONE structured
   `ingest_error` event in `loop_events.jsonl`, and increments
   `ingest_errors_total` / `nan_feature_errors` / `scoring_errors`
   (reported as `ingest_errors` in the run report). Ingestion continues.
3. **Artifact-bound startup (P0-3).** Before any `pickle.load`, the payload
   and the fusion artifact are sha256-verified against their
   `immutable_artifacts` pins in PRODUCT_MANIFEST.json; missing manifest,
   missing pin, or mismatch REFUSES startup
   (`ArtifactIntegrityError`).
4. **Checkpoint report (A2, 2026-09-28).** While a live run is active, the
   runtime rewrites `live_report.partial.json` in the run directory
   ATOMICALLY (tmp + replace) every `--checkpoint-s` seconds (default 60,
   `0` disables), built ONLY from the bounded aggregates with
   `final: false` — never any per-decision data. A run killed without a
   clean stop (power-off, SIGKILL, OOM) therefore keeps a summary at most
   one interval stale. The partial file is evidence (P0-1) and is never
   deleted — the final report supersedes it but does not remove it; it is
   required by no gate or test; and the final `live_report.json` remains
   the only end-of-run report, still written only at a clean stop.
   `status` shows the last checkpoint (`partial_report`) while no final
   report exists.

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
  rule matched and was not exempted, see the corroboration amendment
  below). Without the channel (`enrich=None`) the record is
  byte-identical to §5. Nothing is ever deleted from `incidents.jsonl`.

- **Tagger amendment (D30, owner-approved 2026-12-21):**
  `long_persistent` counts from the start of the group's current
  episode; a gap longer than `BG_IDLE_S = 1800 s` (previous
  `last_seen` → next `first_seen`) starts a new one. Rule incidents
  (signature `suricata:…` / `zeek:…`) are never tagged.
  `live_report.json` `correlation.params` gains `BG_IDLE_s`.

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

- **Corroboration exemption (D30 amendment, owner-approved
  2026-10-06; spec: corroboration amendment section of the correlation
  design):** a closed incident corroborated by the channel's OWN
  attack evidence is NEVER tagged. Corroborated iff any of: a
  non-empty `sweep_event_ids` join (unchanged law); or a
  `beacon_pair` / `dns_unexpected_server` event of the same
  direction-agnostic pair (`{client_ip, server_ip} == {src_ip,
  dst_ip}`) and protocol (a `dns_unexpected_server` event matches
  any TCP/UDP incident — its pair merges both transports and its
  `protocol` is only the window's first flow; review fix 2026-10-07)
  with `e.first_ts <= incident.last_seen` AND
  `e.last_ts >= incident.first_seen − CORROBORATION_HORIZON_S`. New
  pinned constant `CORROBORATION_HORIZON_S = BEACON_COOLDOWN_S`
  (900 s) — derived from the emit law (a persisting pair re-fires at
  most once per its 900 s cooldown), never tuned. The exempt close
  still advances the group bookkeeping exactly as before; the tag is
  suppressed (no `background_tag` record, `background_suspect false`,
  `rule` null) and the incident's `correlation` object gains
  `"corroborated_by"` (sorted COR-/BCN-/DNS- event ids, capped at 16)
  ONLY when the exemption suppressed a rule — with no corroborating
  events, incident lines and correlation.jsonl are byte-identical to
  the pre-amendment law. `live_report.json`'s `correlation` block
  gains `corroborated_exempt` (count of suppressed tags) ONLY when
  > 0. The distilled consumer rule is UNCHANGED: the SOC view is still
  `correlation.jsonl` ∪ {incidents with `background_suspect != true`}
  — exempt incidents are simply never demoted. Measured motivation:
  the tagger demoted 5/8 incidents of the real dnscat2 DNS tunnel in
  run-20260927T212229Z-30de1c while the beacon correlator fires on
  that pair (median fused ≈ 0.983). Offline gate harness: the
  READ-ONLY `corr-sim` command replays recorded runs through the real
  channel + tagger and splits KNOWN-ATTACK incidents (--attack-ip /
  --attack-span) into shown vs demoted; the amendment gate is ZERO
  demoted known-attack incidents plus `tagged_incidents >= 1`.

### 7.1 Live-operation notes (measured 2026-09-20 live validation)

Pinned by test `PipelineCorrelation.
test_drain_emitted_sweep_event_joins_end_of_run_incident`:

- **Stop order (F2 fix)**: `run_common_tail` drains the correlation
  channel (`stop_flush`) BEFORE the aggregator closes its incidents.
  A sweep key that emits only at drain (no post-burst decision proves
  `QUIET_S`) must still back-join the end-of-run incidents via
  `sweep_event_ids`. Measured pre-fix (3B, docker0): drain-emitted event
  referenced by 0 incidents; post-fix: joined (unit + live verified).

Operational findings (2026-09-20 live validation) — F1/F3 FIXED the
same day, owner-approved; F2 fix pinned above:

- **F1 — quiet-interface stop (FIXED)**: the stop watchdog terminates
  the dumpcap child (closing write end EOFs the blocked reader) instead
  of only closing the stream; SIGTERM alone now completes the documented
  clean flush. Tests: `tests/test_capture.py::QuietStop`.
- **F3 — burst capture loss (FIXED)**: the python/scapy ingest parses
  ≈6.4k pkt/s and the dumpcap stdout pipe dropped 20–30 % at 60–100k pps
  bursts (ladder-measured; interface/ring/pipe all ruled out). The
  `--capture-file` producer writes a pcap FILE — the buffer — and the
  run tails it (`DumpcapFileTail`/`PcapTailFile`), making drops
  structurally impossible at any consumer speed; dumpcap stderr is
  logged (was /devnull). Live-verified: 99.995 % ingest and
  10,000/10,000 sweep ports on the burst that previously lost 80 %.
  D21 stdout-pipe mode remains available unchanged; file-tail is the
  recommended production mode (this note is the D21 amendment record).
  Known trade-off: retained flows grow with full capture, so the
  documented end-of-run merge/flush latency scales accordingly.
- **Live margin data (docker0 substrate)**: background max distinct
  dst ports per (src,dst,proto) per 60 s = 3; max distinct dst IPs per
  src per 60 s = 7. K_V armed at 6,500–6,893 ports (6,500–10,000 after
  F3 fix); K_H armed at 55–56 IPs. Zero false sweep activations in
  ~20 min of background traffic. Live flow timestamps are
  second-truncated (cicflowmeter), and decisions arrive via the 30 s D9
  idle sweeper (arrival lag p50 ≈ 31 s; +7–14 s drain queueing under
  burst) — by design, not a capture defect.

### 7.2 beacon_pair record (V1.10, experimental)

Additive post-detection channel beside the sweep correlator (spec:
`docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md`
sections 5 B1/B2, 10). Amends section 7's "exactly two types": with a
V1.10 runtime, `correlation.jsonl` carries a third record type.
Motivation (measured): the frozen per-flow detector scores the dnscat2
DNS tunnel at fused ≈ 0.984 — just under its 0.99 threshold — so the
tunnel's flows scatter into `uncertain/gray_zone`; the pair-level
score STABILITY separates it cleanly from benign pairs.

  `beacon_pair` (B1, fires at submit time only; end-of-run flush emits
  nothing): `type`, `event_id` (`BCN-%06d`, own sequence),
  `client_ip`, `server_ip`, `service_port`, `protocol`, `n` (samples
  in the window, ≤ `BEACON_WINDOW`), `median_fused` / `sd_fused`
  (rounded to 6 decimals), `first_ts` / `last_ts` (event-time epoch
  floats: min/max ts IN the window), `decision_keys` (≤ 64, arrival
  order), `experimental: true`, `runtime_version`.

- Pair identity `(client_ip, server_ip, service_port, protocol)`: the
  service side is the endpoint with the LOWER numeric port (tie or
  non-numeric port → dst serves), so a request flow `A:p → B:53` and
  its response `B:53 → A:p` map to ONE pair. protocol via the
  canonical token. Records with `fused: null` (error decisions) or an
  unparseable ts are ignored; placeholder ("", "None") ports form no
  pair.
- Rule, evaluated on every decision submit of the pair over the last
  `BEACON_WINDOW = 64` samples: `n >= MIN_FLOWS_BEACON (20)` AND
  `BEACON_BAND_LO (0.980) <= median(fused) < BEACON_BAND_HI (0.990)`
  AND `pstdev(fused) < BEACON_MAX_SD (0.005)` AND cooldown
  (`ts - last_emit_ts >= BEACON_COOLDOWN_S (900 s)`, event time from
  the last fire). Re-fire law: a SUSTAINED beacon re-emits once per
  `BEACON_COOLDOWN_S` of event time — measured on the dnscat2 fixture
  (130 tunnel flows over ~81 min in 5 bursts): 5 `beacon_pair`
  events for one pair; consumers must not count events as distinct
  incidents.
- The constants are score heuristics pinned in `nids/correlation.py`
  beside `K_V`/`K_H` — NEVER read from or written to the model
  artifacts, never consulted by the scorer, never detector thresholds.
- Bounded memory: `BEACON_WINDOW = 64` samples/pair;
  `MAX_BEACON_PAIRS = 20000` global pair-table cap (a new pair beyond
  the cap evicts the least-recently-touched pair); pair-table GC drops
  pairs idle beyond `GC_HORIZON_S` on the channel's existing GC beat.
  Episode law: a pair whose next sample arrives more than
  `GC_HORIZON_S` after its previous one starts a NEW episode (empty
  window, no cooldown), so the GC is provably inert — a collected pair
  behaves exactly as an uncollected one. The cap is the only memory
  bound that can change output: under more than `MAX_BEACON_PAIRS`
  concurrently active pairs, an evicted pair restarts its episode.
  Emitted records are never removed — correlation.jsonl and the
  `beacon_events` counter keep everything.
- **Never** changes a verdict, route, incident tagger rule, or any
  decisions.jsonl line: purely additive to `correlation.jsonl` and the
  incident `"correlation"` object.
- **Experimental** (binding, spec §10): the constants derive from ONE
  attack sample (dnscat2 with default delay/jitter, one lab); they are
  expected to catch regular near-threshold beacons only and are NOT a
  general DNS-tunnel detector. Required before dropping the flag:
  dnscat2 with other delay/jitter, iodine/dns2tcp, and ≥ 24 h further
  benign traffic. Consumers must not alert on `beacon_pair` alone.
- Incident join (B2, strictly additive): when at least ONE
  `beacon_pair` event matches an incident — `{client_ip, server_ip}`
  equals the incident's `{src_ip, dst_ip}` (direction-agnostic),
  protocol matches the incident's, and `[first_ts, last_ts]` overlaps
  the incident span — the additive `"correlation"` object of section 7
  gains `"beacon_event_ids"` (matched `event_id`s in fire order). The
  key is present ONLY on a match: it is never an empty list, and an
  incident without a matching beacon keeps the exact pre-V1.10 3-key
  `"correlation"` object, so incident lines of runs without beacons
  are byte-identical. `background_suspect`, `rule` and the
  `background_tag` audit trail are byte-identical to section 7.
  Consumers (triage, analyst queue) treat an ABSENT
  `beacon_event_ids` as no-beacon and
   `background_suspect == true AND beacon_event_ids != []` as NOT
   background. `live_report.json`'s `correlation` block gains
   `beacon_events` (fired count) and `params.beacon` (the constants
   above).

### 7.3 dns_unexpected_server record (V1.10)

Additive post-detection channel beside the sweep/beacon correlators
(spec: `docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md`
section 5 B3). Motivation (measured): the dnscat2 lab host
(192.168.118.111) tunneled data by sending DNS (port 53) directly to
another internal host (192.168.118.116) that is not a legitimate
resolver — 13,814 Suricata dns events, 0 alerts, and no
infrastructure rule to notice the resolver itself was wrong.

- **Disabled unless configured (binding):** the detector runs ONLY
  with a non-empty operator-supplied resolver list
  (`--known-resolvers IP[,IP…]` on `live`/`replay`; the operational
  `config` schema carries the same `known_resolvers` list). With no
  list it is DISABLED — it must never guess what normal is — and
  every existing output stays byte-identical.
- **Operator obligation:** the list must contain EVERY legitimate
  resolver of each monitored network. A client querying any unlisted
  resolver is reported, so an incomplete list is loud by design (the
  environment's real resolver, the router, and any public resolvers in
  use must all be listed).
- Qualification: a decision whose SERVICE port is 53 (tcp or udp;
  same lower-numeric-port identity law as `beacon_pair`, so a request
  flow `A:p → B:53` and its response `B:53 → A:p` are ONE
  (client_ip, server_ip) pair) and whose protocol token is `6` or
  `17`. Exclusions: the server is in the configured set; either
  endpoint is loopback (127.0.0.0/8, ::1); the server is multicast
  (mDNS never qualifies — :5353 is never :53); decisions with an
  unparseable ts, placeholder ports, or unparseable IPs are ignored.
- Record fields: `type` (`dns_unexpected_server`), `event_id`
  (`DNS-%06d`, own sequence), `client_ip`, `server_ip`, `protocol`,
  `n` (flows SINCE THE PREVIOUS EMIT for this pair; the first emit
  carries 1), `first_ts` / `last_ts` (event-time epoch floats of that
  window), `decision_keys` (first 256 of the window, arrival order),
  `known_resolvers` (the sorted configured list — evidence of what
  "expected" meant), `runtime_version`.
- Emission law: ONE record when the pair is FIRST seen, then at most
  once per `DNS_UNEXPECTED_COOLDOWN_S (900 s)` of event time — each
  emit firing on a later flow once the cooldown has elapsed and
  carrying exactly the flows since the previous emit — plus ONE
  end-of-run flush of the pending window (`stop_flush` drain,
  end_of_run semantics like the sweep correlator). Every qualifying
  flow is therefore counted in exactly one record: whenever a pair's
  state is dropped or reset (new episode after a gap, GC, cap
  eviction) its pending window is flushed as a record first. Consumers
  must not count events as distinct incidents.
- Bounded memory: pair table (`OrderedDict` keyed `(client_ip,
  server_ip)`) capped at `MAX_BEACON_PAIRS = 20000`, evicting the
  least-recently-touched pair; pair-table GC drops pairs idle beyond
  `GC_HORIZON_S` on the channel's existing GC beat; a pair whose next
  flow arrives more than `GC_HORIZON_S` after its last starts a NEW
  episode (fresh window, no cooldown anchor — same episode law as
  `beacon_pair`). GC and cap eviction flush the dropped pair's pending
  window, so they change only WHEN that record is written (earlier
  than the next flow or end of run), never which flows are counted.
- **Never** changes a verdict, route, incident tagger rule, incident
  join (`sweep_event_ids` / `beacon_event_ids`), or any
  decisions.jsonl line: purely additive to `correlation.jsonl` (which
  carries this fourth record type under a V1.10 runtime) and the
  `live_report.json` `correlation` block (`dns_unexpected_events`
  counter; `params.dns_unexpected` = `{enabled, known_resolvers,
  COOLDOWN_S}`).
- Startup validation: `parse_known_resolvers` (nids.correlation)
  normalizes every entry to its canonical IP form and REFUSES invalid
  values (`ValueError` naming the bad value); the CLI validates
  BEFORE the scorer load and any run-dir allocation — an invalid list
  prints the reason to stderr and exits 2, starting nothing.

## 8. Triage Layer (V1.10)

Post-detection allow/IOC triage (`nids/triage.py`; spec:
`docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md`
section 5 B4). Two SEPARATE, strictly controlled mechanisms applied
AFTER detection; a precision tool with hard safety rails, not a volume
reducer (measured safe yield ≈ 2% allow / 0.3% ioc of `uncertain`).

- **decisions.jsonl is NEVER changed.** The frozen detector, its
  verdicts, routes and the raw decision log are untouched; triage
  consumes already-emitted decision records and writes only its own
  additive evidence. With triage disabled (no `--triage` given) every
  output file is byte-identical to the pre-V1.10 runtime and no
  `triage.jsonl` is created.
- **File format** (`--triage FILE`, JSON; ship
  `config/triage.example.json` = `{"version": 1, "entries": []}` —
  the shipped list is EMPTY except entries the owner approves):

  ```json
  {"version": 1, "entries": [
    {"id": "mndp-broadcast", "kind": "allow",
     "match": {"remote": "192.168.31.255", "port": 5678, "proto": "udp"},
     "reason": "MikroTik MNDP discovery broadcast", "owner": "ahmed",
     "added": "2026-09-29", "expires": "2026-12-31"}]}
  ```

  `match.remote` is a required IP or CIDR; `match.port` an optional
  service port; `match.proto` optional `tcp|udp|any` (default `any`).
  Unknown keys at the top level, in an entry, or in `match` are
  REFUSED (a typo must never silently widen a rule — this is why the
  example file cannot carry a `_comment` key).

- **Load-time refusals** (`load_triage` raises `TriageConfigError`
  (a `ValueError`) whose message names the entry id and the reason;
  the CLI validates BEFORE the scorer load and any run-dir
  allocation — an invalid file prints the reason to stderr and exits
  2, starting nothing): unknown/missing `version`; missing/empty/
  duplicate `id`; `kind` not `allow|ioc`; missing/empty `reason`,
  `owner`, `added` or `expires`; `expires` not an ISO date or earlier
  than the current UTC date; missing `match.remote` (port-only
  entries are refused); unparseable IP/CIDR; an `allow` entry with
  `port == 53` (DNS is never allow-listable — tunnels ride the
  legitimate resolver); an `allow` network broader than /24 (IPv4)
  or /64 (IPv6); an `ioc` network broader than /16 (IPv4) or /48
  (IPv6); any 0.0.0.0/0-style "everything" network; more than 200
  allow entries. `expires == today` is still valid at load.
- **Match semantics:** a decision MATCHES an entry when the entry's
  `remote` network contains EITHER endpoint IP of the decision's
  `attrs`, AND (no port given OR the decision's SERVICE port equals
  it — the service side is the lower numeric port, the same identity
  law as `nids.correlation._pair_identity`, so a request flow and its
  response match the same entry), AND the protocol matches
  (`tcp`="6", `udp`="17"; `any` wildcards). Unparseable/placeholder
  endpoints never match.
- **The two mechanisms (separate):**

  | Rule | Applies to | Effect | Never |
  |---|---|---|---|
  | `allow` | `route == uncertain AND verdict == normal` | `triage_route = confident_normal` | changes an `attack` verdict: an attack on an allow-listed destination writes the `allowlisted_attack` tag and keeps its route — it stays visible and its detector incident still forms |
  | `ioc` | any scored decision (error/fused-null decisions are skipped) | `triage_route = confident_attack`; an incident forms | mutates the original record |

- **IOC-first precedence:** ioc entries are evaluated before allow
  entries (known-bad wins); an ioc match on a decision that also
  matches an allow entry is an ioc conversion.
- **IOC incident copy:** for an ioc match whose raw verdict is NOT
  already `attack`, the runtime submits a SHALLOW COPY of the record
  to the aggregator with `verdict="attack"`, `reason="ioc_match"`,
  `route="confident_attack"` — the aggregator groups by canonical
  reason, so an ioc incident (signature `ioc_match`) never merges
  with a detector incident. For a raw verdict already `attack` no
  copy is submitted (the detector incident already exists). `rec` is
  never mutated.
- **Expiry:** every entry MUST carry a future-dated `expires`. During
  a run, an entry whose `expires` is before the decision's own
  wall-clock UTC date is ignored (never applied) and its id is
  recorded once in `expired_warned`; the first ignore emits ONE
  loop event `{"type": "triage_entry_expired", "rule_id", …}`.
- **triage.jsonl record** (one line per CHANGED decision only;
  unchanged decisions produce no line): `{"type": "triage", "key",
  "ts", "rule_id", "kind", "raw_route", "raw_verdict",
  "triage_route", "tag" (only when present), "runtime_version"}`.
- **Counters and reporting:** per-entry hit counters (a hit = the
  entry produced a change: conversion, ioc conversion, or
  allowlisted_attack tag) and the `allowlisted_attack` counter live
  in `TriageRules`; the final `live_report.json` gains a `"triage"`
  block `{"enabled": true, "entries", "allow_entries", "ioc_entries",
  "hits": {id: n}, "allowlisted_attack", "expired_ignored": [ids]}`
  ONLY when the layer is enabled — disabled runs carry no `triage`
  key.
- **Offline validation:** `python3 -m nids.cli triage-sim --triage
  FILE --runs ROOT [--json]` streams the recorded runs (immediate
  `run-*` children of ROOT plus a loose root decisions.jsonl),
  deduplicates flow keys per run (first line wins — old runs contain
  duplicate emissions), lists runs whose only decisions file is
  `decisions.jsonl.gz` as skipped, and reports per rule: kind,
  matched decisions, conversions to confident_normal /
  confident_attack, allowlisted_attack tags, runs matched; and
  totals: decisions, uncertain, uncertain+normal, converted counts
  with their % of uncertain (allow) and of uncertain+normal (ioc).
  Read-only: it never writes anything. Run triage-sim BEFORE enabling
  any entry.

### 8.1 Incident syslog sink (V1.10)

Optional egress of closed incidents to the LOCAL syslog daemon
(`nids/sink.py`; spec:
`docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md`
section 5 B6). **OFF by default**: with no `--syslog PATH` on
`live`/`replay` no socket is touched, no message is sent, no sender
thread exists, and every output — including the exact
`live_report.json` key set — is byte-identical.

- **One message per closed incident** (any `close_reason`): the
  aggregator forwards the closed record through its additive
  `on_close` hook AFTER the incidents.jsonl line is on disk; the
  message body is EXACTLY that record, serialized with
  `json.dumps(record, sort_keys=True)`, sent via
  `logging.handlers.SysLogHandler(address=PATH)` at facility
  `LOG_USER`, level `WARNING` (PRI `<12>` — an incident is an alert
  the operator must notice; ERROR/CRITICAL are reserved for the
  sink's own failures).
- **Never blocks or fails detection** (binding): `submit` runs under
  the aggregator's lock and only enqueues — non-blocking, O(1), no
  encoding, no I/O, never raises; JSON serialization and the syslog
  send happen on the sink's single daemon sender thread; the
  aggregator additionally swallows any sink exception. The
  incidents.jsonl record is byte-identical with and without the sink.
- **Bounded queue, drop-oldest:** cap 1,000 (`queue_cap`); when full
  the OLDEST queued incident is dropped and counted (`dropped`). A
  dead or slow syslog socket can therefore lose forwarding evidence
  (counted, never silent in the report) but can never grow memory or
  stall detection. Handler exceptions are counted (`send_errors`),
  never propagated, and the sender keeps running.
- **Startup refusal:** `--syslog PATH` is validated/constructed
  BEFORE the scorer load and any run-dir allocation (same law as
  `--triage`) — an unusable socket (missing path, dead daemon) prints
  `nids: invalid --syslog: <reason>` to stderr and exits 2, starting
  nothing. (Note: since Python 3.13 SysLogHandler swallows connect
  errors at construction, so the factory probes the socket itself.)
- **Bounded shutdown:** at run end (after the aggregator's
  `end_of_run` flush, so every close is forwarded) the sink drains
  its queue and stops within a bounded timeout — a hung syslog
  target delays shutdown by at most that timeout, never forever.
- **Reporting:** the final `live_report.json` gains an
  `"alert_sink"` block ONLY when the sink is enabled (disabled runs
  carry no `alert_sink` key):
  `{"enabled": true, "target": PATH, "queue_cap": 1000, "sent": n,
  "dropped": n, "send_errors": n, "pending_at_stop": n}`
  (`pending_at_stop` = queue length at the moment stop was
  requested).
- **Webhook/remote egress is out of scope** for this version: the
  local syslog socket is the only supported target.

### 8.2 Incident gate (V1.10)

Post-detection incident gate (`nids/gate.py`; spec:
`docs/superpowers/specs/2026-10-06-incident-gate-proposals.md`).
Decides which ALREADY-EMITTED attack decisions are turned into
incidents; it never changes a score, a verdict, a route or a line of
`decisions.jsonl` (the detector stays frozen — spec §2). **OFF by
default**: with no gate flag on `live`/`replay` no gate exists,
`gate.jsonl` is never created, and every output — including the exact
`live_report.json` key set — is byte-identical.

- **Rules** (enabled per flag; owner decisions D37/D38, approved
  2026-10-06):
  - **D37 `--gate-mm-floor X`** — a multimodz-ONLY decision
    (`fusion_pred` true AND `core_alert` false, defined from the
    scorer signals so a degraded-teacher run whose reason becomes
    `degraded_escalation` behaves identically) whose `fused` is below
    the corroboration floor X is not submitted to the aggregator.
    `0 < X <= 0.97` — the 0.97 value is a HARD CEILING, not a
    suggestion: benchmark S1 `W12:DoS-Slowloris` survives as a single
    multimodz-only decision at 0.987 and live dnscat2 reaches down to
    0.9747. Owner decision D37: X = 0.90.
  - **D38 `--gate-mcast`** — an attack decision whose `attrs.dst_ip`
    parses as IPv4 multicast (`224.0.0.0/4`), IPv6 multicast
    (`ff00::/8`) or the limited broadcast `255.255.255.255` is not
    submitted to the aggregator. Unparsable/missing `dst_ip` never
    matches; the directed-broadcast `x.x.x.255` heuristic is
    deliberately NOT included (owner decision D38 — `.255` is a valid
    host on any subnet wider than /24). Blind spot, stated plainly:
    attacks carried TO a multicast/broadcast address produce no
    incident (Responder-style poisoning answers its victims over
    unicast and stays fully gated by the normal path — spec §4).
  - **Precedence:** when BOTH rules match one decision, D38 (mcast —
    the address-class rule) is reported; the order is fixed and
    deterministic.
  - **Always bypass:** triage IOC copies (`reason == "ioc_match"` —
    known-bad wins) never pass through the gate, nor does an ATTACK
    decision that triage matches as `ioc` (it gets no copy, so
    withholding it would leave the known-bad flow with no incident;
    triage runs before the gate for this — review fix 2026-10-07;
    `gate-sim --triage FILE` mirrors it). The gate applies ONLY to
    `verdict == "attack"` decisions.
- **Modes** (`--gate-mode {shadow,enforce}`, default shadow):
  - **shadow** (default): every decision is still submitted —
    incidents are unchanged; each matched decision gets ONE line in
    `gate.jsonl` as would-drop evidence.
  - **enforce**: matched decisions are withheld from the aggregator —
    the ONLY effect. The decision line keeps `verdict: "attack"`, the
    correlation channel still sees every decision, triage still runs,
    and the syslog sink only ever sees incidents that formed.
    Would-drop decisions never appear in `nids.cli queue` (the queue
    stays uncertain-only — owner decision).
- **Startup refusal** (same law as `--triage`/`--syslog`): the gate is
  constructed BEFORE the scorer load and any run-dir allocation; an
  invalid value prints `nids: invalid --gate-...: <reason>` to stderr
  and exits 2, starting nothing. Refused: `mm_floor` not a finite
  float with `0 < mm_floor <= 0.97` (0, negative, NaN, inf, > 0.97);
  `--gate-mode` values other than `shadow|enforce`; a bare
  `--gate-mode` with no rule flag (a mode without a rule silently does
  nothing — refused so no operator walks away believing a control is
  active). No rule flag = the gate is disabled.
- **gate.jsonl record** (one line per MATCHED decision only; never
  created when the gate is off or nothing matched):
  `{"type": "gate", "key", "ts", "rule", "reason", "mode", "fused",
  "dst_ip", "dst_port", "runtime_version"}`. It is A4 evidence and is
  in `ARCHIVE_FILES`.
- **Reporting:** the final `live_report.json` gains an
  `"incident_gate"` block ONLY when the gate is enabled (disabled runs
  carry no `incident_gate` key — the same byte-identical-when-off law
  as `triage`/`alert_sink`):
  `{"mode", "rules": {"mm_floor": X|null, "mcast": bool},
  "would_drop"|"dropped": {"mm_floor": n, "mcast": n},
  "evaluated_attacks": n}` — `would_drop` in shadow, `dropped` in
  enforce.
- **Offline validation:** `python3 -m nids.cli gate-sim --runs ROOT
  [--mm-floor X] [--mcast] [--json]` streams the recorded runs (the
  triage-sim run universe and dedup law; `.gz`-only runs listed as
  skipped), applies the gate exactly as the runtime would, and replays
  each run's deduped attack decisions through the REAL
  `AlertAggregator` twice — ungated vs gated-withheld — inside a
  throwaway temp dir. Reports per run and totals: attack decisions,
  would-drops per rule, incidents ungated → gated with the reduction
  %, and the per-rule top-10 would-drop `(dst_ip, dst_port)` services
  for owner review. Read-only: nothing is ever written under `--runs`.
  At least one of `--mm-floor`/`--mcast` is required (exit 2
  otherwise). Run gate-sim BEFORE enforcing anything (spec §6).

### 8.3 Capture interface selection (V1.10)

The live capture follows the interface that carries the IPv4 default
route (`nids/netiface.py`) instead of a pinned name — interfaces
change (Wi-Fi ↔ USB Ethernet), and a pinned `-i` keeps capturing an
idle link (the service ran on `wlp0s20f3` while the traffic moved to
`enp0s20f0u4u4`).

- **Selection rule** (`nids.netiface`; the SAME law in the CLI, the
  runtime follow watcher and the root Suricata dispatcher):
  parse `/proc/net/route` for IPv4 default routes (`Destination`
  `00000000`, `RTF_UP` flag set); the LOWEST metric wins, ties are
  broken by interface name; virtual/container interfaces `lo`,
  `docker*`, `br-*`, `virbr*`, `veth*`, `vnet*` and VPN tunnels
  `tun*`, `tap*`, `wg*`, `tailscale*`, `zt*` (review fix 2026-10-07)
  never qualify;
  nothing qualifying → `None` (never an error).
- **`-i auto`** (`nids.cli live`): the interface is resolved AFTER
  the scorer load (fresh choice) and BEFORE any run-dir allocation.
  Nothing resolvable prints `nids: -i auto: no default-route
  interface` to stderr and exits 2, starting nothing — systemd's
  `Restart=on-failure` retries until a link carries the route. An
  explicit `-i NAME` behaves exactly as before.
- **`--iface-follow-s N`** (float; default 30 with `-i auto`,
  refused exit 2 without it or when negative/NaN/infinite, 0
  disables): a daemon watcher
  re-resolves every N seconds; a DIFFERENT non-`None` interface on
  **2 consecutive checks** (debounce — one flap never switches; a
  `None`, e.g. both links down, never switches and resets the
  debounce) writes ONE loop event
  `{"type": "iface_changed", "from", "to", "runtime_version"}` and
  sets the run's stop event, so the run shuts down through the normal
  clean path (final `live_report.json` + `latest.json` pointer) and
  `cmd_live` returns **exit code 75** — the systemd restart lands on
  the new interface.
  Under `-i auto` a capture producer that DIED without an operator
  stop (`live_report.json` `ingest.producer_exited == true` — e.g. the
  USB adapter unplugged before the debounce confirmed a move) also
  returns **exit 75**, so systemd re-resolves instead of leaving the
  service stopped (review fix 2026-10-07; explicit `-i` unchanged).
- **Evidence:** every live run writes ONE loop event
  `{"type": "iface_selected", "iface", "mode": "auto"|"explicit",
  "runtime_version"}` at run start; `-i auto` runs add a `"capture"`
  block to `live_report.json`
  `{"iface", "mode": "auto", "follow_s", "switched_to": <iface|null>}`.
  An explicit `-i` run keeps `live_report.json` byte-identical to the
  pre-V1.10 contract (the same optional-block law as
  `triage`/`alert_sink`/`incident_gate`).
- **Doctor** (`nids.cli doctor --out ROOT --eve PATH`): when both are
  given and the active run carries an `iface_selected` event, a
  `teacher_iface` item reports whether the teacher watches the same
  interface: the LAST ~2,000 eve.json records (seek from the end,
  bounded memory) are counted per `in_iface`; **PASS** when the
  dominant interface equals the run's capture interface AND the
  newest eve event is < 120 s old; **WARN** otherwise (the observed
  interfaces and the age are reported). Existing doctor items,
  `degraded_reasons` and `runtime_readiness` are unchanged; a
  pre-V1.10 run adds no item.
- **Suricata follower (root, owner-installed):**
  `service/suricata-iface-dispatcher.sh` is a NetworkManager
  dispatcher hook (`/etc/NetworkManager/dispatcher.d/90-suricata-iface`)
  that applies the SAME selection law to the teacher: on `up`,
  `down`, `dhcp4-change`, `connectivity-change` it recomputes the
  default interface (`ip -4 route show default`, same exclusions) and,
  when `$OPTIONS` (`/etc/sysconfig/suricata`) carries a different
  `-i` token, replaces ONLY that token (flags like `--user suricata`
  are kept), writes atomically (tmp + mv, one-time `.orig` backup)
  and restarts `suricata`. Idempotent: unchanged or unresolvable →
  no-op; logs via `logger -t suricata-iface`.
  **HOME_NET follower (opt-in, 2026-10-15):** when the sysconfig file
  carries a line `NIDS_HOME_NET=self` (read as text, never sourced),
  the hook also keeps exactly one `--set
  vars.address-groups.HOME_NET=[a,b,...]` token in `$OPTIONS` equal to
  the IPv4 addresses of the selected interface (`ip -4 -o addr show dev
  IFACE`, in that order), replacing its value or appending the pair when
  absent; a difference in the interface OR in that value rewrites +
  restarts (once); an interface without IPv4 leaves the token
  untouched. Without the line the behaviour above is byte-identical.
- **Pre-flight:** `python3 -m nids.cli iface` prints the resolved
  interface (exit 1 with a message when none resolves).

### 8.4 Explainable detections (XAI, V1.10)

Opt-in explanations over the FROZEN detector (`nids/explain.py` live,
`nids/xai.py` offline; spec:
`docs/superpowers/specs/2026-10-07-xai-design.md` §5–§7). Nothing here
changes a score, a percentile, a verdict, a route, a threshold or a
model; every emitted JSON number is finite (non-finite serializes as
`null`); no scikit-learn private attribute is ever read.

- **`--explain` (replay/live, OFF by default):** with the flag, every
  ATTACK decision gains an exact `"explanation"` block (spec §5.2):
  `method` `"native-v1"`, `drivers` (the five detector percentiles,
  4 dp), `fused_terms` (the four weighted core terms — they sum to
  `fused`), `multimodz` (`alarm`, `cluster`, top-3 features by |z|
  with the RAW `value`, the cluster's `normal` and
  `cluster_constant`), `ood_features` (first 5 out-of-range),
  `feature_attribution` `"offline"` (pointer to `nids.cli explain`)
  and a one-sentence deterministic `summary`. Without the flag every
  output — `decisions.jsonl`, `incidents.jsonl`, `live_report.json`
  (minus `generated`) — is byte-identical to pre-XAI. The explainer
  never raises into `handle_flow`: any failure writes
  `{"method": "native-v1", "error": "<Type>"}` and the decision is
  kept, counted in the report block.
- **Incident roll-up (spec §5.3):** the aggregator keeps bounded
  counters per open incident over explained decisions (multimodz
  top-1 names, ≤ 16 distinct then `"_other"`; ood names; max driver
  percentiles) and closes with `"explanation"`: `explained`,
  `multimodz_top` / `ood_top` (≤ 3 entries each), `drivers_max`,
  `summary`. HARD CAP: `len(json.dumps(e).encode("utf-8")) <= 600`
  bytes (the syslog sink forwards the whole incident record).
  Truncation order, until it fits: drop `ood_top` entries from the
  tail → drop `multimodz_top` entries from the tail → cut `summary`
  on a UTF-8 character boundary with a trailing `"…"` → drop
  `drivers_max` entries from the tail → cut `summary` again (adversarial
  feature names can sit inside the summary itself); `"truncated": true`
  whenever any step ran (its own bytes count toward the cap). The
  result is always valid JSON within the cap. An incident with no explained decision carries
  no `explanation` key.
- **`live_report.json`:** gains `"explain": {"enabled": true,
  "explained": N, "errors": N, "latency_ms": {"p50", "p95"}}` ONLY
  when the flag is given (latency measured around the explainer call
  only; scoring latency unchanged).
- **`nids.cli explain` (offline, READ-ONLY; spec §6):** grouped
  permutation Shapley over the 7 pinned feature families;
  attribution function = the D28 fused score computed with the
  BATCHED `score_matrix` over the detector's OWN training rows (the
  `fit_Xs` adapter); `N_PERM = 256` seeded permutations × 16
  background rows; per family `phi ± 1.96·SE` with adjacent
  `order unresolved` marking; an additivity check
  (`|Σphi − (fx − baseline)| < 1e-9`); a nearest-normal description
  of the top family (descriptive, never attribution); a faithfulness
  sanity check (never changes a verdict or an exit path).
  - **What the numbers mean (stated in every output):** each family
    value `phi` is that family's Shapley share of ONE pinned
    attribution function — the change in that function's output from
    its baseline to this flow. It describes how the frozen model's
    score responds to the flow's features; it does not prove the true
    cause of an attack, and it says nothing about features the model
    never sees.
  - **Batch vs live:** `f` is the batched `score_matrix` fused score;
    BLAS row-position rounding can move an ECDF percentile by a step,
    so outputs report BOTH the batch attribution value `fx` and the
    RECORDED live `fused`, and their difference; the explanation is
    of `fx`, as stated.
  - **Single mode:** `explain --run DIR (--key KEY | --incident
    INC-ID) [--per-detector] [--json]` — one decision, or an
    incident's first 20 decision keys with pooled family values
    (mean phi, se = sqrt(Σse²)/n). `.gz`-archived runs are read
    transparently; duplicate keys resolve to the FIRST emission.
  - **Global mode (spec §6.5):** `explain --runs ROOT --global
    [--sample N] [--by service|reason] [--json]` — reservoir-samples
    N (default 200) attack decisions WITH a usable `x_raw`
    (59 features) across the corr-sim run universe (same
    universe/dedup law as the sims: immediate `run-*` children, any
    other immediate directory holding `decisions.jsonl`, the root
    itself; `.gz`-ONLY runs are listed as skipped and never read),
    pinned seed; reports the top 15 groups by count (`service` =
    `dst_ip:dst_port/proto`, or `reason`): count, pooled family
    `phi ± CI95`, an exact multimodz top-1 tally and the faithful
    fraction.
  - **Refusals (exit 2, BEFORE the scorer load / any heavy work):**
    unknown key/incident; missing or wrong-length `x_raw` ("run was
    not recorded with --record-features" / "58 != 59"); `--key` and
    `--incident` together or neither in single mode; `--global`
    without `--runs` (or with `--run`/`--key`/`--incident`/
    `--per-detector`); `--runs` without `--global`; `--sample` < 1;
    `--runs` not an existing directory; an empty readable universe.
  - **Exit codes:** 0 success; 1 additivity failure (the report is
    printed first); 2 refusal.
  - **Read-only:** nothing is ever written under `--run`/`--runs`;
    all seeds pinned — identical input gives byte-identical output.

### 8.5 Rule channel and advisory D28 (delta 24, 2026-10-13)

Product change list items 1-5. Opt-in per run (`--rules`); without it
every output is byte-identical to the previous release.

- **multimodz (item 1).** `models/d28_fusion.json` sets
  `specialists.multimodz.status = "disabled"` (manifest `amendment`;
  weights/taus unchanged). The model is still fit and
  `detector_context.multimodz` still reported; `specialist_alarms.
  multimodz` is always false and never makes `verdict` attack.
- **Suricata (items 3-4).** Every eve alert the teacher tails is offered
  to the channel. It passes when severity <= 2, sid not in {2027757
  (.to TLD), 2034636 (SimpleHTTP banner)}, signature not `ET INFO` /
  `ET POLICY` / `SURICATA …`, category not *Potential Corporate Privacy
  Violation* (`nids/rules.py` constants). The dnscat2 local rules
  (SIDs 9000001-9000002, `deploy/suricata/local-nids.rules`; the
  lab-only skynet.test IOC 9000003 is not deployed) are
  installed into Suricata by `deploy/suricata/install-rules.sh` (root,
  once), with `deploy/suricata/disable.conf` removing the INFO/POLICY
  groups at the source.
- **Zeek (item 5).** `--zeek-notice PATH` tails a Zeek JSON notice.log
  (`service/zeek-notice.service`: dumpcap | zeek with
  `deploy/zeek/nids-notice.zeek`, notice.log only, flushed per notice,
  separate from the zeek-recorder). Notes passed: `Scan::Address_Scan`,
  `Scan::Port_Scan`, `SSH::Password_Guessing`, `FTP::Bruteforcing`.
  Outbound web (80/443/8080/8443 from a local scanner to external hosts)
  is not an address scan.
- **Stale alerts.** Live runs drop alerts older than run start − 300 s
  (the eve.json backlog never re-opens incidents); replay accepts all.
- **Evidence.** `rule_alerts.jsonl` — one line per ACCEPTED alert
  (`type: rule_alert`, `reason` `suricata:<sid>` | `zeek:<note>`,
  `attrs`, `rule {engine,id,msg,severity,category}`). Rejections are
  counted only. Report block `rules`: per engine `seen` / `accepted` /
  `rejected{…}`, `d28_role`, `zeek_notice`, `zeek_tail_errors`, `policy`.
- **Incidents.** Accepted alerts enter the §5 aggregator as attack
  records (group key src, dst — `*` for an address scan —, reason,
  protocol; `score` is null). Rule incidents gain `rule` (last seen rule
  identity) and `d28_advisory {role, priority, max_fused, n_scored,
  lookup}`: the max fused of D28 decisions (fused >= tau_norm) for the
  same pair (or scanner host) within ±120 s of the incident; priority
  `high` (>= tau_deployed) | `medium` (>= tau_norm) | `none`.
- **`--d28-role advisory` (item 2).** D28 attack decisions are still
  scored, explained and written to `decisions.jsonl` (verdicts
  unchanged) but are never submitted to the aggregator: no incident is
  opened by D28 alone. `alerting` (default) keeps D28 incidents and adds
  rule incidents beside them. advisory without `--rules`, or
  `--zeek-notice` without `--rules`, refuses to start (exit 2).
- **Known limit.** In replay with `--d28-role alerting`, rule alerts are
  submitted after the decisions (the eve tail), behind the aggregator's
  event-time watermark, so a rule group may split into several
  incidents. advisory replays and live runs are not affected.

## 10. Application log (V1.11)

Every `nids` subcommand emits leveled, module-named application logging
(stdlib `logging`; spec:
`docs/superpowers/specs/2026-10-11-application-logging-design.md`).
**App logs never alter a score, verdict, route or any other run file.**

- **stdout/stderr split:** records go to **stderr** as one console
  line per record (`HH:MM:SS.mmm LEVEL logger event msg k=v` —
  journald under systemd) and, once a run dir exists, to the JSON
  file below. stdout of every command is unchanged. Contract refusal
  prints (`nids: invalid --…: <reason>`, exit 2) stay verbatim
  stderr `print()`s — they are program output, not log records.
- **File & rotation:** `<run_dir>/app.jsonl` — one JSON object per
  line, UTF-8, `sort_keys=True` — rotated at `--log-file-max-mb`
  (default 50 MB) with up to `--log-file-backups` kept
  (`app.jsonl.1` … `app.jsonl.5`). Commands that never get a run dir
  (`status`, `doctor`, `verify`, `iface`, the sims, `explain`,
  `evaluate`, `queue`) log to stderr only. Records emitted before the
  attach are buffered (capped at 10 000) and flushed into the file,
  so it contains the full startup story; with `--no-log-file` no file
  is ever created. The last line of every run is a `logsetup.shutdown`
  record carrying the `dropped` total (records lost to queue
  overflow — callers never block).

### 10.1 Record schema (v1)

| Field | Type | Always | Meaning |
|---|---|---|---|
| `ts` | string | ✓ | ISO-8601 UTC with ms, `2026-10-11T04:29:00.123Z` |
| `level` | string | ✓ | `DEBUG` `INFO` `WARNING` `ERROR` `CRITICAL` |
| `logger` | string | ✓ | Dotted module name, e.g. `nids.capture` |
| `msg` | string | ✓ | Human-readable message (already %-formatted) |
| `event` | string | ✓ | Stable machine key, e.g. `capture.started`; defaults to `logger` + `.log` when not given |
| `app` | string | ✓ | `nids` or `engine` |
| `run_id` | string\|null | ✓ | Run id once attached, else `null` |
| `mode` | string\|null | ✓ | `live` / `replay` / `engine` |
| `pid`, `thread` | int, string | ✓ | Process id, thread name |
| `schema` | int | ✓ | `1` |
| `exc` | object | on error | `{type, message, traceback}` |
| *extra* | any | optional | Structured fields, e.g. `iface`, `pps`, `queue_depth`, `elapsed_ms`, `flow_key` |

Non-JSON-serializable extras are rendered with `repr()`; the formatter
never raises (a formatting failure produces a minimal fallback record).

### 10.2 Level semantics

- **CRITICAL** — the process is about to exit abnormally.
- **ERROR** — an operation failed and data/visibility was lost (with traceback).
- **WARNING** — degraded but continuing (fallback used, drop, retry, slow).
- **INFO** — lifecycle and low-rate state changes (≤ ~1 record/10 s steady state).
- **DEBUG** — internal steps, decisions, timings, periodic detail.
- **TRACE** (logger `nids.flow.trace`, off unless `--log-trace`) —
  one record per flow/decision.

### 10.3 Flags (every subcommand, via a shared argparse parent)

| Flag | Env fallback | Default | Effect |
|---|---|---|---|
| `--log-level LEVEL` | `NIDS_LOG_LEVEL` | `INFO` | Level for all `nids.*` loggers |
| `--log-debug a,b,c` | `NIDS_LOG_DEBUG` | — | Force listed loggers (prefix match) to DEBUG |
| `--log-trace` | `NIDS_LOG_TRACE=1` | off | Enable per-flow `nids.flow.trace` records |
| `--log-file-max-mb N` | — | `50` | Rotation size |
| `--log-file-backups N` | — | `5` | Rotated files kept (`app.jsonl.1` … `.5`) |
| `--no-log-file` | — | off | stderr only |

Precedence: CLI flag > env var > default. An invalid level is a
startup refusal (`nids: invalid --log-level: <reason>`, exit 2)
before anything starts. The service unit pins `--log-level INFO`
explicitly (§8.3 ExecStart) — one place to flip to DEBUG.
