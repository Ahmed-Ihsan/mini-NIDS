# Temporal / Event Correlation Layer — Design (V1.9, Step 3)

Date: 2026-09-19
Status: **approved (owner-approved design sections, this session), ready for implementation planning**
Parent specs: `2026-09-19-alert-aggregation-design.md` (Step 1),
`2026-09-19-aggregation-evaluation-design.md` (Step 2)

---

## 1. Goal

Close the two measured gaps that Step 2 proved live upstream of the
aggregator, without touching a single verdict:

- **FN side (measured):** a real-topology port sweep scored `normal` on
  6,894/6,896 flows — the per-flow D28 contract cannot see sweep volume.
  On D27/S1 the same failure misses W1/W7 (PortScan): 202 flows to 200
  distinct dst ports inside 0.03–0.07 s, zero attack decisions.
- **FP side (measured):** substrate/interactive traffic produces FP-dense
  incidents (incident precision 0.002–0.08 on D27; baseline sessions
  15/15 and 20/20 FP in the live record).

Step 3 adds a **post-detection correlation channel**: additive correlation
events + incident pattern tags + a distilled SOC-facing stream. The
frozen-detector invariants hold verbatim: no verdict is created, altered,
or suppressed at the decision level; `decisions.jsonl` and `incidents.jsonl`
remain complete evidence streams.

## 2. Non-goals (pinned)

- NO change to D28, weights, thresholds, feature contract, scoring path.
- NO verdict flipping or re-routing — the channel is additive only.
- NO deletion from `incidents.jsonl` — suppression means "not promoted to
  the distilled channel", never removal.
- NO generic rule engine (YAGNI): exactly two mechanisms (§4, §5).
- NO parameter sweep of the channel constants (§8) — same discipline as
  Step 2 §2.
- NO new dependencies: Python stdlib only.
- NO S4; D27 acceptance on S1/S2/S3 only (live docker-bridge re-run is a
  documented demonstration, not a gate).

## 3. Architecture

- New module `nids/correlation.py` (provenance header, `origin: new —
  V1.9 post-detection correlation layer`), containing:
  - `SweepCorrelator` (D29) — consumes EVERY decision line.
  - `BackgroundTagger` (D30) — consumes CLOSED incidents.
  - `CorrelationChannel` — owns `correlation.jsonl`, the id sequences,
    and a `threading.Lock` around file appends (incident closes run
    under the aggregator's lock; decision submits under the channel's).
  **Thread-free by design (amendment, 2026-09-19):** the shipped
  `AlertAggregator` itself runs no sweeper thread — closes are
  opportunistic inside `submit()` plus `stop_flush()` (aggregation.py
  "closing" section). The channel follows that REAL sibling pattern:
  all state transitions are event-driven and event-time, giving byte-
  deterministic replay with zero wall-clock coupling. Wall-clock is
  never a source of truth.
- All window math is **event-time** on `rec["ts"]` (epoch seconds,
  `str(float)`) — replay determinism as in Step 1 §6.
- Per-decision work is O(1) amortized (deque prune + set insert), same
  budget discipline as the aggregator.

## 4. D29 — SweepCorrelator

Input scope: **every** decision record (attack + normal + uncertain) —
this is the necessary condition for detecting sweeps the detector called
normal (the measured 6896-flow case).

- **Vertical key** `(src_ip, dst_ip, protocol)`: counts DISTINCT
  `dst_port` values in a sliding event-time window `T_v` (deque of
  `(ts, port)` + lazy prune at `ts < watermark - T_v`).
- **Horizontal key** `src_ip`: counts DISTINCT `dst_ip` values in `T_h`,
  same mechanics.
- **Fire (amended, 2026-09-19 — deferred-quiet emission):** a key whose
  distinct count reaches its threshold becomes ARMED; it emits ONE
  `sweep_event` when it goes quiet for `QUIET_S` (event-time), or when
  its emission period (`T_V`/`T_H`) expires while still armed, checked
  opportunistically on every decision and at `stop_flush`. This is what
  makes the event carry the FULL burst evidence (§6 example:
  n_decisions 202 / n_distinct_ports 200) instead of a threshold-
  crossing prefix, with unchanged determinism (event-time only).
- **Cooldown (pinned):** after emitting, the key is silent for its
  window period (`T_V` vertical / `T_H` horizontal, event-time from the
  emit); the next threshold crossing after cooldown arms a NEW event
  (episode semantics — mirrors incident re-open).
- **Recorded evidence per event:** contributing decision count, distinct
  count reached, `verdict_mix` over contributing decisions
  (`attack/normal/uncertain`), `decision_keys` capped at 256 with
  `keys_truncated` (matching fuel for §9), `sample_ports` capped at 64,
  `first_ts`/`last_ts`.
- Isolation properties (by construction, verified in tests and by the
  measured D27 shapes): WebScan (≈6,600 flows, 3–4 distinct ports) never
  fires; DoS-Slowloris (3 ports) never fires; the 200-port/0.07 s
  PortScan bursts fire immediately.

## 5. D30 — BackgroundTagger

Input scope: closed incidents, via a new optional callback —
`AlertAggregator(..., enrich=None)`; when provided, `enrich(incident)` is
called BEFORE the incident line is written and its returned dict is merged
into the record (additive, `None` default keeps aggregator behavior and
existing record shape byte-identical). `CorrelationChannel.enrich_incident`
implements the tagger.

Per `group_key` (identical identity law to the aggregator: `src|dst|
signature|proto`), two v1 pattern rules — a tag records the FIRST rule
that matches:

1. `burst_repeat`: at close with `last_seen = t`, the group has ≥ `N_bg`
   incidents with `last_seen ∈ [t − W_bg, t]` → `background_suspect`.
2. `long_persistent`: `t − first_incident_first_seen(group) ≥ L_bg` → tag.

Measured grounding: S1's 6,623 unmatched incidents come from a recurring
substrate (≈1.8 incidents/s over an hour from the same sources), while
true-attack incidents are short isolated bursts (1–2 per group; the
repeating Web-Patator pair W4/W11 ~200 s apart deliberately stays below
`N_bg`).

Incident enrichment added by the channel (only when `enrich` is wired):

```json
"correlation": {"background_suspect": true,
                 "rule": "burst_repeat|long_persistent",
                 "sweep_event_ids": ["COR-000001"]}
```

`sweep_event_ids` lists events sharing the incident's src_ip whose
`[first_ts, last_ts]` overlaps `[first_seen, last_seen]` (empty list when
none — O(E) scan per close, event counts are small).

## 6. Output contracts

Two artifacts, never a third:

1. **`incidents.jsonl` — complete, forever.** Only the additive
   `correlation` object (§5) may appear, and only when the channel is
   wired. Existing consumers see one new key; nothing else moves.
2. **`correlation.jsonl`** — the distilled SOC-facing channel; one JSON
   line per record:

```json
{"type": "sweep_event", "event_id": "COR-000001",
 "kind": "sweep_vertical|sweep_horizontal",
 "src_ip": "…", "dst_ip": "…|null", "protocol": "…",
 "first_ts": 0.0, "last_ts": 0.0,
 "n_distinct_ports": 200, "n_distinct_ips": null,
 "sample_ports": ["…"], "n_decisions": 202,
 "verdict_mix": {"attack": 0, "normal": 202, "uncertain": 0},
 "decision_keys": ["…"], "keys_truncated": false,
 "runtime_version": "V1.9"}

{"type": "background_tag", "tag_id": "TAG-000001",
 "incident_id": "INC-000123", "group_key": "…",
 "rule": "burst_repeat|long_persistent", "ts": 0.0}
```

**Distilled consumer rule (documented in CONTRACTS §7):** the SOC view is
`correlation.jsonl` ∪ {incidents with `background_suspect != true`}.
Suppression is non-promotion; `background_tag` records are the audit trail
of what was demoted and why.

`live_report.json` gains an additive `"correlation"` summary:
`{"sweep_events": N, "background_tags": M, "params": {...}}`.

## 7. Pipeline integration

- `Pipeline.handle_flow`: after the existing decision append and
  aggregator submit → `self.correlation.submit(rec)` for EVERY decision.
  Scoring path untouched.
- `AlertAggregator`: gains optional `enrich` kwarg (§5). Absent → byte-
  identical behavior (existing tests keep passing unchanged).
- `run_common_tail`: `correlation.stop_flush()` — idempotent; drains
  state, closes the file, returns the §6 summary for the report.

## 8. Parameters (pinned constants; derivation documented, NO sweep)

| Const | Value | Derivation (measured) |
|---|---|---|
| `T_V`, `T_H` | 60 s | aligns with the aggregator's window grammar |
| `K_V` | 50 distinct dst ports | substrate touches ~5–10 services/min ≪ 50 ≪ measured PortScan 200 ports/0.07 s |
| `K_H` | 50 distinct dst IPs | normal hosts touch far fewer peers/min; sweeps (ping/scan) exceed it |
| `N_BG` | 5 incidents | true-attack groups produce 1–2; substrate groups far exceed |
| `W_BG` | 600 s | S1 substrate recurs across the full hour |
| `L_BG` | 1800 s | half the 1-hour substrate session |
| `QUIET_S` | 5 s | burst-quiescence before a crossed key emits (§4) |

These are operational constants of a NEW post-detection channel (the
frozen-thresholds rule is not engaged — same argument as the aggregator's
gap/lifetime). Because they ARE detection-bearing for this channel,
changing any of them requires an owner-approved spec amendment — louder
than the Step 1 constants.

**Margin-validation guard (implementation-plan task, not a sweep):**
before first measured run, the substrate's max distinct dst ports per
(src, dst) in any 60 s is measured from the existing S1 run decisions and
recorded. If the measured bound reaches `K_V`, STOP — owner amendment
required; a silent retune is a defect.

## 9. Evaluation harness (extends `nids/evaluation.py`)

Same command, fixtures, and SHA-pinning discipline as Step 2; per run dir
the harness reads `correlation.jsonl` (missing file → null section + note,
never a crash — backward compatible with old runs).

- **Event↔window join (one law):** event E matches window W IFF
  `∃ k ∈ E["decision_keys"]: k ∈ W["keys"]` (bidirectional, reusing the
  Step 2 key law) AND `[E.first_ts, E.last_ts] ∩ [W.start − tol,
  W.end + tol] ≠ ∅`. (D27 is loopback — IP-side joins are degenerate;
  the decision-key join is exact. No S1 event truncates at 256 keys:
  measured max 202.)
- **New metrics (per scenario), additive to the Step 2 schema:**
  - `sweep_class_windows`: windows whose `class == "PortScan"`.
    WebScan is deliberately excluded — it is a single-port rate scan
    already covered at decision level; counting it would demand a
    volumetric detector this channel refuses to be.
  - `sweep_recall` = sweep-class windows with ≥1 matching event /
    sweep-class windows (null when none).
  - `sweep_event_precision` = events matching a sweep-class window /
    all sweep events (null when zero events).
  - `tagged_incidents`, `tagged_unmatched`, `tagged_matched`,
    `tag_precision` = `tagged_unmatched / tagged_incidents` (null-safe).
  - `regression`: every Step 2 metric recomputed and asserted present
    with its Step 2 value; any drift is reported loudly as
    `regression_drift` and fails the run.

## 10. Acceptance criteria (pinned before measurement)

1. **Zero regression:** every Step 2 metric on S1–S3 identical.
2. `sweep_recall(S1) = 1.0` — both PortScan windows recovered
   (decision-level ceiling rises to the structural 11/12 = 0.917).
3. `sweep_event_precision = 1.0` on S1; **zero** sweep events on S2/S3.
4. `tagged_matched = 0` on S1–S3 (the false-aggregation analog) AND
   `tagged_incidents ≥ 1` (mechanism demonstrably active).
5. Live docker-bridge demonstration: ≥1 sweep event during the measured
   nmap phase — documented evidence session, explicitly NOT a gate.
6. All existing gates green: pytest suite, `test_parity_golden.py`,
   `test_release_gates.py`, `python3 -m nids.cli verify` (15/15).

## 11. Testing plan

`tests/test_correlation.py` (synthetic; deterministic; no D27 dependency):

1. Sliding distinct-window math: prune boundary, burst of 202 ports in
   0.07 s fires exactly once (W0-shaped).
2. Cooldown/episode: second burst inside `T_v` silent; after `T_v` → new
   event id.
3. Isolation: WebScan shape (many flows, 3 ports) silent; Slowloris shape
   silent; horizontal fires on many dst_ips only.
4. Event-time determinism: two clusters hours apart → two events;
   wall-clock never merges them.
5. `verdict_mix`, caps (257th key / 65th port) and flags.
6. D30 rules: 4 incidents/600 s → no tag; 5th → `burst_repeat`;
   `long_persistent` at `L_BG`; W4/W11 shape (~200 s apart) never tagged.
7. `enrich=None` → aggregator record byte-identical to today; with
   channel → exactly one additive `correlation` object.
8. `stop_flush` idempotent; report summary block correct.
9. E2E: tiny synthetic pcap through the CLI → decisions + incidents +
   correlation artifacts with expected joins.
10. Harness: event↔window join (both orientations, tol edges), null
    rules, regression block (drift fails loudly).

**Join-law amendment (owner-approved, 2026-09-24).** The §9 law failed
on both prongs against the pinned D27 fixtures: the event span is
floored to whole seconds by the decision-key timestamp contract, so a
millisecond window comparison dropped every sub-second-offset window
(measured: S1 fired 2/2 sweep events — one per PortScan window — with
`sweep_recall 0.0` / `sweep_event_precision 0.0`,
`out/eval/evaluation_report.json`); and replayed sweeps re-randomize
ephemeral source ports, so exact keys cannot intersect the capture-
pinned window keys. Amended law:

1. **Time prong at second resolution:** overlap iff
   `window.end + tol >= event.first_ts` AND
   `event.last_ts + SECOND_FLOOR_S >= window.start - tol`
   (`SECOND_FLOOR_S = 1.0` — the flooring granularity of the decision-
   key timestamp, a contract consequence, not a tuned parameter).
   Events in the second immediately before a window now join; more
   than one second away still reject.
2. **Key prong fallback:** exact bidirectional keys first (unchanged);
   if no intersection, the stable `(src_ip, dst_ip, proto)` triple of
   each well-formed key, both orientations (the ephemeral source port
   is non-deterministic across replays by definition; precision stays
   guarded by the ≥ `K_V` distinct-port trigger).

Detection, verdicts, parameters (§8), and the live channel are
untouched — this amends the EVALUATION join only. Live demonstration
evidence (§10-5): real gateway session 2026-09-24, run
`out/live_runs/service/run-20260923T220746Z-520994`, event COR-000001
`sweep_vertical` — 7,590 distinct ports in 2 s from the live nmap
`sT` phase against 192.168.31.1.

## 12. Contract / manifest impact

1. `PRODUCT_CONTRACTS.md`: new "§7 Correlation Channel Schema (v1)" —
   §5/§6 records, additive incident object, distilled consumer rule,
   parameter-change governance (§8).
2. `PRODUCT_MANIFEST.json`: add `nids/correlation.py`; refresh
   `runtime.py`, `aggregation.py`, `evaluation.py` (any byte change →
   refresh, then verify).
3. README: Layout line for the correlation channel; update the
   "cross-flow scan detection is out of v1.9 scope" limitation line to
   reference the additive channel (detector verdicts still untouched).
4. Decision numbers: **D29** SweepCorrelator, **D30** BackgroundTagger.

## 13. Honest-measurement notes

- **W10:SSH-Patator is structurally undetectable** — the D27 fixture
  injected 0 packets/0 flows for it. S1's recall ceiling is 11/12 =
  0.917 for ANY method; claiming more would be dishonest. W1/W7 are the
  real recoverable misses and D29 targets exactly them.
- Loopback degeneracy: every D27 endpoint is 127.0.0.1; IP-identity
  reasoning is void on the benchmark — joins use decision keys only.
- `background_suspect` is a temporal-pattern statement, NOT a
  normality verdict; tagged incidents remain full evidence in
  `incidents.jsonl`.
- All acceptance numbers are measurements of THIS pinned configuration;
  they authorize nothing and tune nothing.
