# Explainable detections (XAI): live-lite + offline deep

Status: **draft rev 2 2026-10-07 — owner review 1 (conditional approval)
applied: training-data adapter, attribution semantics, acceptance criteria.**

## 1. Goal

Make every NIDS alarm explainable to two readers, in priority order:

1. **SOC analyst triage** — "why was this incident raised?" readable at a
   glance in `incidents.jsonl` / syslog, so an incident can be dismissed
   or escalated quickly.
2. **Model debugging / tuning (owner)** — "which features drive alarms,
   per service?", to find false-positive causes and guide triage rules,
   gate thresholds and feature fixes.

Success: every attack decision and incident carries a faithful, compact
explanation when `--explain` is on; an offline command gives a
statistically honest feature-family attribution for any recorded
decision or incident, and a global per-service view over many.

Non-goals: explaining `normal`/`uncertain` decisions live; changing any
score, verdict, route, threshold or model; a UI.

## 2. Constraints

- **The detector stays frozen.** D28 verdict = `core_alert OR mm_alarm`
  (`nids/scoring.py`), models and thresholds pinned and checked by
  `nids.cli verify`. XAI is strictly post-detection and additive.
- **Live budget.** `score_row` costs ~5.5 ms; the live part must add
  < 1 ms p95 per attack decision and nothing per non-attack decision.
- **No new dependencies.** `requirements.txt` is pinned and verified
  (P13); `shap` is not in it. All XAI math is NumPy over the existing
  scorer.
- **Byte-identical when off.** Without `--explain`, `decisions.jsonl`,
  `incidents.jsonl` and `live_report.json` are byte-identical to today
  (same law as `triage` / `alert_sink` / `incident_gate`).
- **Integrity.** New modules are covered by `PRODUCT_MANIFEST.json`
  (P6) and import nothing from research code (P7).

## 3. Evidence (measured 2026-10-07)

Throwaway probes over the owner's live service runs (12 recent runs,
438,264 decisions, 22,208 attack decisions; 2,025 attack decisions with
recorded `x_raw`), with the real promoted scorer. Probe scripts were
scratch only.

| Finding | Number | Design consequence |
|---|---|---|
| Attack reasons | 80% `specialist_multimodz`, **20% `core_threshold`** | A multimodz-only explanation is wrong for 1 in 5 attacks |
| multimodz score = `max_j |z_j|` per cluster | exact by construction (`zoo_score`) | The arg-max feature IS the multimodz cause — exact live explanation |
| multimodz alarms on a feature whose cluster MAD ≈ 0 | **97%** (z > 10⁴) | Never print "σ"; phrase as "normally X in this cluster, here Y" |
| Top multimodz drivers | `init_bwd_win_byts` 65535 (normally 0), `fwd_pkt_len_std` 69.6 (0), `fwd_pkts_s` 26.5 M/s (5.6), `syn_flag_cnt` 8 (0) | Readable; `fwd_pkts_s` blow-up on ~0-duration flows is a likely FP source |
| Per-feature GMM Mahalanobis split (dominant component) | resetting "top" features made flows **more** anomalous (−246% vs −48% random) | Rejected — full covariance couples features |
| LOF `kneighbors` / one `score_row` / batch `score_matrix` row | 4.7 ms / 5.5 ms / 0.087 ms | Anything model-based beyond multimodz is offline + batched |
| Per-feature permutation Shapley on fused | additive to 1e-16; 1.5 s/decision; **top-5 seed agreement 2.2/5**, unchanged at 4× permutations | Feature-level ranking is noise beyond top 1–2 |
| Why | ~46/59 features significant (|φ| > 2 SE); top-3 = 22–25% of mass; correlated families split credit within error bars | Attribute by feature **family** |
| Grouped (7-family) Shapley on fused | 0.5–0.75 s at 64 perms, SE ≈ 0.006; clear leaders stable, near-ties swap | Report φ ± 95% CI; overlapping CIs = order unresolved |
| Counterfactual "reset top features until normal" | failed for 7/12 within 20 changes | Dropped |
| Deletion faithfulness (top-5 → nearest-normal values) | fused drop 0.018 vs 0.000 random | Real signal; reported per explanation |

## 4. Design overview

Two new modules, one optional flag, one new subcommand:

| Unit | Purpose | Depends on |
|---|---|---|
| `nids/scoring.py` | ONE additive line: keep the already-computed scaled training matrix as `self.fit_Xs` (read-only); no math change | — |
| `nids/explain.py` | **Live-lite** explainer: pure, O(features), per attack decision; incident roll-up helper; the `training_rows()` adapter (§6.0) | scorer states (read-only) |
| `nids/xai.py` | **Offline deep**: grouped Shapley, nearest-normal neighbors, faithfulness, global aggregation | scorer `score_matrix`, `explain.FAMILIES` |
| `nids/runtime.py` | wire `--explain` into `Pipeline.handle_flow` and the report | `explain` |
| `nids/aggregation.py` | roll decision explanations into the incident record (additive) | `explain.IncidentRollup` |
| `nids/cli.py` | `--explain` on `live`/`replay`; new `explain` subcommand | `xai` |

## 5. Live-lite explanation (`nids/explain.py`)

### 5.1 When

Only when `--explain` is given, and only for `verdict == "attack"`
decisions (computed in `handle_flow` from the same `x` and score dict,
before the decision line is appended). Never for normal/uncertain/error.

### 5.2 Per-decision block

Added to the decision record as `"explanation"`:

```json
{
  "method": "native-v1",
  "drivers": {"lof": 0.72, "gmm_5": 0.991, "gmm_10": 0.98,
              "gmm_50": 0.97, "multimodz": 0.998},
  "fused_terms": {"lof": 0.252, "gmm_5": 0.248, "gmm_10": 0.196,
                  "gmm_50": 0.194},
  "multimodz": {
    "alarm": true, "cluster": 2,
    "top": [
      {"feature": "init_bwd_win_byts", "value": 65535.0,
       "normal": 0.0, "cluster_constant": true},
      {"feature": "fwd_pkt_len_std", "value": 69.566,
       "normal": 0.0, "cluster_constant": true},
      {"feature": "syn_flag_cnt", "value": 8.0,
       "normal": 0.0, "cluster_constant": true}
    ]
  },
  "ood_features": ["fwd_pkts_s"],
  "feature_attribution": "offline",
  "summary": "multimodz: init_bwd_win_byts=65535 (normally 0 in this traffic cluster)"
}
```

Field law (all exact, no approximation):

- `drivers` — the five detector percentiles already computed by
  `score_row` (`pcts`), rounded to 4 dp.
- `fused_terms` — `pcts[n] * WEIGHTS[n]` for the four fused members,
  `WEIGHTS` read from `nids.fusion` (loaded from the promoted artifact,
  never a literal); `fuse()` is exactly their sum, so the terms sum to
  `fused`. Ranks which detector moved the fused score.
- `multimodz` — cluster `c = gm.predict(xs)`; `z = (xs − med[c]) /
  mad[c]`; `top` = the `TOP_K = 3` features by `|z|` descending (ties by
  feature index). `value` = the RAW (unscaled, unclipped) `x_raw[j]`;
  `normal` = `mn[j] + med[c][j] * span[j]` (raw units);
  `cluster_constant` = `mad[c][j] <= MAD_CONST_EPS` (1e-6). No z or σ
  number is emitted (97% are degenerate). `alarm` = `spec_alarms.multimodz`.
- `ood_features` — names of features with `x_raw < mn` or
  `x_raw > mn + span` (the same test as `ood_frac`), first 5 by index.
- `feature_attribution` — always `"offline"`: points the reader to
  `nids.cli explain` for model-based attribution.
- `summary` — one sentence, deterministic template:
  - multimodz alarm: `"multimodz: <f>=<value> (normally <normal> in this
    traffic cluster)"` (top-1; `normally constant <normal>` when
    `cluster_constant`);
  - core alarm without multimodz: `"core detectors: <top fused term
    name> <pct>, <second> <pct> — feature attribution: nids.cli
    explain"`;
  - both: the multimodz sentence + `"; core fused <fused>"`.
  Numbers formatted with `%.6g`.

### 5.3 Incident roll-up

`AlertAggregator` keeps, per open incident and only when a submitted
decision carries `explanation` (bounded state):

- counter of multimodz top-1 feature names (≤ 16 distinct, overflow
  counted as `"_other"`);
- counter of `ood_features` names (≤ 16 distinct);
- max of each detector percentile; count of decisions explained.

At close it adds `"explanation"` to the incident:

```json
{"method": "native-v1", "explained": 42,
 "multimodz_top": [["init_bwd_win_byts", 30], ["fwd_pkt_len_std", 9]],
 "ood_top": [["fwd_pkts_s", 12]],
 "drivers_max": {"gmm_5": 0.995, "lof": 0.81, "multimodz": 0.999},
 "summary": "42 flows; multimodz mostly init_bwd_win_byts (30/42, normally 0); core gmm_5 up to 0.995"}
```

`multimodz_top` / `ood_top` keep at most 3 entries each. **Hard cap:**
`len(json.dumps(explanation).encode("utf-8")) <= 600` for every
incident, because the syslog sink forwards the whole incident record.
Safe truncation, in order, until it fits: drop `ood_top` entries from
the tail, then `multimodz_top` entries from the tail, then shorten
`summary` to fit with a trailing `"…"` (cut on a UTF-8 character
boundary), and set `"truncated": true`. The result is always valid JSON
and never exceeds the cap. An incident with no explained decision (e.g. an
ioc_match copy) gets no `explanation` key.

### 5.4 Report

`live_report.json` gains, only with `--explain`:
`"explain": {"enabled": true, "explained": N, "latency_ms": {"p50", "p95"}}`
(latency measured around the explainer call only; scoring latency
unchanged).

### 5.5 Errors

The explainer never raises into `handle_flow`: any exception yields
`"explanation": {"method": "native-v1", "error": "<type>"}` and is
counted in the report block. A decision is never lost to XAI.

## 6. Offline deep explanation (`nids/xai.py`, `nids.cli explain`)

Read-only over recorded runs; needs `x_raw` (the service records it via
`--record-features`). Writes nothing under `--run`/`--runs`.

### 6.0 Reference data: the `training_rows()` adapter

The reference (background / nearest-neighbour) rows are the detector's
OWN training data: `D28Scorer.load()` reads `payload["fit_X"]` from the
promoted `live_trial.pkl` — SHA-256-checked against the manifest and
validated against the feature contract BEFORE unpickling — scales it
with `clip_scale(fit_X, mn, span)` and fits every detector on exactly
that matrix (`Xs_fit`). Today the matrix is discarded after fitting;
the scorer will keep it as the public read-only attribute `fit_Xs`
(`flags.writeable = False`). No scikit-learn private attribute is used.
(Measured 2026-10-07: `LOF._fit_X` is array-equal to it, 4507 × 59.)

All offline access goes through ONE adapter,
`explain.training_rows(scorer) -> ndarray`, which raises
`XaiDataError` (exit 2 at the CLI, never a silent fallback or a
substitute dataset) unless ALL hold:

- `scorer.fit_Xs` exists, is 2-D with shape `(scorer.n_fit,
  len(scorer.features))` and is entirely finite;
- `scorer.features` equals the feature-contract order (the same list the
  scaler `mn`/`span` were validated against);
- every value lies in `[0, 1]` (the `clip_scale` range).

Tests (`tests/test_xai.py`) pin, against the real promoted payload:
adapter rows `==` `clip_scale(payload["fit_X"], mn, span)` (exact), the
LOF model's fitted rows equal them (cross-check of "same data the
detector was built on"; the TEST may read `LOF._fit_X` for this one
assertion — product code never does, §9 criterion 7), feature order `==` `payload["features"]`, and
each refusal path above raises `XaiDataError`.

### 6.1 Feature families (pinned, `explain.FAMILIES`)

| Family | Features |
|---|---|
| `timing` | `flow_duration`, `flow_iat_*` (4), `fwd_iat_*` (5), `bwd_iat_*` (5), `active_mean` |
| `rates` | `flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`, `down_up_ratio` |
| `volume` | `tot_fwd_pkts`, `tot_bwd_pkts`, `totlen_fwd_pkts`, `totlen_bwd_pkts` |
| `pkt_size` | `fwd_pkt_len_*` (4), `bwd_pkt_len_*` (4), `pkt_len_*` (5), `pkt_size_avg`, `fwd_header_len`, `bwd_header_len` |
| `tcp_flags` | `fwd_psh_flags`, `bwd_psh_flags`, `fwd_urg_flags`, `fin/syn/rst/psh/ack/urg_flag_cnt` |
| `tcp_window` | `init_fwd_win_byts`, `init_bwd_win_byts`, `fwd_act_data_pkts` |
| `bulk` | `fwd/bwd_byts_b_avg`, `fwd/bwd_pkts_b_avg`, `fwd/bwd_blk_rate_avg` |

Every one of the 59 scorer features belongs to exactly ONE family
(verified 2026-10-07: 16 + 5 + 4 + 16 + 9 + 3 + 6 = 59, no overlap); a
test pins this partition against `scorer.features`, and any change to
the table is a spec change (owner decision 3).

### 6.2 Grouped Shapley (main method)

**What the numbers mean (stated in every output header).** Each family
value `phi` is that family's Shapley share of ONE pinned attribution
function — the change in that function's output from its baseline to
this flow. It describes how the frozen model's score responds to the
flow's features; it does **not** prove the true cause of an attack, and
it says nothing about features the model never sees.

Pinned definitions:

- **Attribution function** `f`: the D28 fused score of a scaled row,
  `fuse(pcts)` = Σ `WEIGHTS[n]·pct_n` over `lof`, `gmm_5`, `gmm_10`,
  `gmm_50` (ECDF percentiles against the frozen `fit_sorted`), computed
  with the batched `score_matrix`. `--per-detector` swaps `f` for one
  detector's percentile at a time. multimodz is not part of `f` (it is
  the separate OR-gate alarm, explained exactly by the live block).
- **Batch vs live (measured 2026-10-07, Task 5 review):** `f` is the
  BATCHED `score_matrix` fused score. Scoring a row inside a batch vs
  alone can move a detector percentile by ±1 ECDF step (1/n_fit =
  2.2e-4; LOF up to 4 steps) for ~23% of rows — BLAS rounding crossing
  a step boundary. So `f(x)` may differ from the live recorded `fused`
  by a few 1e-4 (far below the ~±0.007 CIs). Outputs therefore report
  BOTH `fx` (the attribution function) and the recorded `fused`, and
  their difference; the explanation is of `f`, as stated.
- **Unit:** fused-score points (dimensionless, range [0, 1]); `phi`
  values are in the same unit and sum to `f(x) − baseline`.
- **Reference set:** the adapter rows of §6.0 (the detector's own
  4,507 training rows, scaled).
- **Background / baseline:** `N_BG = 16` reference rows drawn without
  replacement with `SEED_BG`; `baseline = mean f(background row)`.
- **Family coalition:** a family "joins" by setting ALL of its member
  features to the flow's scaled values at once (interventional);
  absent families keep the background row's values.
- **Sampling:** `N_PERM = 256` uniformly random family permutations
  (`SEED_PERM`), each evaluated against every background row.
- **Players:** the 7 families of §6.1. All seeds pinned → identical
  output for identical inputs.
- Output per family: `phi`, standard error over the
  permutation×background samples, 95% CI = `phi ± 1.96·SE` (normal
  approximation over 4,096 samples).
- **Additivity check:** `|Σ phi − (f(x) − mean f(bg))| < 1e-9`, printed;
  failure is an error (exit 1).
- **Ties:** families are listed by `phi` descending; adjacent families
  whose CIs overlap are marked `order unresolved` (text) /
  `"order_unresolved_with"` (JSON). This states only that the sampling
  cannot resolve their ORDER at 95% — it does not claim their
  contributions are equal.
- Expected cost ~2–3 s per decision (`N_PERM = 256`).

### 6.3 Description inside the top family

For the family with the largest `phi`: the `NN = 5` nearest training rows
(Euclidean, scaled space) → their per-feature median in raw units; list
the family's features with `value` and `normal_nn` sorted by
`|xs − nn_median|` (scaled). Labelled **"how it differs from nearest
normal flows (descriptive, not attribution)"**.

### 6.4 Faithfulness

A **sanity check only** — correctness of the attribution is
established by the exact synthetic tests (§8), not by this. Per
explained decision: replace the top-2 families' features with the
nearest-normal-row values → `drop_top`; same for 2 families chosen with
a pinned seed among the rest → `drop_rand`. Reported; if
`drop_top <= drop_rand` the explanation is flagged
`"faithful": false` and the text output says so prominently.

### 6.5 Command surface

```
python3 -m nids.cli explain --run DIR (--key KEY | --incident INC-ID)
                            [--per-detector] [--json]
python3 -m nids.cli explain --runs ROOT --global [--sample N]
                            [--by service|reason] [--json]
```

- `--incident`: explains up to `INC_MAX = 20` of the incident's
  `decision_keys` (the aggregator keeps up to 256; the first 20 in
  recorded order) and aggregates their family `phi` (mean ± CI); the
  output states how many were explained of how many recorded.
- `--global`: reservoir-samples `N` (default 200) attack decisions with
  `x_raw` across the run universe (same universe/dedup/skip law as
  `gate-sim`, `_corr_sim_run_dirs`), pinned seed; reports per group
  (`service` = `dst_ip:dst_port/proto`, or `reason`): count, mean family
  `phi` ± CI, and an exact multimodz top-1 feature tally (cheap, all
  sampled decisions). Top 15 groups by count.
- Refusals (exit 2, before any heavy work): unknown key/incident; no
  `x_raw` on the selected decision(s) ("run was not recorded with
  --record-features"); `--key` and `--incident` together or neither in
  single mode; `--global` without `--runs`; `--sample` < 1.
- Exit 0 success, 1 additivity failure, 2 refusal.

## 7. Analyst surfaces

| Surface | Change |
|---|---|
| `decisions.jsonl` | `explanation` on attack decisions (§5.2), `--explain` only |
| `incidents.jsonl` | `explanation` roll-up (§5.3), ≤ 600 bytes |
| syslog / SIEM | inherits the incident `explanation` (sink forwards the full record) — no sink code change |
| `live_report.json` | `explain` block (§5.4) |
| `nids.cli explain` | drill-down + global (§6) |
| queue, doctor, gate, triage, correlation | unchanged in v1 |

`service/nids.service` was not changed by the XAI implementation;
the owner enabled `--explain` in the live service on 2026-10-08 as a
separate decision (§11.2).

## 8. Testing

Live (`tests/test_explain.py`):
- multimodz top-1 feature == arg-max of `|z|` that produced the
  multimodz score, against the real promoted scorer on recorded rows.
- `cluster_constant` ⇔ `mad <= 1e-6`; `normal`/`value` in raw units.
- `fused_terms` sum to `fused` (1e-12); `ood_features` consistent with
  `ood_frac`.
- Summary templates for multimodz-only, core-only, both.
- Explainer exception → error block, decision still written.
- `--explain` off → decisions/incidents/report byte-identical (same
  harness as the gate tests).
- Incident roll-up: bounded counters, `_other` overflow, 600-byte cap,
  no `explanation` on an incident with no explained decision.
- Performance: p95 explain latency < 1 ms over 1,000 attack rows.

Offline (`tests/test_xai.py`):
- Synthetic additive value function over families → grouped Shapley
  returns the exact family contributions.
- Additivity check; identical output for identical seeds.
- `order_unresolved_with` marking when CIs overlap (and absent when they do not).
- `FAMILIES` partitions exactly the 59 scorer features.
- Read-only snapshot of `--runs` (as in the gate-sim tests).
- Every refusal path exits 2 and reads nothing heavy.
- Faithfulness flag set when `drop_top <= drop_rand` (stubbed scorer).

Integration:
- `explain --global` on a recorded lab run (`tests/lab_docker` replay
  output) completes and reports `faithful` for the majority of sampled
  decisions.

Integrity:
- `nids.cli verify` PASS with the manifest updated for the two new
  modules; no new requirement; full suite green.

## 9. Acceptance criteria (all must hold to merge)

1. **Detection unchanged:** scores, percentiles, verdicts, routes and
   thresholds identical with and without `--explain` (existing parity
   tests + a with/without comparison on a recorded replay).
2. **Byte-identical when off:** without `--explain`, `decisions.jsonl`,
   `incidents.jsonl` and `live_report.json` (minus the wall-clock
   `generated` field) are byte-identical to the pre-XAI code.
3. **600-byte hard cap** on every serialized incident `explanation`,
   with the safe truncation of §5.3 (tested with adversarially long
   feature names and summaries).
4. **Exact attribution correctness** on synthetic value functions with
   known family contributions (primary correctness evidence).
5. **Faithfulness on real data** reported as a sanity check (§6.4);
   never a substitute for 4.
6. **No new dependency;** `requirements.txt` and its lock unchanged;
   `nids.cli verify` PASS with the manifest covering the new modules
   and the `scoring.py` hash update.
7. **No scikit-learn private attribute** in product code (an AST test
   rejects `._fit_X` and any `._`-prefixed attribute access on model
   objects in `nids/explain.py` / `nids/xai.py`).

## 10. Risks

- **Training-data drift between payload and fitted models:** prevented
  by construction (same in-memory matrix) and pinned by the §6.0 tests;
  the adapter refuses rather than substitutes.
- **Interventional Shapley evaluates off-manifold hybrids** (background
  + flow features mixed). Accepted and stated in the output header; the
  family grouping keeps most correlated features together, which limits
  it.
- **Throughput during bursts:** live part is ~0.2 ms/attack decision
  (measured); the 1 ms p95 test guards it.

## 11. Owner decisions

1. Live part opt-in via `--explain`, default off — **approved (review 1)**.
2. Enable `--explain` in `service/nids.service` — **enabled
   2026-10-08** (owner decision; deferred at review 1). No separate
   controlled live trial was run first; the offline global reports
   (200 sampled attack decisions) were reviewed instead. Watch the
   `explain` latency block in `live_report.json`.
3. Family definitions in §6.1 — **approved in principle (review 1)**,
   on condition that each of the 59 features is in exactly one family
   and the table stays pinned and documented.
4. Training data via the payload-backed `fit_Xs` adapter, no private
   scikit-learn attribute — **rev 2, pending confirmation**.
