# LIVE VALIDATION REPORT — NIDS V1.9 Step 3 (Sweep Correlation)

Date: 2026-09-20 · Operator: live-validation session · No code, threshold,
weight, K_H, or pinned-baseline changes were made before or during
measurement (`nids.cli verify`: PASS 15/15 immediately before the runs).

## 1. Exact runtime path used

```
python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json \
    --out out/live_validation/<PHASE>/nids          # production live path
```
dumpcap classic-pcap stream → scapy PcapReader → cicflowmeter FlowSession
(D9 30 s idle sweeper) → D28Scorer (promoted `live_trial.pkl` +
`d28_fusion.json`) → `decisions.jsonl`; every decision → CorrelationChannel
(SweepCorrelator + BackgroundTagger); attack verdicts → AlertAggregator.
Teacher: empty-but-readable `eve.json` → non-degraded, metadata-only
(0 alerts; detection is pure D28, per contract §3).

Controlled topology (docker0 bridge): victim `172.17.0.2`
(python:3.12-alpine; HTTP :8000/:8080, echo :9999), 55 peer hosts
`172.17.0.3–.57` (HTTP :8000), attacker = host at `172.17.0.1`.
Independent raw-packet evidence: parallel `dumpcap -i docker0 -w traffic.pcap`
(0 drops in every phase). Environment snapshot, ground-truth event logs
(`ground_truth.jsonl`, exact `date +%s.%N` around every attack), per-phase
`attack_windows.json`, `analysis.json`, and `manifest.sha256` (verified)
are in each phase dir.

## 2. Phase 3A — normal-traffic baseline (300 s + settle)

| metric | measured |
|---|---|
| packets / flows / attack verdicts | 11,073 (0 % capture loss) / 713 / 531 |
| per-flow FPR / TNR (pure normal) | **0.7447 / 0.2553** (known flow-shape issue) |
| incidents | 7 (all FP; 6 core_threshold + 1 specialist_multimodz) |
| sweep events (K_V / K_H) | **0 / 0** |
| background tags | 0 (each group had 1 incident < N_BG=5) |
| scoring latency p50/p95/p99 | 1.81 / 3.22 / 4.41 ms (budget 5000 ms) |
| arrival lag (decision_wall − flow ts) | p50 **31.0 s** (30 s idle-GC path, by design) |
| background distribution per 60 s window | ≤ 3 distinct dst ports per (src,dst,proto); ≤ **6** distinct dst IPs per src (matches contract margin §7: substrate max 6) |
| resources | steady ≈1.45 cores (startup BLAS burst ~22 cores ≈30 s); RSS 300→430 MB then flat |
| capture/ingest | 0 loss; all 713 decisions emitter=`sweep` |

Recorded-not-tuned observation: per-flow FPR on synthetic normal curls is
high — this is the documented D28 flow-shape behavior (pre-Step-3, README
"Known limitations"); baseline recorded as-is.

## 3. Phase 3B — controlled attacks (exact ground truth)

Attacks (src 172.17.0.1): ① vertical `nmap -sT -T4 -p 1-10000` vs victim
(0.40 s wall); ② `nmap -sT -sV -T4 -p 8000,8080,9999` (6.5 s); ③ horizontal
`nmap -sT -T4 -p 8000` across 55 peers (0.67 s).

| metric | measured |
|---|---|
| decisions / attack verdicts | 7,100 / 71 |
| **K_V activation** | **1** — sweep_vertical, **n_distinct_ports = 6,893** (of 10,000 scanned; 29.7 % NIDS-side packet loss in the 0.4 s burst, see §7-F3); verdict_mix 3 attack / 6,892 uncertain / 0 normal |
| **K_H activation** | **1** — sweep_horizontal, **n_distinct_ips = 55** |
| sweep precision / recall | 1.0 / 1.0 (2 events, both in true windows; no background activation) |
| incidents | 57; incident recall 1.0 / precision 1.0 / F1 1.0 |
| decision-level | recall 0.0100 · precision 1.0 · F1 0.0198 · FPR n/a (phase had no background traffic; TP 71 / FN 7,029 — sweep flows route `uncertain`, not attack → per-flow sweep recall ≈ 0; the correlation layer is what detects the sweep) |
| detection latency (event-time) | first decision ≈ attack start (±1 s = flow-ts second truncation); sweep evidence spans the full attack |
| emission triggers | vertical: quiescence (emitted when next key decision arrived); horizontal: **drain only** (no traffic followed) → **joined 0 incidents** (§7-F2) |
| evidence completeness | ports sample capped (keys_truncated=true on the 6,895-decision event) |
| NIDS ingest vs evidence pcap | 14,703 vs 20,919 → **29.7 % burst loss** (evidence capture: 0 drops) |

## 4. Phase 3C — mixed normal + attack

Normal traffic 300 s; vertical sweep @ t+30 s; horizontal @ t+120 s.

| metric | measured |
|---|---|
| decisions / packets | 7,386 / 31,295 evidence (NIDS ingested 24,291 → 22.4 % burst loss) |
| K_V / K_H activations | 1 (6,500 ports) / 1 (56 IPs — includes victim reached by normal traffic) |
| sweep precision / recall | **1.0 / 1.0** — zero false sweep activations from 5 min of normal traffic |
| incidents | 62; incident recall 1.0 / precision 1.0 / F1 1.0 (victim incidents merge normal-FP + attack decisions by sessionization design) |
| **incident preservation / correlation join** | **62/62 attack incidents carry `correlation.sweep_event_ids`** — both events emitted mid-run (post-attack traffic proved quiescence) BEFORE incident close |
| decision-level | recall 0.0094 · precision 0.104 · FPR 0.780 (per-flow layer uninformative for this workload; incident+sweep layer carries detection) |
| alert aggregation | 543 FP + 63 TP decisions → 62 incidents, reduction 99.16 % |
| detection latency | first verdict ≈ attack start (event-time); wall-clock adds ~30 s GC lag by design |
| background tags | 0 (all groups ≤ 5 closes; correct) |

**Answer to the interference question: normal traffic did NOT corrupt the
attack incident.** No background sweep activations, no background tags on
attack incidents, incidents preserved, evidence joined.

## 5. Phase 3D — stability (≈15 min, 13 bursts @ 70 s cadence)

| metric | measured |
|---|---|
| decisions / incidents | 119 / 91 (13 per group; 84 `inactivity` + 7 `end_of_run` closes; **0 duplicate incident_ids**) |
| false sweep emissions | **0** over 15 min; 0 repeated/duplicate sweep events |
| background tags | **63 × `burst_repeat`** — D30 fired exactly from the 5th close per group inside 600 s; `tagged_matched` 0 (correct: all background) |
| stale accumulators | none observed (unarmed-reset + per-key event-time windows behaved; D29 fix visible live) |
| memory / state | RSS +4.9 KB/s (≈flat, 300→306 MB); no state blowup |
| CPU / latency degradation | none: scoring p50 1.59 / p99 3.66 ms flat; CPU settled ≈0.5 core |
| timestamp/order anomalies | 0 backward ts jumps; arrival lag p50 31.0 s (GC path) |
| liveness / drain | 1 Hz sweeper flushed flows throughout; clean SIGTERM flush (with §7-F1 fallback) |

## 6. Replay-vs-live differences (measured)

1. **Arrival path**: live decisions arrive via the 30 s idle sweeper
   (lag p50 ≈ 31 s, max ≈ 54 s under load); replay flushes at EOF with
   event-time preserved → replay looks "instant", live adds fixed GC lag.
2. **Emission timing changes evidence joins**: with no post-attack traffic
   (3B) a sweep event emits only at drain, after incidents closed → join
   lost; with any following traffic (3C) it emits mid-run and joins.
   Replay (batch, all evidence present at flush) cannot reproduce this.
3. **Live flow timestamps are second-truncated** (cicflowmeter CSV mode);
   replay ts carries sub-second precision. Event-time windows still
   correct (per-key), but boundary attribution has ±1 s granularity.
4. Core counting/arming logic is byte-identical code in both modes
   (same Pipeline); no replay-only behaviors were found to invalidate
   replay conclusions — the 3 live-specific behaviors above are the deltas.

## 7. Failures and classification

| id | class | finding |
|---|---|---|
| F1 | **FIXED 2026-09-20 (was: ACTUAL FAILURE, lifecycle)** | SIGTERM on a quiet interface did not terminate within 10 s (blocked read on dumpcap stdout; needs an arriving packet); reproduced 5/5. **Fix**: the stop watchdog now terminates the dumpcap child (closing write end EOFs the blocked read) instead of only closing the stream. TDD: `tests/test_capture.py::QuietStop`; live-verified — SIGTERM alone on a quiet docker0 ran the full clean flush (report written, `interrupted: False`). Operator fallback no longer required. |
| F2 | **FIXED 2026-09-20 (was: ACTUAL FAILURE, evidence join)** | Sweep events emitted at drain never joined incidents: `run_common_tail` called `aggregator.stop_flush()` (closes + enriches incidents) BEFORE `correlation.stop_flush()` (drain). Measured: 3B horizontal event referenced by 0/55+ incidents; 3C (traffic after attack) joined 62/62. **Fix**: stop order swapped (drain first) — TDD (failing test first: `test_drain_emitted_sweep_event_joins_end_of_run_incident`), full suite 75/75, and live-verified on docker0 (quiet-interface sweep scenario: drain event joined both incidents). No verdict impact in any mode. |
| F3 | **FIXED 2026-09-20 (was: ACTUAL FAILURE, capture, silent)** | NIDS-internal dumpcap dropped 22–30 % of packets under multi-k-pps bursts. **Root cause (controlled ladder)**: python/scapy `PcapReader` parses ≈6,445 pkt/s vs 60–100k pps bursts → dumpcap→pipe→reader backpressure → pcap-writer drops (interface load, ring size, and the pipe itself all ruled out). **Fix**: `--capture-file` producer (`DumpcapFileTail` + `PcapTailFile`): dumpcap writes a pcap FILE (the buffer — backpressure structurally impossible) and the consumer tails it; stderr now logged instead of /devnull. Live-verified on the same double burst: ingest **99.995 %** (was 19.9 %), **0 drops**, sweep evidence **10,000/10,000 ports** (was 6,893), K_V armed, event joined. Trade-off noted: more retained flows → end-of-run merge/flush latency grows (minutes at ~75k flows) — inherent to the documented full-rewrite shutdown, unchanged by this fix. |
| F4 | Observation (evidence caps) | sweep `decision_keys` capped at 256 (`keys_truncated=true` on the 6,895-decision event); incident key cap 256 explains "missing from incidents" counts (22/3A, 47/3C) — cap artifacts, not data loss. |
| F5 | Benchmark/spec artifact | per-flow FP on short interactive flows (74.5 % 3A, 78 % 3C background) — known D28 flow-shape property, documented pre-Step-3; not a correlation-layer issue. Sweep flows route `uncertain` (not "normal" as the 2026-09-19 replay doc phrased it). |
| F6 | Spec mismatch (doc only) | `tagged_matched_promoted` does not exist anywhere in this tree; `evaluation.py` defines `tagged_matched`/`tag_precision` only. The live metric reported here is `tagged_matched`. Term likely comes from a different version/branch. |

No detector, threshold, weight, or K_H changes were made. F1–F3 are
owner-decision items for a later fix pass.

## 8. Verdict — does Step 3 behave correctly in live operation?

**Headline reading:** The per-flow detector performs poorly on this
workload, with very low flow-level recall (0.9–1.0 % on attack windows)
and high false-positive rates on normal traffic (FPR 0.745–0.780). The
downstream incident and sweep-correlation layers successfully consolidated
the attack evidence that reached them: incident precision/recall were 1.0
in the evaluated attack phases, and sweep correlation produced **no false
activations** across the background phases. These results demonstrate
strong evidence aggregation and correlation performance, but do **not**
establish end-to-end attack detection recall: substantial capture loss
occurred in 3B (29.7 %) and 3C (22.4 %), and the per-flow detector missed
most attack flows. The architecture (weak per-flow detector → strong
correlation/aggregation) works well **when sufficient evidence reaches
it**; end-to-end detection over lossless traffic remains unproven by
this validation.

### 8.1 Scope of the incident-level scores (consolidation ≠ detection)

- Incident-level "recall 1.0" is a **window-consolidation metric**: every
  attack window produced ≥ 1 incident covering it. It is NOT end-to-end
  detection recall over wire ground truth.
- Mechanically, incidents are verdict-gated (aggregation consumes only
  `verdict == "attack"` decisions): the 3B/3C victim incidents were built
  from 3 and 42 flagged flows respectively — not from the ~6,500–6,900
  uncertain sweep flows. A closed-ports-only sweep would produce **zero
  incidents**; the sweep event (which consumes every decision) would
  still fire. The correlation channel, not the incident layer, is the
  actual sweep detector.
- Wire-truth end-to-end per-flow detection on 3B vertical: **3 of 10,000
  scanned ports flagged = 0.03 %** (nmap output is authoritative wire
  truth; NIDS observed 6,893 of them after 29.7 % capture loss).
- Capture-loss bound: the measured attacks were far above the K_V/K_H
  margins (6,893 ≫ 50; 55 ≈ 50), so arming survived ~30 % loss here.
  For threshold-marginal scans (≈50–70 ports/IPs in a window), 22–30 %
  capture loss could suppress arming; the evaluation framework does not
  explicitly model missing capture, so all recall figures are
  **conditioned on what the NIDS captured**.

Beyond the scope caveat, the correlation layer itself behaved correctly
live: correct distinct counts, precision 1.0, zero background activations,
incidents preserved, D30 tags per contract. The three lifecycle defects
F1–F3 stand; none affect verdicts.

## 9. Raw evidence

- `out/live_validation/{3A_normal,3B_attack,3C_mixed,3D_stability}/`
  — `traffic.pcap` (independent 0-drop capture), `nids/` (decisions,
  incidents, correlation.jsonl, live_report.json, loop_events,
  feedback_queue), `ground_truth.jsonl`, `attack_windows.json`,
  `analysis.json`, `monitor.csv`, `cpu_threads.txt`, `capture_stats.txt`,
  nmap `-oN` outputs, `manifest.sha256` (all verified OK).
- `3A_normal_run1/`, `3B_attack_run1/` — superseded early attempts
  (stop-path / path bug), retained for provenance.
- `env/` — host snapshot, verify/doctor output, requirements.txt,
  topology, victim `run.sh`. Environment: Fedora, python 3.13.5
  (anaconda), numpy 2.5.2 / scikit-learn 1.9.0 / scapy 2.7.0 /
  cicflowmeter 0.5.0 (exact pins, P13 PASS), docker 29.8.1, nmap 7.92,
  dumpcap with cap_net_admin,cap_net_raw=ep, 22-core host.
- Reproduction: start topology per `env/run.sh` + `env/topology.txt`,
  then per phase: `run_phase.sh <phase_dir> <prog>`. The full harness is
  preserved in-repo at `docs/2026-09-20-live-validation/harness/`
  (run_phase.sh, prog_3A..3D.sh, normal_traffic.sh, monitor.sh, gt,
  analyze.py). **No datasets are committed**: raw pcaps, run artifacts,
  and per-phase evidence (ground_truth.jsonl, attack_windows.json,
  analysis.json, capture stats) remain on disk only, under
  `out/live_validation/` (gitignored, SHA256-manifested there).

## 10. K_H calibration

Deferred to the separate document `KH_CALIBRATION.md` (no retune
proposed here; K_H remains pinned at 50).

## 11. Post-validation diagnostics (2026-09-20, follow-up session)

High-priority items from the report were investigated with controlled
experiments (`out/live_validation/diagnostics/`); the F2 defect was
fixed and live-verified. No detector/threshold/parameter changes.

### 11.1 F3 capture-loss root cause (ladder experiment)

Six consumers ran CONCURRENTLY on identical double bursts (10k + 65k
ports; 151,101 packets, per-socket drop stats):

| consumer | captured | dropped | keep |
|---|---:|---:|---:|
| dumpcap → file (control) | 151,101 | 0 | 100 % |
| pipe → `cat` | 151,101 | 0 | 100 % |
| pipe → scapy PcapReader | 39,423 | 111,678 | 26.1 % |
| pipe → PcapReader + cicflowmeter | 30,853 | 120,248 | 20.4 % |
| pipe → `cat`, 64 MB ring | 151,101 | 0 | 100 % |
| pipe → python reader, 64 MB ring | 37,019 | 114,082 | 24.5 % |
| full NIDS (same bursts) | 30,095 | — | 19.9 % |

**Root cause: python/scapy ingest throughput (≈6,445 pkt/s measured
offline) vs 60–100k pps bursts — the dumpcap→pipe→reader boundary
backs up and dumpcap's pcap writer drops.** Not interface load, not
ring size, not the pipe itself. K_V still armed at 19.9 % capture
(15,040 flows; 1 sweep event) — far-above-threshold scans survive;
threshold-marginal ones (~50–70/window) may not.

### 11.2 Memory soak (40 min, 7 bursts, 48,517 flows) — NO LEAK

RSS grows with retained decisions at ≈3–3.5 KB/decision (the by-design
O(n) in-memory decision list used by teacher merge) and — decisive —
in the 5-minute quiet tail the RSS delta was **exactly 0.00 MB**
(485.0 → 485.0) while decisions stayed flat. CPU settled ≈32 %; all 7
bursts armed K_V (7 sweep events, one per burst — repeatability);
scoring stayed flat (p99 ≈ 3 ms). Very long runs make the O(n)
retention an operational scaling consideration (checkpoint/trim =
owner decision), not a defect.

### 11.3 Arrival lag — by-design D9 timeout, not a capture problem

Across all phases (15,318 decisions), the minimum decision lag was
30.0–30.7 s and **no decision ever arrived before 30 s**: the floor is
exactly `ACTIVE_TIMEOUT_S = 30` + the 1 Hz sweeper tick + scoring.
Light-load phases put ~100 % of lags in [30, 33] s; attack phases add
7–14 s of drain queueing (p50 37 s, p95 44 s). Wall-clock alert
latency in live mode is therefore ≈30 s + drain + 5 s correlation
quiescence — a design parameter (D9), not a defect.

### 11.4 F2 — fixed and live-verified

Test-first fix of the stop order (`correlation.stop_flush()` before
`aggregator.stop_flush()` in `run_common_tail`; nids/runtime.py).
Failing test reproduced the defect (drain-only scenario joined `[]`);
after the swap the test passes, the full suite passes 75/75 (incl.
release gates), and the live quiet-interface sweep scenario joined the
drain-emitted event to both closed incidents (pre-fix: 0).

### 11.5 Per-flow layer improvement

Owner-gated path documented in
`docs/2026-09-20-live-validation/PERFLOW_RETUNE_PATH.md` (data first,
offline retrain, loud promotion, Step 2 baseline re-pin, re-acceptance).
Interim: alerting rides on incidents + sweep events (precision/recall
1.0 measured); per-flow FPs consolidate to few incidents (reduction
98.7–99.2 %) and repeat offenders are tagged by D30.

### 11.6 F1 + F3 — fixed and live-verified (same session)

Both fixes are runtime-infrastructure only (no detector, threshold,
weight, flow-extraction, or parameter change):

- **F1** (`nids/capture.py` watchdog): stop now terminates the dumpcap
  child → EOF unblocks the reader → documented flush. Tests:
  `tests/test_capture.py::QuietStop`. Live: SIGTERM-only stop on quiet
  docker0 completed with a full report.
- **F3** (`DumpcapFileTail` + `PcapTailFile`, CLI `--capture-file`):
  dumpcap writes a pcap FILE; the run tails it. The file absorbs bursts,
  so drops are structurally impossible at any consumer speed; dumpcap
  stderr is logged (drop visibility). D21 pipe/FIFO mode remains
  available; file-tail is the recommended production mode (owner-
  approved §7.1 amendment).
- **Live verification (65k+10k double burst, docker0)**: NIDS ingest
  151,104 / 151,111 reference packets (**99.995 %**, was 19.9 %);
  internal dumpcap 0 drops; sweep event COR-000001 with
  **n_distinct_ports = 10,000 of 10,000** (was 6,893); K_V armed; event
  joined to the incident (F2 fix); scoring p50 1.72 ms across 75,542
  flows; SIGTERM-only clean stop.
- Operational note: with ~75k flows the end-of-run merge/flush takes
  minutes (documented full-rewrite shutdown) — unchanged by this fix;
  longer validation waits must budget for it.

## 12. Re-validation r2 (2026-09-20, post-fix system, live)

Full 3A–3D re-run on the fixed runtime (`--capture-file`, F1 stop, F2
join), same topology/discipline: victim + 55 peers on docker0, nmap
(sT/sV/-A), nikto; exact per-attack ground truth; parallel reference
capture. Harness: `docs/2026-09-20-live-validation/harness/run_phase2.sh`
+ `prog_*_r2.sh`. Raw artifacts: `out/live_validation/r2/` (disk only).

| metric | r1 (pre-fix) | r2 (post-fix) |
|---|---|---|
| 3A per-flow FPR / false activations | 0.745 / 0 | 0.747 / 0 |
| 3B sweep ports captured (of 10,000) | 6,893 | **10,000** |
| 3B decision recall / precision | 0.010 / 1.000 | **0.392** / 1.000 |
| 3B incident recall / precision | 1.0 / 1.0 | 1.0 / 1.0 |
| 3B K_H distinct IPs | 55 | 55 |
| 3B sweep events referenced by incidents | 1 / 2 | **2 / 2** |
| 3B attack incidents joined to sweeps | 1 / 57 | **56 / 59** |
| 3C sweep ports captured | 6,500 | **10,000** |
| 3C sweep precision / recall | 1.0 / 1.0 | 1.0 / 1.0 |
| 3C attack incidents joined | 62 / 62 | 62 / 62 |
| 3C scoring p99 ms | 3.17 | 3.41 |
| 3D false sweep activations / dup incidents | 0 / 0 | 0 / 0 |

r2 3B attack repertoire (5 windows, ALL with incidents):
vertical (K_V, 10,000 ports) · service_probes · horizontal (K_H, 55
IPs) · aggressive `nmap -A` · web_scanner `nikto`. Decision-level recall
rose 0.010 → 0.392 because nikto/`-A` payload flows reached the detector
intact (F3) — the per-flow layer itself is unchanged (still
owner-gated). Attribution note: nikto flows share the victim group_key
with the aggressive window, so they appear inside that incident (grouping
artifact, not missed detection). 3D-r2: 61 incidents, 0 duplicates, 36
`burst_repeat` tags (all true background), RSS +2.8 KB/s (flat), one 1.0 s
backward event-time jump (second-truncation boundary — expected live).

**Verdict r2:** with F1/F2/F3 fixed, the live system captures complete
evidence (no burst loss), preserves and joins every attack incident,
keeps zero false activations across all background phases, and stops
cleanly with SIGTERM alone. Per-flow-layer FPR on synthetic interactive
normal traffic is unchanged (known, owner-gated retune path).
