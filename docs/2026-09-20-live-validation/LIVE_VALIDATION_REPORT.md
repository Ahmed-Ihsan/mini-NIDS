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
| F1 | **ACTUAL FAILURE (lifecycle)** | SIGTERM on a quiet interface does not terminate within 10 s (blocked read on dumpcap stdout; needs an arriving packet). Fallback used in all phases: SIGTERM the internal dumpcap → EOF → clean flush in ≈1 s. Reproduced 5/5 runs. (capture.py watchdog cannot unblock the read without traffic.) |
| F2 | **ACTUAL FAILURE (evidence join)** | Sweep events emitted at drain NEVER join incidents: `run_common_tail` calls `aggregator.stop_flush()` (closes + enriches incidents) BEFORE `correlation.stop_flush()` (drain). Measured: 3B horizontal event referenced by 0/55+ incidents; 3C (traffic after attack) joins 62/62. No verdict impact; evidence join gap only. |
| F3 | **ACTUAL FAILURE (capture, silent)** | NIDS-internal dumpcap drops 22–30 % of packets under multi-k-pps bursts (3B 29.7 %, 3C 22.4 %; 0 % in light phases); stderr is /devnull so drops are unlogged. Root cause narrowed by evidence: the parallel evidence dumpcap on the SAME interface recorded **0 drops** in the same seconds ⇒ loss is specific to the NIDS capture pipeline (internal dumpcap default buffers / python reader drain rate), NOT interface overload. No detection impact at current thresholds (K_V still arms at 6,893 ≫ 50), but port evidence is incomplete; forensic/completeness risk. |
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
