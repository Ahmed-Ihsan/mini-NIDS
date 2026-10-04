# V1.9 — Product (D28 weighted fusion)

Product Hardening of the validated V1.8/D28 detector. The detection
algorithm, weights, thresholds, feature contract and model are **frozen**;
this tree packages, verifies and operates exactly what V1.8 measured.

## Detection behavior statement

> Product detection behavior is based on the promoted V1.8/D28 evidence
> set. S4 is retained as research evidence (gate failed: 65 flows, AUROC
> 0.8968) and is not represented as a passed validation gate.

No claim is made that all attack scenarios are validated. The accepted
evidence set is the D27 injection benchmark (S1/S2/S3) under machine
key-truth, plus the recorded clean-traffic live runs.

## Quick start

```bash
python3 -m nids.cli verify                          # integrity (P1-P8, P13)
python3 -m nids.cli doctor                          # health (CONTRACTS §2)
python3 -m nids.cli replay PCAP [--eve PATH] [--out DIR]
python3 -m nids.cli live -i wlp0s20f3 --eve /var/log/suricata/eve.json
python3 -m nids.cli status --out DIR
python3 -m nids.cli evaluate --fixtures ROOT [--scenarios S1 S2 S3]
python3 -m nids.cli lab-eval --labels FILE [--out DIR] [--tol S]
python3 -m nids.cli refresh-manifest
```

Service: see `service/README.md` (systemd **user** unit, no root).

## Run lifecycle (P0 hardening)

- **Evidence is never deleted at startup.** `decisions.jsonl`,
  `incidents.jsonl`, `correlation.jsonl` survive crash/restart untouched
  (append-only across runs).
- **Every live run gets a fresh `run-<id>` directory** under the runs root
  (`--out`, default `out/live_runs`) plus a `latest.json` pointer;
  `status`/`doctor` resolve through it. `replay` with an explicit `--out`
  remains an exact directory (evaluation/gates contract).
- **One bad flow cannot stop the run (P0-2):** NaN/malformed scoring
  yields a structured `ingest_error` event + an audit-escalated error
  decision (`verdict: "error"`, `route: "uncertain"`) and counters
  (`ingest_errors` in the report) — never hidden, never scored normal.
- **Artifacts are verified before load (P0-3):** sha256 of
  `live_trial.pkl` and `d28_fusion.json` is checked against
  PRODUCT_MANIFEST pins BEFORE unpickling; any mismatch refuses startup.
  Contract details: `PRODUCT_CONTRACTS.md §1.1`; tests:
  `tests/test_p0_hardening.py`.

## Layout

- `nids/` — runtime package. Every module carries a provenance header
  (origin / source / baseline Git SHA / delta) — see `PRODUCT_CONTRACTS.md §4`.
- `models/` — immutable promoted artifacts: `live_trial.pkl`
  (sha `ea10661a…`), `d28_fusion.json` (weights lof .35 / gmm_5 .25 /
  gmm_50 .20 / gmm_10 .20 @0.99; multimodz→SqlInjection pinned @0.992012;
  rrcf_native disabled), `feature_contract.json` (59 features, ordering
  sha, clip-scale preprocessing).
- `config/` — operational configuration schema ONLY. Thresholds, weights,
  model identity and feature ordering live in the promoted artifacts, never
  in configuration.
- `nids/aggregation.py` — post-detection Alert Aggregator
  (`incidents.jsonl`, schema in PRODUCT_CONTRACTS §5); detector untouched
  (spec: `docs/superpowers/specs/2026-09-19-alert-aggregation-design.md`).
- `nids/evaluation.py` — offline aggregation evaluation on the D27
  benchmark (`evaluate` command); audit tooling, detector untouched.
- `nids/labeval.py` — offline lab attack-matrix evaluation (`lab-eval`
  command): scores user-captured pcaps + attacker-IP/window labels into
  detection-rate / time-to-detect / false-positive rows; additive audit
  tooling, detector untouched (spec:
  `docs/superpowers/specs/2026-09-30-lab-attack-evaluation-design.md`).
- `nids/correlation.py` — post-detection correlation channel
  (`correlation.jsonl` + additive incident `correlation` object; schema
  in PRODUCT_CONTRACTS §7); detector verdicts untouched (spec:
  `docs/superpowers/specs/2026-09-19-temporal-correlation-design.md`).
- `engine/` — **advisory** ensemble-engine sidecar (`ENGINE-V0.2`,
  out-of-process; spec
  `docs/superpowers/specs/2026-09-23-ensemble-engine-design.md`).
  Second opinion from the frozen v27/D34 supervised models
  (`knn25_dist` / `hist_gb`; unanimous 2-of-2 verdict — `extra_tree`
  stays in the pinned `top3.pkl` but is ignored), tailed from a run's
  `decisions.jsonl` and written additively to `engine_decisions.jsonl`
  + `engine_report.json` — it never alters a verdict, a route, or any
  product artifact, and `nids/`/`models/` are untouched by design.
  Start live with `--record-features` so the engine has vectors; run
  `python -m engine.cli run --follow out/live_runs/service`; optional
  user unit `service/engine.service`. `--follow` resolves
  `latest.json` once at start — a NEW run needs a NEW engine run.
  Evidence disclaimer: thresholds are frozen training-manifold
  research evidence; the engine is NOT a validated production detector.
- `tests/` — release gates (`test_parity_golden.py`, `test_release_gates.py`).

## Invariants (release-blocking)

1. **Artifact parity** — promoted artifacts byte-equal the validated
   research artifacts (PRODUCT_MANIFEST).
2. **Algorithmic parity** — the product scorer reproduces the research
   scorer (fit_sorted bitwise; S2 golden percentiles/verdicts).
3. **No update/promotion/training path exists.** A single PSI drift
   number is reported for owner review only; there is no trigger,
   update, promotion or training path.
4. **The teacher is metadata/degraded-state support, never a detector.**

## Known limitations

v1.9 models are validated on external-topology traffic (CICIDS manifold).
Loopback (127.0.0.1) self-directed traffic is currently treated as OOD and
will yield high false positives. Real-interface validation is required for
production FP rate assessment.

Measured evidence (2026-09-19 live loopback session, artifact
`out/live_runs/realtest`): 20/20 baseline normal flows (successful HTTP /
echo sessions on 127.0.0.1) were flagged `attack`, while attack recall on
the same session (nmap sweep / -sV / -A, nikto, request flood) was
6999/7018 flows (99.7%). This is a documented limitation of the frozen
model manifold, not a defect — thresholds and artifacts MUST NOT be
altered to suppress it (see Invariants).

Follow-up real-topology session (same date, docker bridge, distinct
IPs/MACs, artifact `out/live_runs/realiface`): interactive client
sessions were STILL 15/15 false positives (short/fast HTTP+echo flows are
OOD regardless of addressing), while bare closed-port scan probes
(2-packet SYN/RST flows) flipped to 6894/6896 scored `normal` — the
per-flow D28 detector does not see raw port-sweep behavior; the
post-detection correlation channel (`nids/correlation.py`, schema in
PRODUCT_CONTRACTS §7) is designed to recover this volume additively —
detector verdicts remain untouched (D27 acceptance for the channel is
pending an owner-approved parameter/join amendment per spec §8; the
measured record lives in `out/eval/evaluation_report.json`); deep
service probes and request floods
remained detected (92–99%). Real-interface
FP/FN assessment therefore must cover both regimes.

## Explicitly out of scope for V1.9

Docker/containers · Kubernetes · GUI · database · REST API · SIEM · cloud ·
multi-interface · auto-training/retraining · auto-update/auto-promotion ·
model-selection redesign · detection-algorithm redesign.
