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
```

Service: see `service/README.md` (systemd **user** unit, no root).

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
- `tests/` — release gates (`test_parity_golden.py`, `test_release_gates.py`).

## Invariants (release-blocking)

1. **Artifact parity** — promoted artifacts byte-equal the validated
   research artifacts (PRODUCT_MANIFEST).
2. **Algorithmic parity** — the product scorer reproduces the research
   scorer (fit_sorted bitwise; S2 golden percentiles/verdicts).
3. **No update/promotion/training path exists.** The D7/PSI trigger is
   logged for owner review only.
4. **The teacher is metadata/degraded-state support, never a detector.**

## Explicitly out of scope for V1.9

Docker/containers · Kubernetes · GUI · database · REST API · SIEM · cloud ·
multi-interface · auto-training/retraining · auto-update/auto-promotion ·
model-selection redesign · detection-algorithm redesign.
