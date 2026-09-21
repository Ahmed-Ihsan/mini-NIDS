# Per-flow detector improvement — owner-gated path (no silent retune)

Status: DOCUMENTATION ONLY. Nothing in `models/`, `nids/scoring.py`, or
the pinned thresholds/weights was changed. Per PRODUCT_CONTRACTS §6 and
README, detector artifacts/weights/thresholds are immutable at runtime;
retraining is an owner-approved, loud process.

## Measured starting point (live validation 2026-09-20)

| quantity | measured |
|---|---|
| per-flow recall on attack windows | 0.010 (3B) / 0.009 (3C) |
| per-flow precision on attack windows | 1.000 (3B) / 0.104 (3C) |
| per-flow FPR on normal traffic | 0.745 (3A) / 0.780 (3C background) |
| sweep-flow routing | `uncertain` (gray/OOD), not `normal` |
| open-port interactive flows | often `confident_attack` (flow-shape FP) |

Diagnosis: the D28 fusion (LOF + 3 GMMs + multimodz, pinned weights
0.35/0.25/0.2/0.2, tau_att 0.99 / tau_norm 0.95) was trained on
CICIDS-style flows. Short interactive LAN flows (13 pkts, ~1 KB,
sub-second) are OOD for that manifold — they are the FP source; bare
SYN/RST sweep flows score gray/uncertain — they are the FN source. The
Step 3 correlation layer is the designed compensation and measures
precision/recall 1.0 on sweeps.

## Owner-approved improvement path (required before any change)

1. **Data**: collect representative live-shaped traffic — real interactive
   normal flows (the current FP class) and labeled attack flows including
   sweeps, slow scans, and encrypted traffic. Fix labeling + class balance
   first; this is the actual gap, not the model form.
2. **Offline retrain** (research tree only): re-fit D28 pools on the new
   corpus; re-derive tau_att/tau_norm/ood_cut and multimodz tau from the
   SAME derivation procedure as the original promotion; run algorithmic
   parity + P1–P13 gates against candidate artifacts.
3. **Loud promotion**: new `live_trial.pkl` + `d28_fusion.json` +
   `feature_contract.json` (if ordering changes), `refresh-manifest`,
   re-pin Step 2 baselines via an owner-signed spec amendment (the
   current PINNED_STEP2_BASELINES are regression-pinned and would move).
4. **Acceptance**: re-run this live validation (Phases 3A–3D) end-to-end;
   require: per-flow FPR on normal materially down, sweep flows still
   caught by correlation, zero regression in incident-level metrics.

## Interim position (no changes needed)

Until (if) approved: treat the per-flow layer as a feature extractor,
not the alerting surface. Alerting consumes incidents + sweep events,
which measured precision/recall 1.0 with zero false activations across
~20 min of background traffic. The 74–78 % per-flow FPR consolidates to
few incidents (aggregation reduction 98.7–99.2 %) and background tags
correctly mark repeat offenders (`burst_repeat`), so SOC-level noise is
bounded even with the current detector.
