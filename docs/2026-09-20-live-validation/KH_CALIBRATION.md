# K_H CALIBRATION ANALYSIS — separate follow-up (no retune applied)

Basis: Phase 3A–3D live measurements (see LIVE_VALIDATION_REPORT.md).
K_H remains **pinned at 50**; this document only proposes candidates.

## Measured inputs

| quantity | measured live value |
|---|---|
| normal horizontal background, max distinct dst IPs per src per 60 s | **6** (3A), **7** (3D, 15 min), ≤ 7 in 3C normal windows — one src (host) reaching victim + 5–6 peers |
| normal activation rate at K_H=50 | **0 events** across 3A+3D+3C-normal (~19 min of background) |
| attack horizontal activation | K_H armed in 3B (55 IPs, 0.67 s) and 3C (56 IPs incl. victim) |
| arming latency (dense scan) | < 1 s event-time (T4 rate); wall-clock dominated by 30 s GC + quiescence/window, not by K_H |
| false/background activations at K_H=50 | 0 |

## Behavior across traffic densities (measured)

- Sparse background (1–7 peers/60 s): margin ≈ **50/7 ≈ 7×** — no activation.
- Dense horizontal scan (55 IPs in <1 s): arms instantly; correct emission.
- Slow/distributed scans: a key must accumulate **≥ 50 distinct dst IPs
  within a sliding 60 s window** → sensitivity floor ≈ 0.83 IPs/s sustained.
  A scan at 1 IP / 2 s (25 IPs/min) is **invisible at any K_H ≤ 50** —
  this is a WINDOW bound (T_H=60), not a threshold bound: lowering K_H
  helps only proportionally (K_H=20 → 0.33 IPs/s floor) at the cost of
  background margin (20/7 ≈ 2.9×).

## Candidate values (for owner decision only)

| candidate | argument | against |
|---|---|---|
| **K_H = 50 (keep)** | zero measured background activations; 7× margin over observed background; dense-scan recall 1.0 | no slow-scan coverage below 0.83 IPs/s (window-bound anyway) |
| K_H = 30 | floor 0.5 IPs/s; margin ≈ 4.3× vs observed max 7 | no measured FP pressure at 50 justifies the reduced margin; risks noisy small-office/home topologies (>30 distinct peers/60 s is plausible in enterprise background) |
| K_H = 20 | floor 0.33 IPs/s; margin ≈ 2.9× | thin margin; would likely require background whitelisting/dedup (NAT gateways, scanners, CDNs) not present in this substrate |

## Recommendation

1. **Keep K_H = 50** for V1.9: the measured background ceiling (7) is far
   below threshold and dense-scan recall is already 1.0 with zero FAs.
2. Slow/distributed-scan sensitivity is a **window problem, not a K_H
   problem** — if required, the owner should consider a second criterion
   (e.g., sustained-rate or multi-window persistence), which is a spec
   amendment, not a retune.
3. Collect longer and more diverse background (NAT-heavy, multi-client,
   enterprise-like) before any change; the current background is a
   controlled 6–7-peer substrate.
4. Reaching K_H on real background is a STOP per PRODUCT_CONTRACTS §7
   (margin guard); this validation found no approach to it (max 7/50).
