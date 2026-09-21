# Limited Deployment — Monitoring Protocol (48–72 h)

**Decision (owner, 2026-09-22):** all P0 hardening items closed and
live-verified; limited deployment approved; final release decision
gated on this monitoring window.

**Window start:** 2026-09-22 ~01:46 local (service
`enabled + active`, run `run-20260921T224720Z-aa0078`).
**Scope:** operational watch ONLY. The frozen detector, weights,
thresholds, calibration and artifacts are NOT touched during the
window — any finding becomes a post-window owner decision.

## Live commands

```bash
python3 -m nids.cli status --out product/v1.9/out/live_runs/service
journalctl --user -u nids.service -f
systemctl --user is-active nids.service
```

`status` reports the RUNNING run (`run_id`, `started_utc`,
`flows_so_far`) mid-flight, and the full summary (routes, budgets,
ingest_errors) after a clean stop. Evidence lands in
`product/v1.9/out/live_runs/service/run-<id>/` — one directory per
run, never deleted or rewritten by later runs.

## Checkpoints (24 h / 48 h / 72 h)

1. **Service liveness** — `is-active` = `active`; restart count
   (`systemctl --user show nids.service -p NRestarts`) stable.
2. **Ingest health** — `flows_so_far` advancing; journal free of
   `ingest_error` storms (isolated errors are FINE and auditable —
   what matters is the RATE: a burst of `ingest_error` events in the
   journal is a finding, not a crash).
3. **Latency evidence** — after any clean stop (or at window end):
   `budgets.scoring_p99_ms` well under the 5000 ms evidence budget
   (measured so far: 5.7–24.7 ms).
4. **Detection sanity** — `route_counts` distribution plausible for
   the traffic seen; incidents (`incidents.jsonl`) and sweep events
   (`correlation.jsonl`) plausible; the known loopback/short-flow OOD
   FP regime (README §Known limitations) is EXPECTED — record it,
   don't fight it.
5. **Teacher** — `degraded: false` while Suricata eve.json is being
   written; a degraded flag is a finding (teacher outage), not a
   detector fault.
6. **Memory** — `systemctl --user show nids.service -p MemoryPeak`
   (or `systemctl --user status`) not growing without bound.

## FPR measurement (window protocol)

Tool: `python3 docs/2026-09-22-limited-deployment/fpr.py` (read-only;
see `--help`). Three levels, never mixed:

1. **Reference-window estimate** — over a stretch the owner declares
   attack-free (no scans/tests): raw per-flow flag rate =
   attack decisions / flows. Currently ~0.57% on ordinary browsing —
   dominated by the documented short-flow OOD regime (README §Known
   limitations: loopback/short interactive flows).
2. **Incident adjudication** (`--adjudicate`) — y/n per incident →
   FPR_incident with Wilson 95% CI. THE operational unit: the
   sessionizer exists to make this number meaningful.
3. **Deterministic replay** — record a benign-hour pcap
   (`live --capture-file`), replay it, count exactly (for the final
   release decision).

Rules:
- `route == "uncertain"` is ESCALATION, not FP — report it separately
  as an operational cost (currently ~80% — the degraded/uncertain
  manifold, expected per D20 and the OOD limitation).
- `verdict == "error"` lines are excluded from both sides of any rate.
- Each adjudicated FP gets a one-line log: dst/service + why benign →
  feeds the post-window owner decision.

## Abort criteria (stop the window, keep the evidence)

- Crash/restart loop (NRestarts climbing).
- `ingest_error` events at a sustained high rate (fault isolation
  being exercised continuously = upstream data problem).
- Unbounded memory growth.
- Any integrity failure in the journal (`ExecStartPre verify` FAIL).

Abort = `systemctl --user stop nids.service`. The current run's
partial evidence is preserved by design (P0-1) — no report is written
for a hard stop; use `systemctl --user stop` (SIGTERM) for a clean
report.

## Final release gate (at window end)

PASS requires ALL of:
- [ ] 48–72 h with no abort criterion triggered
- [ ] `verify` PASS (15 checks) at start AND end of window
- [ ] ≥ 2 clean stops with complete evidence sets (report + all four
      JSONL streams) and restart evidence preservation observed
- [ ] p99 scoring latency recorded well under budget across runs
- [ ] Zero silent failures: every anomaly traceable in
      `loop_events.jsonl` / journal

Then: owner release decision, recorded in PRODUCT_MANIFEST evidence.
