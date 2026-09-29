# Lab Attack Evaluation (`lab-eval`) — Design (V1.9 audit tooling)

Date: 2026-09-30
Status: **implemented** (`nids/labeval.py`, `nids.cli lab-eval`)
Baseline: 151e0ff5df6b4c25a8dda6b723d50739afdc1ef0 (HEAD at creation)

---

## 1. Purpose

Make the user's lab validation loop official and re-runnable. The USER
runs real attacks with their own tools (nmap, hydra, sqlmap, dnscat2,
…), captures each session to a `.pcap`, and writes a labels file
(attacker IP + event-time window per capture). `lab-eval` consumes
{pcaps + labels}, replays each capture through the FROZEN detector, and
scores the run into:

- **detection** — did the frozen detector fire inside the labeled window,
- **time-to-detect** — how long after window start the first attack
  verdict landed,
- **false positives** — attack verdicts on clean baseline captures.

This module NEVER runs attacks, never captures traffic, and never
invokes an external tool. It is offline scoring over user-provided
pcaps, exactly like `nids/evaluation.py` (audit tooling).

## 2. Frozen-detector invariant (binding)

- The detection algorithm, weights, thresholds, model artifacts and the
  feature contract are untouched. `labeval.py` only READS run outputs
  (`decisions.jsonl`, `incidents.jsonl`) and writes its own report under
  `out_root`.
- It never creates, alters or suppresses a verdict, a route, or any
  decision/incident line; it is a lens over replay evidence.
- Replays use the exact `run_evaluation` mechanism (`nids.runtime.
  run_replay` with the injected scorer; no teacher, no known_resolvers,
  no triage) — the documented degraded-teacher replay mode.
- P0-1: every entry gets a FRESH `run-<id>` directory under
  `out_root/lab-<name>/` — reruns never append onto (or delete) a
  previous invocation's evidence.

## 3. Labels schema

```json
{
  "tol_s": 2.0,
  "attacks": [
    {"name": "portscan-nmap",
     "pcap": "tests/fixtures/lab_attacks/portscan.pcap",
     "attack_type": "port_scan",
     "attacker_ip": "192.168.1.50",
     "start": "2026-09-29 14:00:00",
     "end": "2026-09-29 14:03:00",
     "mitre": "T1046"}
  ],
  "baselines": [
    {"name": "clean-browsing",
     "pcap": "tests/fixtures/lab_attacks/clean.pcap"}
  ]
}
```

- `attacks` (required list) — per row: unique `name` (also used as the
  `lab-<name>` output dir, so path-unsafe names are refused), `pcap`
  (abs, or relative to CWD; must exist), `attacker_ip` (matches src OR
  dst — requests go out, responses come back), `start`/`end` (epoch
  float, or `"YYYY-MM-DD HH:MM:SS"` in the same clock the decision ts
  uses), optional `attack_type` (default `"unlabeled"`) and `mitre`
  (display only).
- `baselines` (optional) — clean captures: `name` + `pcap`.
- `tol_s` (optional, default 2.0) — event-time tolerance; `--tol` on
  the CLI overrides it. Precedence: explicit `--tol` > labels `tol_s`
  > 2.0.
- Timestamp parsing is ALWAYS `nids.aggregation.parse_ts` (epoch float,
  numeric string, or ISO-8601) — never re-implemented here.
- Validation is total BEFORE anything runs: a malformed labels file
  (bad JSON, missing/empty keys, unparseable start/end, missing pcap
  file, duplicate or path-unsafe name, negative `tol_s`) raises
  `ValueError` naming the offending row; the CLI prints it to stderr
  and exits 2 — no scorer load, no run directory, no replay.

## 4. Metric definitions

Attack row (`score_attack`, decisions = the run's `decisions.jsonl`,
incidents = its `incidents.jsonl`):

- **in-window set** — decisions involving `attacker_ip` (src or dst)
  whose `parse_ts(ts)` lies in `[start - tol, end + tol]`, ANY verdict.
- `detected` — the in-window set contains ≥ 1 `verdict == "attack"`
  decision.
- `n_decisions_in_window` / `n_attack_decisions` /
  `n_error_decisions` — sizes over that set; error verdicts (P0-2
  ingest errors) are surfaced in their own counter, never hidden.
- `time_to_detect_s` — earliest attack-verdict ts in the window minus
  `start`, CLAMPED to ≥ 0 (a within-tol early verdict is not a negative
  detection); `null` when not detected.
- `max_fused` — max `fused` over the in-window decisions carrying a
  non-null `fused` (error decisions carry `fused: null`); `null` when
  none.
- `n_incidents_matched` / `incident_ids` — incidents whose
  `src_ip`/`dst_ip` equals `attacker_ip` AND whose inclusive
  `[first_seen, last_seen]` overlaps `[start - tol, end + tol]`;
  ids sorted.

Baseline row (`score_baseline`):

- `detected_span_s` — `max(ts) - min(ts)` over all parseable decision
  ts (the captured activity span).
- `n_decisions` — decision records read.
- `n_false_attack` — `verdict == "attack"` count (every one is a false
  positive on a clean capture).
- `fp_per_hour` — `n_false_attack / (span_s / 3600)`.

Summary: `attacks_total` / `attacks_detected` (successfully scored rows
only) and `false_attack_total` (sum over successfully scored baselines).

## 5. Null / edge rules (pinned)

- **Unparseable decision ts** → the decision is outside every window
  (`decision_in_window` false) and contributes to no span; it never
  crashes the scorer.
- **Absent `incidents.jsonl`** → treated as `[]` (the aggregation
  layer may not have written anything); incident metrics are 0/`[]`.
- **Zero or unknown baseline span** → `fp_per_hour` is `null` (a rate
  over no time is not a rate); `detected_span_s` stays `0.0`/`null`
  respectively.
- **Errored entry** (corrupt pcap, replay crash) → recorded as
  `{"name", "error", "run_dir"}` in that entry's slot (failure
  isolation, `run_evaluation` pattern); remaining entries still run,
  the report is still written/printed, and the CLI EXITS 1.
- Determinism: all metrics derive from event time in the run evidence —
  no wall-clock, no randomness.

## 6. CLI

```
python3 -m nids.cli lab-eval --labels FILE [--out DIR] [--tol S] [--json]
```

Exit codes: 2 malformed labels file (nothing started) · 1 ≥ 1 entry
errored during replay (report still printed) · 0 clean run.
Default `--out`: `out/lab_eval`; the merged result is also written to
`<out>/lab_eval_report.json`.

## 7. Out of scope

Attack execution, capture, labels generation, MITRE mapping beyond the
display string, and any detector change whatsoever.
