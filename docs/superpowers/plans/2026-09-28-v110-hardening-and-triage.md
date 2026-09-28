# V1.10 Hardening and Post-Detection Triage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this repo the implementer is OpenCode (`opencode-delegate`), the orchestrator reviews, re-runs gates and commits.

**Goal:** Fix the live evidence-integrity defects (Part A) and add additive post-detection channels — pair-stability beacon detection, unexpected-DNS-server detection, a strict allow/IOC triage layer, an analyst queue and a syslog incident sink (Part B) — without touching the frozen detector.

**Architecture:** Part A edits `nids/flow.py`, `nids/runtime.py`, `nids/cli.py`, `engine/`. Part B adds channels inside `nids/correlation.py` (B1, B2, B3), a new `nids/triage.py` (B4), a new `nids/queue.py` (B5) and a sink in `nids/aggregation.py`/`nids/runtime.py` (B6). All new records are additive files/record types.

**Tech Stack:** Python 3 stdlib + already-pinned numpy/scikit-learn/scapy/cicflowmeter. **No new dependencies.**

**Spec:** `docs/superpowers/specs/2026-09-28-v110-hardening-and-triage-design.md` — executors read both.

## Global Constraints

- **Frozen — never edit:** `models/**`, `nids/scoring.py`, `nids/fusion.py`, `nids/features.py`, thresholds/weights, `PRODUCT_MANIFEST.json`, `tests/test_parity_golden.py`, `tests/test_release_gates.py`, `.env`-like or credential files.
- **User work-in-progress (leave byte-identical):** `nids/evaluation.py`, `tests/test_correlation.py`, `docs/superpowers/specs/2026-09-19-temporal-correlation-design.md`, `docs/dnscat2-detection-rules.md`.
  Extend correlation tests in **new** files (`tests/test_correlation_beacon.py` …), never in `tests/test_correlation.py`.
- Implementers **never commit, never stage, never run `refresh-manifest`**. The orchestrator does after review.
- Every changed/new `nids/*.py` and `engine/*.py` gets a dated provenance `delta:` note (repo style: `# origin / # source / # baseline / # delta`).
- Bounded memory: no per-decision or per-flow unbounded structure (see 2026-09-27 hardening commits). Every new state has a cap and a test.
- Event-time only for windowing (as aggregation/correlation); wall clock never a source of truth for rules.
- Baseline gate: `python3 -m pytest -q` → **188 passed, 1 skipped** (plus each task's new tests, zero failures).
- Integrity gate (orchestrator): `python3 -m nids.cli refresh-manifest && python3 -m nids.cli verify` → `INTEGRITY: PASS (15 checks)`.
- Recorded-run data lives in `out/live_runs/service/` (read-only). Real runs must not be modified.
- `bash` commands in tests must not depend on network, Suricata, dumpcap or root.

## Review Focus

1. Duplicate emission fix must not change replay output (replay never sweeps) — parity gates stay green.
2. New per-pair/per-key state must survive a 72 h synthetic feed within a fixed cap.
3. Triage must never turn an `attack` verdict into normal and must refuse `:53`, port-only and expired entries at load.
4. New correlation record types must not perturb existing pinned Step 2/3 evaluation scalars (`nids.cli evaluate` regression) — additive only.
5. `live_report.json` (final) must stay written only at clean end; partial report is a different file.

---

## Milestone M0 — Evidence integrity (Part A)

### Task 0.1: Commit gate (orchestrator, before any dispatch)

- [ ] Owner decision D5. Recommended: commit the verified 4-fix set as its own commit
  (files: `engine/report.py engine/tail.py nids/capture.py nids/cli.py nids/runtime.py tests/test_capture.py tests/test_engine_unit.py tests/test_p0_hardening.py`
  + `PRODUCT_MANIFEST.json` pins) **excluding** the user's files listed above; if the manifest mixes
  both, ask before splitting.
- [ ] Commit this spec and plan (`docs/superpowers/**`).

### Task 0.2: Single emission per flow (A1)

**Files:** Modify `nids/flow.py`, `nids/runtime.py`; Test: `tests/test_flow_sweep.py` (add), `tests/test_p0_hardening.py` (add).

**Interfaces:** Consumes: `flow.sweep`, `Pipeline.handle_flow`. Produces: `Pipeline.duplicates_suppressed` counter; report key `ingest.duplicates_suppressed`; loop event `{"type":"duplicate_suppressed","n":…}`.

- [ ] Step 1: failing test reproducing the race — a fake session whose `flow.get_data` blocks while a second thread emits the same flow; assert two emissions today.
- [ ] Step 2: `sweep()` pops the flow from `session.flows` under `session._lock` **before** `get_data()`; on exception path the flow stays dropped (existing poison-flow behavior preserved).
- [ ] Step 3: `Pipeline.handle_flow` recent-key guard: `collections.OrderedDict`, cap 65,536, evict oldest; key = `flow_key(data)` computed once (reuse for the record); first emission wins; suppressed count reported.
- [ ] Step 4: tests: single decision line per key; counter increments; cap holds under 200k distinct keys; error path (`_ingest_error`) unaffected.
- [ ] Step 5: gate `python3 -m pytest -q`. No commit.

**Acceptance:** spec §4 A1. Replay outputs byte-identical (`test_parity_golden.py` green).

### Task 0.3: Product checkpoint report (A2)

**Files:** Modify `nids/runtime.py`, `nids/cli.py`; Test: `tests/test_p0_hardening.py` (add) or new `tests/test_checkpoint.py`.

**Interfaces:** Produces: `live_report.partial.json` (atomic tmp+replace); `--checkpoint-s` on `live` (default 60, 0 = off); `status()` shows `running (partial …)`.

- [ ] Step 1: failing tests: (a) partial file exists within one interval and is valid JSON with `final: false`; (b) never contains a per-decision list; (c) final `live_report.json` unchanged in content vs today's keys (guarded by existing byte-for-byte test).
- [ ] Step 2: daemon thread started with the run, stopped in `run_common_tail` before the final report; reads only bounded aggregates under `self._lock`.
- [ ] Step 3: `status`/`doctor` use partial when no final report exists.
- [ ] Step 4: gate. No commit.

### Task 0.4: Engine periodic report (A3)

**Files:** Modify `engine/tail.py`, `engine/report.py`, `engine/cli.py`; Test: `tests/test_engine_unit.py` (add) — new test class.

- [ ] Step 1: failing test: with `report_every=0.05` a running tail writes `engine_report.json` with `final: false` before stop; final report on stop has `final: true`.
- [ ] Step 2: implement (interval in `RunTail.run` loop; report writer already atomic).
- [ ] Step 3: `--report-every` (default 300) in `engine.cli`.
- [ ] Step 4: gate. No commit.

### Task 0.5: Archive command (A4)

**Files:** Modify `nids/cli.py`; Create `nids/archive.py`; Test: new `tests/test_archive.py`.

- [ ] Step 1: failing tests (tmp runs root): finished old run is gzipped and plain removed only after sha-verify; active run (latest.json target) and runs without `live_report.json` untouched; `--dry-run` writes nothing; interrupted mid-run leaves plain file intact; idempotent second run.
- [ ] Step 2: implement, streaming, constant memory.
- [ ] Step 3: gate. No commit. *(New runtime module → orchestrator adds it to the manifest via the P6 flow.)*

### Task 0.6: Ops documentation (no code)

- [ ] Orchestrator/owner: update `docs/how-to-run-services.md` with the §9 runbook and the A5 disk-growth warning. **No `--capture-file` in `service/nids.service` until D3 is decided.**

---

## Milestone M1 — Triage and detection intelligence (Part B)

### Task 1.1: Pair-stability channel `beacon_pair` (B1)

**Files:** Modify `nids/correlation.py`; Modify `PRODUCT_CONTRACTS.md` (add §7.2); Test: new `tests/test_correlation_beacon.py`, new `tests/fixtures/beacon_dnscat2.jsonl`.

**Interfaces:** Consumes: every decision record via `CorrelationChannel.submit`. Produces: `beacon_pair` records in `correlation.jsonl`, `BCN-%06d` ids, live_report `correlation.beacon_events`.

- [ ] Step 1: build the fixture with a helper script (`tests/fixtures/make_beacon_fixture.py`) reading `out/live_runs/service/run-20260927T212229Z-30de1c/decisions.jsonl`: keep only `ts, key, attrs, fused, route, verdict` for (a) all flows touching `192.168.118.116` and (b) a sample of benign pairs — router `192.168.31.1:80` (from the 8 h run), Telegram `:443`, Cloudflare `172.64.x`. Commit the fixture, not the script output path assumptions.
- [ ] Step 2: failing tests: fires exactly once for the dnscat2 pair (n≥20, median in [0.98,0.99), sd<0.005); does **not** fire for the three benign patterns; cooldown; event-time determinism (same file twice → identical output); 72 h synthetic feed stays under the pair cap (20,000) and horizon GC evicts.
- [ ] Step 3: implement constants `MIN_FLOWS_BEACON, BEACON_BAND_LO/HI, BEACON_MAX_SD, BEACON_COOLDOWN_S` next to `K_V` etc.; per-pair ring of 64 `(ts, fused)`; service-port normalization (lower port side); GC on the existing beat; records `experimental: true`.
- [ ] Step 4: add §7.2 to `PRODUCT_CONTRACTS.md`. Existing correlation tests must pass unmodified.
- [ ] Step 5: gate + `python3 -m nids.cli evaluate` regression scalars unchanged (needs fixtures dir; if unavailable in the executor environment, orchestrator runs it). No commit.

### Task 1.2: Beacon join on incidents (B2)

**Files:** Modify `nids/correlation.py`; Test: `tests/test_correlation_beacon.py` (add).

- [ ] Step 1: failing tests: `enrich_incident` output gains `beacon_event_ids`; empty list when none; matches by `(src_ip,dst_ip,protocol)` and time overlap; existing keys (`background_suspect`, `rule`, `sweep_event_ids`) byte-identical for every existing scenario.
- [ ] Step 2: implement (same lock, same event list pruning as `_events`).
- [ ] Step 3: gate. No commit.

### Task 1.3: Unexpected DNS server (B3)

**Files:** Modify `nids/correlation.py`, `nids/cli.py`, `config/config.schema.json`, `PRODUCT_CONTRACTS.md` (§7.3); Test: `tests/test_correlation_beacon.py` (add) or new `tests/test_dns_unexpected.py`.

- [ ] Step 1: failing tests: disabled (no event) when no resolvers configured; event for `.111→.116:53` when only `192.168.31.1` is known; no event for the known resolver; loopback/multicast/`:5353` excluded; cooldown; state bounded.
- [ ] Step 2: `--known-resolvers` option on `live`/`replay` and optional `config/resolvers.json`; schema entry; startup validation (invalid IP refuses to start).
- [ ] Step 3: gate. No commit.

### Task 1.4: Triage layer + `triage-sim` (B4)

**Files:** Create `nids/triage.py`; Modify `nids/runtime.py`, `nids/cli.py`, `config/config.schema.json`, `PRODUCT_CONTRACTS.md` (§8); Create `config/triage.example.json` (empty list + documented example, **not** enabled); Test: new `tests/test_triage.py`.

- [ ] Step 1: failing tests for every load-time rejection in spec §5 B4 (expired, missing expiry, port-only, `:53`, `/8` or larger, >200 entries) and semantics: allow only on `uncertain+normal`; `attack` on allow entry → `allowlisted_attack`, route untouched; `ioc` submits a copy with `reason="ioc_match"` to the aggregator and the original decision line is byte-identical to a run without triage; hit counters and expiry warning in the report.
- [ ] Step 2: implement `nids/triage.py` (pure matcher + loader), wire after `jappend(decisions)` in `Pipeline.handle_flow`; `triage.jsonl` only for changed flows.
- [ ] Step 3: `triage-sim --triage FILE --runs ROOT` streaming over recorded runs; test against a fixture reproducing spec §3 numbers on a small synthetic runs root.
- [ ] Step 4: gate. No commit. *(Orchestrator adds `nids/triage.py` to the manifest.)*

### Task 1.5: Analyst queue command (B5)

**Files:** Create `nids/queue.py`; Modify `nids/cli.py`; Test: new `tests/test_queue.py`.

- [ ] Step 1: failing tests on a synthetic run dir: grouping by `(remote, service_port, proto)`, ordering, `--top`, `--min-fused`, `--json`, annotations from `correlation.jsonl`/`triage.jsonl`, constant memory (streaming, no full-file load), works on a run with zero decisions and on missing optional files.
- [ ] Step 2: implement. Read-only: must not open any run file for writing.
- [ ] Step 3: gate. No commit.

### Task 1.6: Incident syslog sink (B6)

**Files:** Modify `nids/aggregation.py` (callback only), `nids/runtime.py`, `nids/cli.py`; Create `nids/sink.py`; Test: new `tests/test_sink.py`.

- [ ] Step 1: failing tests: off by default; with a fake handler each closed incident produces one JSON line; queue cap 1,000 drops oldest and counts; a raising handler never propagates and never blocks `submit`; incident line on disk identical with and without sink.
- [ ] Step 2: implement non-blocking bounded queue + one sender thread; `--syslog PATH`.
- [ ] Step 3: gate. No commit.

---

## Milestone M2 — Optional simplifications (owner decision D2)

Only if the owner approves; each is its own reviewed change.

### Task 2.1: Remove D7/PSI + per-case audit queue (or reduce to one PSI number in the report)

Touches README invariant 3 wording, `tests/test_p0_hardening.py`, manifest P8 tests, `service` docs. **Do not dispatch without D2.**

### Task 2.2: Redefine `teacher_max_lag_ms` / teacher confidence

**Do not dispatch without D2.**

---

## Dispatch order and orchestration

1. 0.1 (orchestrator) → 0.2 → 0.3 → 0.4 → 0.5 → (0.6 by hand)
2. 1.1 → 1.2 → 1.3 (sequential — same file `nids/correlation.py`)
3. 1.4 → 1.5 → 1.6 (independent files; run sequentially through OpenCode so diffs stay reviewable)

Per task the orchestrator: writes the brief from the task text (goal, files, constraints above, gates), dispatches with `--model zai-coding-plan/glm-5.3-flash`, then re-runs `python3 -m pytest -q`, reads the diff, checks the frozen and user-WIP files are byte-identical against the pre-task snapshot, runs `refresh-manifest` + `verify`, and commits only that task's files.
