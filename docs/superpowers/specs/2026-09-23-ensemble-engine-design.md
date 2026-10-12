# Ensemble Engine Layer — Design (V1.9 tree, ENGINE-V0.1)

Date: 2026-09-23
Status: **approved (owner-approved sidecar design, this session), ready for
implementation planning**
Integration shape: **out-of-process sidecar (owner choice 1.1)** — zero
edits to `nids/`, `models/`, `config/`, existing tests, and
`PRODUCT_MANIFEST.json`.
Evidence parents: `MazeGame/test 10/v27-fast-classifiers` (D33 bakeoff,
frozen `classifier_table.csv`), `MazeGame/test 10/v28-live-eval` (D34
`fit_top3.py` → `top3.pkl`, parity-gated).

---

## 1. Goal

Add a **supervised advisory second-opinion engine** — the v27/D33 top-3
classifiers `knn25_dist`, `hist_gb`, `extra_tree` with their frozen `t*`
thresholds — as an **out-of-process sidecar** over the V1.9 product runs.

Reference per-class evidence (v28/D34 attack-phase replay, training-
manifold): WebScan 9524/9524 hit, DoS-Slowloris 460/460, Web-Patator 5/5,
SSH-Patator 3/3, SqlInjection 87–88/95 per model; normal-phase alert
rates 0.67–1.78% (n=449).

The frozen-detector invariants hold verbatim: the sidecar **never writes**
to `decisions.jsonl`, `incidents.jsonl`, `correlation.jsonl`,
`loop_events.jsonl`, or `live_report.json`; no verdict of the D28 runtime
is created, altered, or suppressed; the D28 artifacts are read (feature
contract only, read-only) and never written.

## 2. Non-goals (pinned)

- NO change to any existing file in `nids/` (detector, runtime, CLI,
  aggregation, correlation, evaluation), `models/`, `config/`,
  `service/` (existing units), or existing tests. The single exception
  is one additive documentation paragraph in `README.md` (§11).
  **Amendment (owner-approved, 2026-09-24):** `service/nids.service`
  gains the runtime flag `--record-features` on its `ExecStart` — the
  engine sidecar needs `x_raw` vectors, and the #4 wiring gate requires
  the installed unit to byte-match the pinned unit. Runtime evidence
  verbosity ONLY: no frozen artifact, threshold, or detector path is
  touched.
- NO tuning, calibration, retraining, or threshold adjustment — `t*`
  values are frozen from v27/D33 exactly as pinned in `top3.pkl`.
- NO new combined model: per-model alerts + a fixed 2-of-3 majority rule
  (§5); per-model scores are always emitted so any other rule can be
  recomputed post-hoc.
- NO edits to `PRODUCT_MANIFEST.json` — the engine owns its own
  `engine/artifacts/MANIFEST.json`.
- NO new pip dependencies — numpy/scikit-learn are already pinned in
  `requirements.txt` and the engine enforces the recorded versions (§4).
- NO representation of the engine as a validated production detector: it
  is advisory evidence from a training-manifold evaluation (D34
  disclaimer carried verbatim in §11).
- NO GUI/database/REST/SIEM surface (V1.9 out-of-scope list unchanged).

## 3. Architecture

New top-level package `engine/` in the product tree (sibling of `nids/`,
NOT inside it):

```
engine/
  __init__.py           version tag ENGINE-V0.1
  engine.py             EnsembleEngine: artifact load + integrity gates +
                        score_vector(x) -> per-model scores/alerts
  tail.py               decisions.jsonl tailer: byte-offset state, poll,
                        partial-line tolerance, resume
  cli.py                `python -m engine.cli run|status`
  shim/
    __init__.py
    bakeoff_lib.py      verbatim `InfToMedian` copy (provenance header);
                        registered in sys.modules as "bakeoff_lib" for the
                        unpickle only, then left registered for the process
                        lifetime (pickle classes resolve lazily)
  artifacts/
    top3.pkl            byte-copy of v28-live-eval/out/models/top3.pkl,
                        chmod 600, sha256
                        f76b9f4194b27a8fb3c790e030fbfd25d8ba6066038c685ca2e7e215f860a765
    MANIFEST.json       engine-owned pins: top3 sha256, contract_hash,
                        recorded versions, provenance paths, disclaimer
tests/
  test_engine_unit.py         new file
  test_engine_integration.py  new file
service/
  engine.service        NEW optional systemd **user** unit (no root);
                        existing units untouched
```

Why a sidecar (owner decision): absolute isolation from the release gates
(`test_parity_golden.py`, `test_release_gates.py` run against `nids/`
only), independent enable/disable and lifecycle, and a literal reading of
the "touch nothing" constraint. Cost: live runs must use the EXISTING
`--record-features` flag so `x_raw` (the raw 59-feature vector) is present
in every scored decision line; join is by the decision `key` rather than
in-process.

## 4. Startup integrity gates (refuse to run; P0-3 spirit)

`EnsembleEngine.load()` performs, in order, and raises `EngineArtifactError`
(SystemExit) on any failure:

1. **Payload pin** — sha256(`engine/artifacts/top3.pkl`) == the
   `top3.pkl.sha256` pin in `engine/artifacts/MANIFEST.json`.
2. **Contract pin** — the payload's `contract_hash` (order-sensitive
   sha256 of the JSON feature list, same rule as `fit_top3.py` /
   `live_eval_lib.contract_hash`) == sha256 of `features` read from
   production `models/feature_contract.json` (read-only). Measured match
   at design time: `9c408e9ed69cba1b…`.
3. **Feature list pin** — payload `features` == production
   `feature_contract.json` `features` (exact list, order included) and
   length == `feature_contract.json` `feature_count` (59).
4. **Version pin** — runtime `sklearn.__version__`, `numpy.__version__`
   == payload `versions` record (sklearn 1.9.0, numpy 2.5.2; already the
   product pins). Mismatch refuses startup (float-sensitive pipelines).
5. **Unpickle isolation** — the shim (`engine/shim/bakeoff_lib.py`,
   containing ONLY `InfToMedian`, verbatim) is registered as
   `sys.modules["bakeoff_lib"]` before `pickle.load`; the research tree
   is never added to `sys.path`.

A refused startup is explicit on stderr and never degrades to
"run without the engine".

## 5. Scoring contract

- Input vector: `x_raw` from a decision line (the product's
  `build_vector` output BEFORE `clip_scale` — exactly the raw 59-float
  vector `flow_vector()`/`pipeline_scores()` consume in v27/v28).
- Per model `m` with frozen threshold `t*_m`:
  `score_m = pipeline.predict_proba(...)[:, 1]` (all three are proba;
  `InfToMedian` (+ `StandardScaler` for knn25_dist) live inside the
  pipeline), `alert_m = score_m >= t*_m`.
- Frozen thresholds (from `top3.pkl`, verified at design time):
  `knn25_dist 0.614144`, `hist_gb 0.46177`, `extra_tree 1.0`.
- Ensemble: `alerts = sum(alert_m)`; `verdict = "attack"` iff
  `alerts >= 2` else `"normal"`; `rule = "majority2of3"` recorded on
  every line.

## 6. Tail & join semantics

- Input: one run directory's `decisions.jsonl` (replay dir or a live
  `run-<id>` dir). `--follow` resolves the dir through the run root's
  `latest.json` pointer (read-only).
- Tail: poll (~1.0 s), byte-offset state in `<run_dir>/engine_state.json`
  `{"offset": N, "inode": "...", "updated_utc": ...}`; a changed inode
  (rotation/recreate) resets the offset; a trailing partial JSON line is
  left unconsumed until complete.
- Line filter: only `type == "decision"` lines with `x_raw` a list of 59
  finite floats are scored. Lines with `verdict == "error"`, missing/null
  `x_raw`, or wrong length are recorded as `skipped` with a reason —
  never guessed, never re-scoring `clip_scale`d values.
- Join: every engine line carries the decision `key` verbatim (canonical
  bidirectional 5-tuple + ts, product `flow_key` format) plus `ts`.
- Idempotent resume: the byte offset in `engine_state.json` is
  authoritative for position; on start the engine additionally skips
  decision `key`s already present in `engine_decisions.jsonl` (backstop
  for a lost/stale state file — the key scan makes re-scoring impossible
  even if the offset resets).
- Write isolation: the engine creates ONLY `engine_decisions.jsonl`,
  `engine_report.json`, `engine_state.json` in the run dir. Existing
  product files are opened read-only or not at all.
  *Amended 2026-10-11 (application logging spec, decision D1):* a 4th
  engine-owned file, `engine_app.jsonl` (+ rotated `.1`–`.5`), holds the
  engine's application log. Product files remain read-only.

## 7. Output schemas

`engine_decisions.jsonl` — one JSON object per scored/skipped decision:

```json
{"type": "engine_decision", "key": "<decision key>", "ts": "<decision ts>",
 "contract_hash": "9c40…", "scored": true,
 "models": {"knn25_dist": {"score": 0.8312, "threshold": 0.614144, "alert": true},
            "hist_gb":    {"score": 0.5001, "threshold": 0.46177,  "alert": true},
            "extra_tree": {"score": 1.0,    "threshold": 1.0,      "alert": true}},
 "ensemble": {"alerts": 3, "verdict": "attack", "rule": "majority2of3"},
 "runtime_version": "ENGINE-V0.1",
 "provenance": {"top3_sha256": "f76b9f4194b27a8f…"}}
```

Skipped variant: `"scored": false, "skip_reason": "no_x_raw|bad_x_raw|
error_verdict|score_error", "models": null, "ensemble": null` (same
key/ts/joins; `score_error` carries `"error_class"` — §8).

`engine_report.json` — written on `--once` completion or SIGINT/SIGTERM
drain of `--follow`:

```json
{"runtime_version": "ENGINE-V0.1", "run_dir": "...", "generated": "...",
 "decisions_seen": N, "scored": n, "skipped": {"no_x_raw": a, "bad_x_raw": b,
 "error_verdict": c},
 "models": {"knn25_dist": {"alerts": x, "alert_rate": r}, "…": {}},
 "ensemble": {"alerts": y, "verdict_counts": {"attack": p, "normal": q}},
 "agreement": {"both_attack": i, "d28_only": j, "engine_only": k,
               "neither": l, "unpaired": m},
 "latency_ms": {"p50": ..., "p99": ..., "max": ...},
 "integrity": {"top3_sha256_verified": true, "contract_hash_verified": true,
               "versions_verified": true},
 "disclaimer": "<§11 text>"}
```

The agreement matrix joins engine lines to `decisions.jsonl` verdicts by
`key` (D28 `verdict == "attack"` vs engine `verdict == "attack"`);
unpaired keys count as neither-side for their missing half and are
reported as `agreement.unpaired`.

## 8. Failure isolation & lifecycle

- Per-line faults (bad JSON mid-file, wrong-length `x_raw`, scoring
  exception) increment `skipped`/error counters and continue — one bad
  flow never stops the tail (P0-2 spirit). A scoring exception is
  recorded as `scored: false, skip_reason: "score_error"` with the
  exception class name (message truncated to 300 chars).
- Artifact/contract/version verification failures refuse startup (§4).
- `--follow` exits cleanly on SIGINT/SIGTERM after writing the report
  (state file preserved for resume).
- The engine is stateless across run dirs; each run dir owns its engine
  outputs.

## 9. CLI & ops

```
python -m engine.cli run --run-dir DIR [--once] [--poll-s 1.0]
python -m engine.cli run --follow RUNS_ROOT        # resolves latest.json
python -m engine.cli status --run-dir DIR          # counters from state+report
```

- `--once`: consume until EOF, write report, exit (replay dirs).
- `--follow`: tail until signal, then report (live run dirs).
- Optional `service/engine.service` systemd **user** unit (no root,
  same hardening pattern as the existing service units: `Restart=on-failure`,
  no root, explicit `ExecStart` with `--follow`).
- Runbook note: live runs must start with `--record-features` for the
  engine to have vectors to score; without it the engine still runs and
  reports everything `skipped` (`no_x_raw`) — honest absence, never a
  fabricated zero.

## 10. Testing

- `tests/test_engine_unit.py`
  - shim unpickles `top3.pkl` with NO research tree on `sys.path`
    (monkeypatched clean `sys.path`/`sys.modules`).
  - `score_vector` == direct v27 `pipeline_scores` on synthetic vectors
    (including ±inf inputs exercising `InfToMedian`).
  - integrity gates: each of the 5 refusals triggered by a mutated
    fixture (bad pin, drifted contract, wrong version, missing file).
  - majority rule + per-model thresholds (boundary: score == threshold
    alerts).
  - tail: offset resume, inode reset, partial-line tolerance, skip
    reasons, idempotent key dedup.
- `tests/test_engine_integration.py`
  - synthetic `decisions.jsonl` fixture (clean/error/short-x_raw lines)
    → `--once` → assert `engine_decisions.jsonl` schema + join keys,
    `engine_report.json` counters/agreement, product files byte-identical
    (the isolation invariant, asserted directly).
- Existing suite must remain green untouched (`pytest` full run).

## 11. Honesty & provenance

Disclaimer (carried from D34, recorded in MANIFEST.json and every
report): *"v27/D34 thresholds are frozen research evidence from the
training manifold; the engine layer is an advisory second opinion, NOT a
validated production detector. Production D28/V1.9 is untouched."*

Every new file carries the repo's provenance header (origin:
`v27-fast-classifiers/scripts/bakeoff_lib.py` for `InfToMedian`;
`v28-live-eval/scripts/fit_top3.py` for the payload; delta: documented
sidecar adaptation, no research-tree imports at runtime). Version tag:
`ENGINE-V0.1` (distinct from product `RUNTIME_VERSION "V1.9"`; both
appear in engine lines to make provenance unambiguous).

`README.md` gains one additive paragraph under Layout describing the
sidecar (the only existing-file edit in this whole design, documentation
only).

## 12. Acceptance criteria

1. `pytest` — full existing suite green, untouched.
2. New engine tests green (§10).
3. On a replay dir produced by the product (with vectors) the engine
   produces `engine_decisions.jsonl` + `engine_report.json` with correct
   joins and zero writes to any product file (byte-compare before/after).
4. Each §4 gate refuses startup with an explicit error when violated.
5. `git status` shows ONLY: new `engine/` package, new tests, new service
   unit, README paragraph, this spec + plan docs.
