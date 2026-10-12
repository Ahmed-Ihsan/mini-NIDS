# Application Logging — High-Level Design

- **Date:** 2026-10-11
- **Status:** Approved 2026-10-11 (D1 allow, D2 INFO)
- **Scope:** `nids/`, `engine/`, `service/`, `deploy/observability/`
- **Approach:** A — stdlib `logging`, dual sink (journald + per-run JSON file → OpenSearch)

---

## 1. Problem

The product records its *outputs* well (decisions, incidents, correlation,
gate, triage, loop events, engine decisions — each a per-run JSONL file
shipped to OpenSearch). It records almost nothing about its *own
behaviour*:

- No module uses `logging` (only `nids/sink.py`, for syslog egress).
- About 20 ad-hoc `print()` calls carry all diagnostics; systemd
  sends them to journald unstructured, without level or module.
- Startup configuration, model/artifact loads, capture/ingest statistics,
  queue depths, thread lifecycle, timings and shutdown are never recorded.
- Several `except Exception:` blocks (e.g. `nids/capture.py`,
  `nids/aggregation.py`) swallow errors silently — no trace survives.

When something goes wrong in a live run, the operator cannot reconstruct
what the sensor was doing.

## 2. Goals / Non-goals

**Goals**

| # | Goal |
|---|------|
| G1 | Every component emits leveled, module-named log records (DEBUG → CRITICAL). |
| G2 | Records reach **journald** (human-readable) **and** a **per-run JSON file** shipped to OpenSearch. |
| G3 | DEBUG detail is available on demand, globally or per module, without code changes. |
| G4 | Every error carries a full traceback; no exception is swallowed without a record. |
| G5 | Logging never changes a score, verdict, route, or any existing output file. |
| G6 | Logging never blocks or slows the capture/scoring path measurably. |
| G7 | A "Logs" dashboard lets the operator filter by run, level, module, text. |

**Non-goals**

- Replacing the existing data streams (`decisions.jsonl`, etc.) — they
  remain the record of *what was decided*; app logs record *what the
  software did*.
- Third-party logging libraries (structlog, loguru) — stdlib only, no new
  dependency in an integrity-verified product.
- Remote log shipping beyond the existing Fluent Bit → OpenSearch stack.
- Changing the incident syslog sink (`nids/sink.py`, CONTRACTS §8.1).

## 3. Constraints (from the codebase)

| Constraint | Source | Design consequence |
|---|---|---|
| Every `nids/*.py` SHA-256 is pinned; `verify` gates service start | `PRODUCT_MANIFEST.json`, `nids.service` `ExecStartPre` | Manifest refreshed (`refresh-manifest`) in the same change; new module added to `runtime_sources`. |
| Parity golden + release gates must stay green | `tests/test_parity_golden.py`, `tests/test_release_gates.py` | Logging is side-effect-only; no code path decision depends on it. |
| CLI result JSON goes to stdout | `nids/runtime.py`, `engine/cli.py` | Logs go to **stderr only**; stdout untouched. |
| Contract-mandated stderr refusals (`nids: invalid --…: <reason>`, exit 2) | CONTRACTS §7–§9 | These `print()`s stay verbatim and are not converted to log calls (avoids duplicate stderr lines). |
| Report/sim output (`triage-sim`, `gate-sim`, `integrity verify`, …) is user-facing | `nids/cli.py`, `nids/integrity.py` | Remains `print()`; it is program output, not logging. |
| Syslog sink uses logger `nids.incident_sink.<id>` with `propagate=False` | `nids/sink.py:136` | Unaffected; setup must not touch loggers it did not create. |
| New product modules carry a provenance header | CONTRACTS §4, `nids/gate.py` precedent | `nids/logsetup.py` gets an `origin: new` header. |
| Engine is an isolated sidecar: never imports `nids`; creates ONLY `engine_decisions.jsonl`, `engine_report.json`, `engine_state.json` in the run dir | Engine design 2026-09-23 §3, §6 | Engine gets its own `engine/logsetup.py` (same interface/schema, no `nids` import). Its file `engine_app.jsonl` is a **4th** engine-owned file — an amendment to the write-isolation invariant that needs owner approval (§15 D1). |
| Capture already loses packets at high pps when the consumer is slow | CONTRACTS (D21 notes) | File/console I/O happens on a background thread (QueueHandler). |

## 4. Architecture

```
  pipeline threads (capture, flow sweep, scoring, audit, checkpoint, sink, engine tail)
        │   logger = logging.getLogger("nids.capture")  … log.debug/info/…
        ▼
  ┌──────────────────────────────┐
  │ root "nids" / "engine" logger │  level from --log-level / --log-debug
  │   └─ QueueHandler (bounded)   │  non-blocking put; overflow → drop counter
  └──────────────┬───────────────┘
                 │ (background QueueListener thread)
        ┌────────┴─────────────────────────┐
        ▼                                  ▼
  StreamHandler(stderr)              RotatingFileHandler
  ConsoleFormatter                   JsonFormatter
  → systemd → journald               → <run_dir>/app.jsonl   (nids)
    journalctl --user -u nids -f     → <run_dir>/engine_app.jsonl (engine)
                                          │
                                          ▼
                                   Fluent Bit tail → OpenSearch index
                                   nids-app → "Logs" dashboard
```

### 4.1 Components

| Unit | Responsibility | Depends on |
|---|---|---|
| `nids/logsetup.py` (new) | `configure(...)`, `attach_run_dir(...)`, `shutdown()`; formatters; bounded queue + drop counter; context (run_id, mode) injection. | stdlib only |
| `engine/logsetup.py` (new) | Same interface and record schema as `nids/logsetup.py`, kept as a separate copy so the engine stays import-isolated from `nids`. A unit test asserts both modules emit identical schemas. | stdlib only |
| `nids/cli.py`, `engine/cli.py` | Parse `--log-level`, `--log-debug`, `--log-trace`; call `configure()` first thing in `main()`; `attach_run_dir()` once the run dir exists; `shutdown()` in `finally`. | `logsetup` |
| Every `nids/*.py`, `engine/*.py` runtime module | `log = logging.getLogger(__name__)` at module top; emit records per the taxonomy in §6. | stdlib |
| `service/nids.service`, `engine.service` | Pass `--log-level INFO` explicitly (documents the default; one place to flip to DEBUG). | — |
| `deploy/observability/fluent-bit.conf` | New `[INPUT]` blocks for `app.jsonl` and `engine_app.jsonl` → index `nids-app`. | — |
| `deploy/observability/build_dashboard.py` | New sixth board, "Logs", linked in the tab strip. | — |

The two `logsetup` copies are deliberate: duplication of ~150 stdlib-only
lines is the price of keeping the engine sidecar's isolation invariant.
A parity test (`test_logsetup_parity`) fails if their schemas diverge.

### 4.2 Public interface of `nids/logsetup.py`

```python
configure(app: str,                 # "nids" | "engine"
          level: str = "INFO",      # root level for app loggers
          debug_modules: list[str] = (),   # loggers forced to DEBUG
          trace: bool = False,      # enable "<app>.flow.trace" per-flow logger
          console: bool = True) -> None
attach_run_dir(run_dir: Path, run_id: str, mode: str,
               filename: str = "app.jsonl") -> Path
dropped() -> int                    # records lost to queue overflow
shutdown(timeout_s: float = 2.0) -> None   # flush + stop listener
```

Records emitted *before* `attach_run_dir` (argument parsing, `verify`,
artifact loads) are held in a bounded in-memory buffer (`MemoryHandler`,
capacity 10 000) and flushed into the file when it is attached — so the
file contains the full startup story. Commands that never get a run dir
(`status`, `verify`, `*-sim`, `explain`) log to stderr only.

## 5. Log record schema (`app.jsonl`, schema v1)

One JSON object per line, UTF-8, `sort_keys=True`.

| Field | Type | Always | Meaning |
|---|---|---|---|
| `ts` | string | ✓ | ISO-8601 UTC with ms, `2026-10-11T04:29:00.123Z` |
| `level` | string | ✓ | `DEBUG` `INFO` `WARNING` `ERROR` `CRITICAL` |
| `logger` | string | ✓ | Dotted module name, e.g. `nids.capture` |
| `msg` | string | ✓ | Human-readable message (already %-formatted) |
| `event` | string | ✓ | Stable machine key, e.g. `capture.started`; defaults to `logger` + `.log` when not given |
| `app` | string | ✓ | `nids` or `engine` |
| `run_id` | string\|null | ✓ | Run id once attached, else `null` |
| `mode` | string\|null | ✓ | `live` / `replay` / `engine` |
| `pid`, `thread` | int, string | ✓ | Process id, thread name |
| `schema` | int | ✓ | `1` |
| `exc` | object | on error | `{type, message, traceback}` |
| *extra* | any | optional | Structured fields passed via `extra={"fields": {...}}` — e.g. `iface`, `pps`, `queue_depth`, `elapsed_ms`, `flow_key` |

Console format (journald), one line per record:

```
04:29:00.123 INFO  nids.capture      capture.started iface=wlp0s20f3 backend=dumpcap-file
```

Non-JSON-serializable extras are rendered with `repr()`; the formatter
never raises (a formatting failure produces a minimal fallback record).

## 6. What gets logged — taxonomy

Level rules applied everywhere:

- **CRITICAL** — the process is about to exit abnormally.
- **ERROR** — an operation failed and data/visibility was lost (with traceback).
- **WARNING** — degraded but continuing (fallback used, drop, retry, slow).
- **INFO** — lifecycle and low-rate state changes (≤ ~1 record/10 s steady state).
- **DEBUG** — internal steps, decisions, timings, periodic detail.
- **TRACE** (logger `nids.flow.trace`, DEBUG level, off unless `--log-trace`) — one record per flow/decision.

| Module | INFO | DEBUG | WARNING / ERROR |
|---|---|---|---|
| `cli` | command + effective config (all args), exit code — at INFO for `live`/`replay` only; DEBUG for interactive commands so `status`, sims, `explain` stay quiet (review 2026-10-11) | resolved paths, env | refusals stay the contract `print()` to stderr only (they exit before any run dir exists, so no file record) |
| `runtime` | run dir allocated, pipeline started/stopped, checkpoint written, final summary | per-stage counters every 10 s (flows in/out, queue depths, route counts, latency p50/p99) | partial-report failure, ingest-error handler failure, degraded teacher |
| `capture` | backend chosen, iface, started/stopped, dumpcap PID | packets/s, file rotation, tail offsets | dumpcap stderr lines, restarts; every currently swallowed `except` → WARNING + traceback |
| `flow` | — | sweep cycle stats (active, expired, swept) | unreadable flow dropped (replaces `print`) |
| `features`, `scoring`, `fusion` | model/artifact loaded (path, sha256, feature count) | per-batch timing, NaN-feature counts | NaN feature rejection, score fallback |
| `alerts` (teacher/eve) | eve path opened, iface consistency | eve lag, lines read | eve stale / unreadable |
| `aggregation`, `correlation` | incident opened/closed (id, type) | window state sizes, GC sweeps, quiet-law checks | swallowed exceptions → WARNING |
| `gate`, `triage` | config loaded, mode (shadow/enforce) | each rule match (non-matches are only counted — logging them made DEBUG per-flow in the 2026-10-12 lab run) | config fallback |
| `sink` | started/stopped, sent/failed totals at stop | queue depth | (existing counted-error behaviour unchanged) |
| `health`, `integrity` | doctor/verify verdicts | each check result | failed checks |
| `explain`, `xai` | explainer loaded | per-explanation timing | additivity error |
| `engine.cli`, `engine.tail`, `engine.engine`, `engine.report` | follow target resolved, run started/stopped, report written | lines tailed, classify outcomes, poll timings | periodic report failure (replaces `print`), unreadable pointer |
| `logsetup` | log file attached, shutdown with `dropped` total | — | queue overflow (rate-limited: max 1 WARNING/60 s) |

Hot-path rule: any DEBUG/TRACE call inside a per-packet or per-flow loop
is guarded by a cached `log.isEnabledFor(DEBUG)` boolean to keep the
disabled cost to a single attribute check.

## 7. Configuration

| Flag (every subcommand of both CLIs, via a shared argparse parent) | Env fallback | Default | Effect |
|---|---|---|---|
| `--log-level LEVEL` | `NIDS_LOG_LEVEL` | `INFO` | Level for all `nids.*` / `engine.*` loggers |
| `--log-debug a,b,c` | `NIDS_LOG_DEBUG` | — | Force listed loggers (prefix match, e.g. `nids.capture`) to DEBUG |
| `--log-trace` | `NIDS_LOG_TRACE=1` | off | Enable per-flow `nids.flow.trace` records |
| `--log-file-max-mb N` | — | `50` | Rotation size |
| `--log-file-backups N` | — | `5` | Rotated files kept (`app.jsonl.1` … `.5`) |
| `--no-log-file` | — | off | stderr only |

Precedence: CLI flag > env var > default. An invalid level is a startup
refusal (`nids: invalid --log-level: <reason>`, exit 2), consistent with
the other `--…` refusals.

Switching the service to full DEBUG: edit `--log-level DEBUG` in
`service/nids.service`, `systemctl --user daemon-reload && systemctl
--user restart nids`.

## 8. Performance & volume

- **Non-blocking:** pipeline threads only enqueue (`put_nowait`) into a
  bounded queue (50 000 records). Formatting and I/O happen on the
  listener thread. On overflow the record is dropped and counted;
  `dropped` appears in the periodic stats and the shutdown record.
- **Budget:** at INFO, expected < 1 MB/day. At DEBUG (no trace), estimated
  ≈ 20–60 MB/hour, bounded on disk by rotation (≤ 300 MB per run).
  TRACE is for short sessions only; it can exceed 1 GB/hour at lab rates.
- **Verification:** the existing live-validation harness throughput
  (≈ 6.4 k pkt/s) is re-measured at INFO and DEBUG; acceptance is
  ≤ 2 % ingest regression at INFO and no new capture drops at DEBUG.

## 9. Error handling

- Formatter and handlers never raise into callers (stdlib `handleError`
  overridden to count, not print).
- If the run dir becomes unwritable, the file handler is disabled after
  the first failure (one ERROR to stderr) and console logging continues.
- `sys.excepthook` and `threading.excepthook` are installed to log
  uncaught exceptions at CRITICAL with traceback before the default hook
  runs.
- SIGTERM/SIGINT path (`cmd_live._bye`) calls `logsetup.shutdown()` so
  buffered records are flushed before exit.

## 10. Observability integration

- **Fluent Bit:** two `[INPUT]` tail blocks (`app.jsonl*`,
  `engine_app.jsonl*`), parser `nids_json`, `Rotate_Wait 30`, tag
  `nids.app`, one `[OUTPUT]` to index `nids-app` (time key `ts`).
- **Dashboard "Logs"** (sixth board, linked from the tab strip):
  level counts over time (stacked bar), ERROR/CRITICAL table (latest
  first, with `exc.type`), top loggers by volume, saved search with
  filters for `run_id`, `level`, `logger`, `event`, free text.
  Follows the existing design rules (red only for act-now numbers).
- This stays in the observability layer (`NOT_PRODUCT.md`); the product
  itself only writes the file.

## 11. Contract & manifest changes

- **PRODUCT_CONTRACTS.md:** new section "§10 Application log (V1.11)"
  defining the record schema (§5 here), file location/rotation, level
  semantics, the stdout/stderr split, and the guarantee that app logs
  never alter decisions.
- **Engine design 2026-09-23 §6 write isolation:** amended to list
  `engine_app.jsonl` (+ rotated `.1`–`.5`) as engine-owned; the
  integration test's "product files byte-identical" check is unchanged.
- **PRODUCT_MANIFEST.json:** add `product/v1.9/nids/logsetup.py` to
  `runtime_sources`; refresh SHAs of every touched module via
  `python3 -m nids.cli refresh-manifest`; `verify` must PASS.

## 12. Testing strategy

| Layer | Test |
|---|---|
| Unit (`tests/test_logsetup.py`) | JSON schema fields present & typed; console format; level/precedence resolution; `--log-debug` prefix match; trace logger gated; pre-attach buffer flushed into file; rotation; overflow drop counter; formatter never raises on bad extras; excepthooks log CRITICAL; `shutdown` flushes. |
| Contract | stdout of `replay`/`status`/`engine run --once` byte-identical with logging at DEBUG; contract stderr refusals unchanged; sink logger untouched. |
| Parity | `test_parity_golden.py` and `test_release_gates.py` pass at `--log-level DEBUG --log-trace`. |
| Integration | Replay of a fixture PCAP produces `app.jsonl` containing the lifecycle events (`run.started`, `capture.started`, `model.loaded`, `run.stopped`) in order. |
| Swallowed errors | Inject a failure in each formerly silent `except` → assert a WARNING with traceback. |
| Service | `test_service_unit.py` asserts `--log-level` present in unit files. |
| Performance | Harness throughput re-measured (§8) — manual, results recorded in `docs/`. |

## 13. Rollout

1. Land `logsetup` + CLI wiring + contract text (no module records yet) — tests green, manifest refreshed.
2. Instrument modules in batches (capture/runtime/flow → scoring/alerts → aggregation/correlation/gate/triage → engine → health/xai), replacing diagnostic `print()`s and silent `except`s.
3. Fluent Bit inputs + "Logs" dashboard.
4. Service units: explicit `--log-level INFO`; restart; confirm records in journald and OpenSearch.
5. Performance check at INFO and DEBUG; record results.

Each step is independently shippable and keeps `verify` + parity green.

## 14. Risks

| Risk | Mitigation |
|---|---|
| DEBUG volume fills disk | Rotation cap per run; TRACE opt-in only; `archive` already compresses old runs. |
| Logging slows capture → packet loss | Queue-based async I/O; guarded hot-path calls; measured acceptance (§8). |
| Accidental behaviour change in instrumented code | Parity golden + release gates at DEBUG; reviews confined to added log lines. |
| Duplicate stderr lines with contract prints | Contract refusals are not converted. |
| Two `logsetup` copies drift apart | Schema parity test across both modules. |
| Manifest drift blocks service start | `refresh-manifest` + `verify` part of every step's definition of done. |

## 15. Decisions (owner sign-off 2026-10-11)

| # | Decision | Outcome |
|---|---|---|
| D1 | Allow the engine sidecar a 4th run-dir file, `engine_app.jsonl` (amends engine write-isolation). Alternative: engine logs to journald only. | **Approved: allow.** |
| D2 | Default service level `INFO` (DEBUG via one flag edit). Alternative: run the service at `DEBUG` permanently. | **Approved: INFO.** |
