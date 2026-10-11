# Application Logging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give `nids` and the `engine` sidecar leveled, module-named logging (DEBUG→CRITICAL) to journald and a per-run JSON file shipped to OpenSearch, without changing any decision or existing output.

**Architecture:** One stdlib-only module `logsetup.py` (byte-identical copies in `nids/` and `engine/` to keep the sidecar import-isolated) configures a bounded `QueueHandler` → background listener → stderr console + rotating `app.jsonl` / `engine_app.jsonl`. Modules use `logging.getLogger(__name__)`. Fluent Bit tails the files into index `nids-app`; a sixth dashboard "Logs" reads it.

**Tech Stack:** Python 3.13 stdlib `logging` / `logging.handlers` / `queue`; pytest + unittest; Fluent Bit; OpenSearch Dashboards.

**Spec:** `docs/superpowers/specs/2026-10-11-application-logging-design.md` (approved 2026-10-11, D1 allow, D2 INFO)

## Global Constraints

- Stdlib only — no new entry in `requirements.txt`.
- Logs go to **stderr only**; stdout of every command stays byte-identical.
- Contract refusal prints (`nids: invalid --…: <reason>`, exit 2; `engine: --follow: …`) stay verbatim `print(..., file=sys.stderr)` — never converted.
- Report/sim output prints in `nids/cli.py`, `nids/integrity.py`, `engine/cli.py` JSON results stay `print()`.
- `nids/sink.py` syslog logger (`nids.incident_sink.<id>`, `propagate=False`) must remain untouched.
- No change to any score, verdict, route, or line of `decisions.jsonl`, `incidents.jsonl`, `correlation.jsonl`, `gate.jsonl`, `triage.jsonl`, `loop_events.jsonl`, `engine_decisions.jsonl`.
- Record schema v1 fields: `ts` (ISO-8601 UTC ms, `Z`), `level`, `logger`, `msg`, `event`, `app`, `run_id`, `mode`, `pid`, `thread`, `schema`=1, optional `exc` `{type,message,traceback}`, plus extras; `json.dumps(..., sort_keys=True)`.
- Defaults: level `INFO`; rotation `50` MB × `5` backups; queue `50000`; pre-attach buffer `10000`; overflow WARNING at most once per `60` s; stats every `10` s at DEBUG.
- Env fallbacks: `NIDS_LOG_LEVEL`, `NIDS_LOG_DEBUG`, `NIDS_LOG_TRACE=1`. Precedence: flag > env > default.
- Every task touching `nids/*.py` ends with `python3 -m nids.cli refresh-manifest` and `python3 -m nids.cli verify` → `INTEGRITY: PASS`. A new `nids/*.py` must be added to `PRODUCT_MANIFEST.json` `runtime_sources.files` by hand first (P6 completeness; refresh only updates existing entries).
- New `nids/*.py` / `engine/*.py` modules carry the `Provenance` docstring header (`origin: new`, `source: n/a`, `baseline: 235240e…`, `delta: new module (2026-10-11, application logging spec)`), as in `nids/gate.py`.
- Test command: `python3 -m pytest tests -q` from the repo root (`/home/ahmed/anaconda3/bin/python3`).

## Review Focus

1. **Run dir becomes unwritable mid-run** (disk full, deleted dir) → one ERROR on stderr, file handler disabled, console logging and the pipeline continue. Test in Task 1 (`test_file_failure_disables_file_handler_only`).
2. **Process killed by SIGTERM during the 30 s scorer load** → records emitted so far reach stderr; no `app.jsonl` is created because no run dir exists (P0-1 no-litter). Test in Task 2 (`test_refusal_writes_no_app_log`).
3. **Unserialisable extras** (sets, bytes, numpy scalars, NaN) → record still written, value `repr()`'d, NaN as `null`-safe string; never raises. Test in Task 1 (`test_bad_extras_never_raise`).
4. **Repeated `configure()` in one process** (tests call `main()` many times; replay inside live harness) → no duplicated handlers, no leaked listener threads. Test in Task 1 (`test_configure_is_idempotent`).
5. **Burst faster than the listener** (DEBUG at lab pps) → callers never block; drops counted and surfaced in `dropped()` and the shutdown record. Test in Task 1 (`test_overflow_counts_and_never_blocks`).

---

## File Structure

| File | Action | Responsibility |
|---|---|---|
| `nids/logsetup.py` | Create | configure / attach / shutdown, formatters, queue, buffer, hooks, `ev()` helper |
| `engine/logsetup.py` | Create | byte-identical copy of `nids/logsetup.py` |
| `tests/test_logsetup.py` | Create | unit tests of the module + copy parity |
| `tests/test_logging_integration.py` | Create | end-to-end replay → `app.jsonl`; stdout/parity at DEBUG |
| `nids/cli.py` | Modify | shared log-flag parent parser, configure/attach/shutdown wiring |
| `nids/runtime.py`, `nids/flow.py`, `nids/capture.py` | Modify | Task 3 instrumentation |
| `nids/{features,scoring,fusion,alerts,aggregation,correlation,gate,triage,sink,health,integrity,explain,xai,archive,netiface,queue,evaluation,labeval}.py` | Modify | Task 4 instrumentation |
| `engine/cli.py`, `engine/tail.py`, `engine/engine.py`, `engine/report.py` | Modify | Task 5 |
| `service/nids.service`, `service/engine.service` | Modify | explicit `--log-level INFO` |
| `PRODUCT_CONTRACTS.md` | Modify | new §10 Application log (V1.11) |
| `PRODUCT_MANIFEST.json` | Modify | add `nids/logsetup.py`; refreshed SHAs |
| `docs/superpowers/specs/2026-09-23-ensemble-engine-design.md` | Modify | §6 write-isolation lists `engine_app.jsonl` |
| `deploy/observability/fluent-bit.conf`, `build_dashboard.py` | Modify | Task 6 |
| `tests/test_flow_sweep.py:99`, `tests/test_p0_hardening.py:1115`, `tests/test_engine_unit.py:643` | Modify | stderr-text asserts → `assertLogs` / `caplog` |
| `tests/test_service_unit.py` | Modify | assert `--log-level INFO` in both units |

---

### Task 1: `nids/logsetup.py` core module

**Files:**
- Create: `nids/logsetup.py`
- Create: `tests/test_logsetup.py`
- Modify: `PRODUCT_MANIFEST.json` (add entry)

**Interfaces:**
- Produces:
  - `configure(app: str, level: str = "INFO", debug_modules: Sequence[str] = (), trace: bool = False, console: bool = True, file_enabled: bool = True, max_mb: int = 50, backups: int = 5, stream: TextIO | None = None) -> None` — `app` ∈ {`"nids"`, `"engine"`}; raises `ValueError("unknown level: X")` on a bad level. `stream` defaults to `sys.stderr` resolved at emit time (tests pass `io.StringIO`).
  - `resolve_options(cli_level: str | None, cli_debug: str | None, cli_trace: bool, env: Mapping[str, str]) -> tuple[str, list[str], bool]` — flag > env > default.
  - `attach_run_dir(run_dir: Path, run_id: str, mode: str, filename: str = "app.jsonl") -> Path | None` — `None` when `file_enabled=False`.
  - `ev(event: str, **fields) -> dict` — returns the `extra=` dict: `{"event": event, "fields": fields}`.
  - `dropped() -> int`
  - `shutdown(timeout_s: float = 2.0) -> None`
  - Logger names: `"<app>"` root (propagate False), `"<app>.flow.trace"` trace logger.

- [ ] **Step 1: Write failing tests in `tests/test_logsetup.py`** (each test calls `logsetup.shutdown()` in teardown)

```python
def test_json_record_schema(tmp_path):
    configure("nids", level="DEBUG", stream=io.StringIO())
    attach_run_dir(tmp_path, "run-x", "replay")
    logging.getLogger("nids.capture").info("hi %s", "there",
                                           extra=ev("capture.started", iface="eth0"))
    shutdown()
    rec = [json.loads(l) for l in (tmp_path / "app.jsonl").read_text().splitlines()][-2]  # last is logsetup.shutdown
    assert rec["msg"] == "hi there" and rec["event"] == "capture.started"
    assert rec["iface"] == "eth0" and rec["level"] == "INFO"
    assert rec["logger"] == "nids.capture" and rec["app"] == "nids"
    assert rec["run_id"] == "run-x" and rec["mode"] == "replay" and rec["schema"] == 1
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", rec["ts"])
    assert {"pid", "thread"} <= rec.keys()

def test_default_event_is_logger_dot_log(tmp_path): ...   # no extra → event == "nids.capture.log"
def test_console_line_format():                           # stream line matches
    # r"^\d\d:\d\d:\d\d\.\d{3} INFO  nids\.capture\s+capture\.started hi there iface=eth0$"
def test_exception_carries_traceback(tmp_path):           # log.exception(...) → rec["exc"]["type"] == "ValueError", "Traceback" in rec["exc"]["traceback"]
def test_level_filters_debug():                           # level INFO → debug line absent from stream
def test_debug_modules_prefix(): # level INFO, debug_modules=["nids.capture"] → nids.capture.sub DEBUG shown, nids.gate DEBUG hidden
def test_trace_off_by_default(): # debug_modules=["nids.flow"] → nids.flow.trace DEBUG hidden; trace=True → shown
def test_resolve_options_precedence():
    assert resolve_options(None, None, False, {}) == ("INFO", [], False)
    assert resolve_options(None, None, False, {"NIDS_LOG_LEVEL": "debug", "NIDS_LOG_DEBUG": "a,b", "NIDS_LOG_TRACE": "1"}) == ("DEBUG", ["a", "b"], True)
    assert resolve_options("WARNING", "c", False, {"NIDS_LOG_LEVEL": "DEBUG"}) == ("WARNING", ["c"], False)
def test_bad_level_raises():                              # configure("nids", level="LOUD") → ValueError "unknown level: LOUD"
def test_prattach_buffer_flushed(tmp_path):               # info before attach appears in file, in order, run_id null on it
def test_buffer_capped_at_10000(tmp_path):                # 10_050 records pre-attach → file has the last 10_000 + later ones
def test_rotation(tmp_path):                              # max_mb tiny via monkeypatched MAX_BYTES_PER_MB=1 → app.jsonl.1 exists, ≤5 backups
def test_file_disabled(tmp_path):                         # file_enabled=False → attach returns None, no file
def test_file_failure_disables_file_handler_only(tmp_path):  # Review Focus 1: chmod dir 0o500 after attach / patch handler emit to raise OSError → one "ERROR" line on stream containing "app log file disabled", later records still on stream, no exception
def test_bad_extras_never_raise(tmp_path):                # Review Focus 3: ev("x", s={1}, b=b"\x00", n=float("nan"), o=object()) → line is valid JSON
def test_configure_is_idempotent():                       # Review Focus 4: configure ×3 → logging.getLogger("nids").handlers has exactly 1 handler; threading.active_count() unchanged after shutdown
def test_overflow_counts_and_never_blocks(monkeypatch):   # Review Focus 5: QUEUE_SIZE=10, listener paused → 1000 records in < 0.5 s, dropped() > 0, shutdown record has dropped field
def test_excepthooks_log_critical(tmp_path):              # threading.Thread raising → CRITICAL record with exc
def test_sink_logger_untouched():                         # IncidentSink-style logger "nids.incident_sink.1" with propagate False keeps its handlers/level after configure
```

- [ ] **Step 2: Run** `python3 -m pytest tests/test_logsetup.py -q` — Expected: FAIL, `ModuleNotFoundError: nids.logsetup`.

- [ ] **Step 3: Implement `nids/logsetup.py`.** Approach decisions:
  - Module globals: `_CTX = {"app": None, "run_id": None, "mode": None}`, `_dropped`, `_listener`, `_router`. Module constants `QUEUE_SIZE = 50000`, `BUFFER_SIZE = 10000`, `MAX_BYTES_PER_MB = 1024 * 1024`, `OVERFLOW_WARN_S = 60`.
  - `_BoundedQueueHandler(QueueHandler)`: `enqueue` does `put_nowait`, on `queue.Full` increments `_dropped` (and emits the rate-limited overflow WARNING directly via the router, not the queue). Its `prepare()` must snapshot `_CTX` onto the record (`record.app/run_id/mode`) so records buffered pre-attach keep `run_id=None`.
  - `_Router(logging.Handler)` is the single listener handler: holds the console handler, an optional file handler, and a `collections.deque(maxlen=BUFFER_SIZE)` used until `attach_run_dir`; on attach it drains the deque into the file. On a file-handler `OSError` it drops the file handler and writes one ERROR line `"app log file disabled: <err>"` to the console.
  - `_JsonFormatter.format` builds the schema dict, merges `record.fields`, falls back per-value to `repr()` when `json.dumps` fails, uses `allow_nan=False` with NaN → `"nan"` string; on any failure returns a minimal `{"ts","level","logger","msg":"<format error>", "schema":1}`.
  - `_ConsoleFormatter`: `f"{HH:MM:SS.mmm} {level:<5} {logger:<17} {event} {msg}"` + `" k=v"` per field; event omitted when it is the default; traceback appended on following lines.
  - `configure` calls `shutdown()` first (idempotence), sets `logging.getLogger(app)` level + `propagate=False`, sets each `debug_modules` logger to DEBUG, sets `f"{app}.flow.trace"` to `DEBUG if trace else WARNING`, installs `sys.excepthook`/`threading.excepthook` wrappers that log CRITICAL then chain to the previous hook.
  - `shutdown` logs `logsetup.shutdown` INFO with `dropped`, stops the listener with `timeout_s`, closes handlers, removes the queue handler, restores hooks.
  - Add `"product/v1.9/nids/logsetup.py": {"sha256": "<placeholder>"}` to `PRODUCT_MANIFEST.json` `runtime_sources.files` (mirror the shape of neighbouring entries).

- [ ] **Step 4: Run** `python3 -m pytest tests/test_logsetup.py -q` — Expected: all PASS.

- [ ] **Step 5: Refresh + verify + full suite**

Run: `python3 -m nids.cli refresh-manifest && python3 -m nids.cli verify && python3 -m pytest tests -q`
Expected: `INTEGRITY: PASS`; suite green (no other file changed).

- [ ] **Step 6: Commit**

```bash
git add nids/logsetup.py tests/test_logsetup.py PRODUCT_MANIFEST.json
git commit -m "feat(logging): stdlib logsetup module — queue, JSON + console, run-dir file"
```

---

### Task 2: `nids` CLI wiring, service units, contract

**Files:**
- Modify: `nids/cli.py` (`main()` ~L1609, `cmd_replay` L394, `cmd_live` L425)
- Modify: `service/nids.service:31`, `tests/test_service_unit.py`
- Modify: `PRODUCT_CONTRACTS.md` (append §10)
- Create: `tests/test_logging_integration.py`

**Interfaces:**
- Consumes: Task 1 `configure`, `resolve_options`, `attach_run_dir`, `shutdown`, `ev`.
- Produces: every `nids` subcommand accepts `--log-level`, `--log-debug`, `--log-trace`, `--log-file-max-mb`, `--log-file-backups`, `--no-log-file` (shared `argparse` parent `_log_parent()` passed via `parents=[...]` to each `sub.add_parser`). Events: `cli.start` (INFO, fields `cmd`, `args` = `vars(args)` minus non-JSON), `cli.exit` (INFO, field `rc`), `run.attached` (INFO, `run_dir`).

- [ ] **Step 1: Write failing tests in `tests/test_logging_integration.py`**

```python
def test_replay_writes_app_log_lifecycle(tmp_path):
    from scapy.all import wrpcap
    from tests.test_evaluation import _flow_pkts, _FlowDurationScorer
    pcap = tmp_path / "f.pcap"; wrpcap(str(pcap), _flow_pkts(1789413000.0))
    out = tmp_path / "run"
    with mock.patch("nids.cli._scorer", return_value=_FlowDurationScorer()):
        rc = main(["replay", str(pcap), "--out", str(out), "--log-level", "DEBUG"])
    assert rc == 0
    events = [json.loads(l)["event"] for l in (out / "app.jsonl").read_text().splitlines()]
    for e in ("cli.start", "run.attached", "cli.exit", "logsetup.shutdown"):
        assert e in events
    assert events.index("cli.start") < events.index("run.attached") < events.index("cli.exit")

def test_stdout_identical_with_and_without_debug(tmp_path):
    # run the replay above twice (INFO vs DEBUG --log-trace) into two out dirs with redirect_stdout;
    # stdout strings equal; decisions.jsonl equal after dropping volatile fields the existing
    # parity tests already drop (reuse their helper if one exists, else compare `key`,`verdict`,`route` per line)

def test_refusal_writes_no_app_log(tmp_path):   # Review Focus 2
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = main(["replay", "x.pcap", "--known-resolvers", "999.1.1.1", "--out", str(tmp_path / "r")])
    assert rc == 2 and "nids: invalid --known-resolvers:" in err.getvalue()
    assert not (tmp_path / "r").exists()

def test_invalid_log_level_refuses():
    # main(["status", "--log-level", "LOUD"]) → rc 2, stderr "nids: invalid --log-level: unknown level: LOUD"

def test_status_logs_to_stderr_only(tmp_path):  # no app.jsonl created anywhere under tmp_path
```

In `tests/test_service_unit.py` add:

```python
def test_log_level_info_explicit(self):
    argv = _exec_start_argv(_unit())
    self.assertEqual(argv[argv.index("--log-level") + 1], "INFO")
```

- [ ] **Step 2: Run** `python3 -m pytest tests/test_logging_integration.py tests/test_service_unit.py -q` — Expected: FAIL (`unrecognized arguments: --log-level`).

- [ ] **Step 3: Implement in `nids/cli.py`.**
  - `_log_parent() -> argparse.ArgumentParser` (add_help=False) with the six flags (`--log-level` default `None` so env can apply; `--log-file-max-mb` default 50; `--log-file-backups` default 5).
  - In `main()`: after `parse_args`, `level, dbg, trace = resolve_options(...)`; `configure("nids", ...)` inside `try`; on `ValueError` print `nids: invalid --log-level: <e>` to stderr, return 2. Wrap the dispatch in `try/finally: shutdown()`; log `cli.start` before and `cli.exit` with `rc` after.
  - `cmd_replay`: after `out_dir` is known → `attach_run_dir(Path(out_dir), Path(out_dir).name, "replay")`. `cmd_live`: right after `run_dir = allocate_run_dir(...)` → `attach_run_dir(run_dir, run_dir.name, "live")`.
  - Replace `print("live: stop requested during scorer load — clean exit")` — **keep** it (stdout) and add `log.info(..., extra=ev("live.stop_during_load"))`.
- [ ] **Step 4: Service unit** — `service/nids.service` ExecStart: insert `--log-level INFO` after `live`.
- [ ] **Step 5: Contract** — append `## 10. Application log (V1.11)` to `PRODUCT_CONTRACTS.md`: file location `<run_dir>/app.jsonl` (+ `.1`–`.5`), schema v1 table (copy spec §5), level semantics (spec §6 rules list), stdout/stderr split, flags table (spec §7), and the sentence "App logs never alter a score, verdict, route or any other run file."
- [ ] **Step 6: Run** `python3 -m pytest tests/test_logging_integration.py tests/test_service_unit.py -q` — Expected: PASS.
- [ ] **Step 7: Refresh + verify + full suite** — `python3 -m nids.cli refresh-manifest && python3 -m nids.cli verify && python3 -m pytest tests -q` → `INTEGRITY: PASS`, green.
- [ ] **Step 8: Commit**

```bash
git add nids/cli.py service/nids.service tests/test_service_unit.py tests/test_logging_integration.py PRODUCT_CONTRACTS.md PRODUCT_MANIFEST.json
git commit -m "feat(logging): nids CLI log flags, run-dir app.jsonl, service INFO, contract §10"
```

---

### Task 3: Instrument the capture → flow → runtime path

**Files:**
- Modify: `nids/runtime.py` (L865, L1051, L1261, L1298, `Pipeline.__init__` L513, `handle_flow` L621/L697, `run_live_mode` L1220, `run_replay` L1179, new `StatsThread` beside `CheckpointThread` L1154)
- Modify: `nids/flow.py:77`, `nids/capture.py` (L108, 151, 162, 212, 230; backend selection in `run_live` L190)
- Modify tests: `tests/test_flow_sweep.py:99`, `tests/test_p0_hardening.py:1115`
- Test: `tests/test_logging_integration.py` (append)

**Interfaces:**
- Consumes: `ev()`; logger names `nids.runtime`, `nids.flow`, `nids.flow.trace`, `nids.capture`.
- Produces: events `run.started` / `run.stopped` (INFO; fields `mode`, `iface`, `out_dir` / `flows`, `elapsed_s`), `pipeline.stats` (DEBUG every 10 s; fields from `Pipeline.partial_snapshot()` counters + `log_dropped`), `capture.started` / `capture.stopped` (INFO; `backend`, `iface`, `pid`), `flow.decision` (trace; `key`, `verdict`, `route`, `fused`), `checkpoint.written` (DEBUG), plus WARNING/ERROR replacements below.

- [ ] **Step 1: Update existing tests to assert on log records instead of stderr text** (message text kept identical):
  - `test_flow_sweep.py:99` → `with self.assertLogs("nids.flow", "WARNING") as cm:` around `sweep(...)`; assert `"sweep dropped unreadable flow bad"` and `"RuntimeError('unreadable flow state')"` in `"\n".join(cm.output)`.
  - `test_p0_hardening.py:1115` → `assertLogs("nids.runtime", "ERROR")`, assert `"NIDS: partial report failed"` in output.
- [ ] **Step 2: Add failing tests** to `tests/test_logging_integration.py`:

```python
def test_replay_logs_run_and_capture_events(tmp_path):   # same replay fixture as Task 2, DEBUG
    # events include "run.started", "capture.started", "capture.stopped", "run.stopped" in that order
def test_trace_logs_one_record_per_decision(tmp_path):    # --log-trace → count("flow.decision") == number of lines in decisions.jsonl
def test_no_trace_by_default(tmp_path):                   # DEBUG without --log-trace → no "flow.decision"
def test_sweeper_exception_is_logged(self):               # patch nids.flow.sweep to raise inside capture sweeper loop → assertLogs("nids.capture","WARNING") with exc_info
```

- [ ] **Step 3: Run** `python3 -m pytest tests/test_logging_integration.py tests/test_flow_sweep.py tests/test_p0_hardening.py -q` — Expected: new tests FAIL.
- [ ] **Step 4: Implement.**
  - Each module: `log = logging.getLogger(__name__)`; `nids/runtime.py` also `trace = logging.getLogger("nids.flow.trace")`.
  - `print(..., file=sys.stderr)` at `runtime.py:865` → `log.error(same text, exc_info=True)`; `:1051` → `log.error("NIDS: partial report failed: %r", e)`; `flow.py:77` → `log.warning("NIDS: sweep dropped unreadable flow %s: %r", k, e)`. `runtime.py:1261` (`WARNING: teacher`) → keep the stdout print, add `log.warning(..., extra=ev("teacher.degraded"))`. `runtime.py:1298` (`live on …`) → keep print, add `log.info(..., extra=ev("run.started", ...))`.
  - Swallowed `except Exception: pass` in `capture.py`: L151 (proc stop) and L212 (sweeper loop) → `log.warning("…", exc_info=True)`; L108, L162, L230 (close calls) → `log.debug("close failed", exc_info=True)`.
  - `handle_flow` after `jappend(self.decisions_path, rec)` (L697): `if self._trace_on: trace.debug("decision", extra=ev("flow.decision", key=..., verdict=..., route=..., fused=...))` where `self._trace_on = trace.isEnabledFor(logging.DEBUG)` is cached in `__init__`.
  - `StatsThread(pipeline, interval_s=10.0)`: daemon thread mirroring `CheckpointThread`; started/stopped next to it in `run_live_mode`/`run_replay` only when `log.isEnabledFor(DEBUG)`; each tick `log.debug("stats", extra=ev("pipeline.stats", **counters, log_dropped=logsetup.dropped()))`.
- [ ] **Step 5: Run** the Step 3 command — Expected: PASS.
- [ ] **Step 6: Refresh + verify + full suite** (Global Constraints command) → `INTEGRITY: PASS`, green, including `test_parity_golden.py` and `test_release_gates.py`.
- [ ] **Step 7: Commit**

```bash
git add nids/runtime.py nids/flow.py nids/capture.py tests/ PRODUCT_MANIFEST.json
git commit -m "feat(logging): instrument capture, flow sweep and runtime pipeline"
```

---

### Task 4: Instrument detection, correlation and support modules

**Files:**
- Modify: `nids/features.py`, `scoring.py`, `fusion.py`, `alerts.py`, `aggregation.py` (L277), `correlation.py`, `gate.py`, `triage.py`, `sink.py` (lifecycle only), `health.py`, `integrity.py`, `explain.py`, `xai.py`, `archive.py` (L241), `netiface.py`, `queue.py`, `evaluation.py`, `labeval.py`
- Test: `tests/test_logging_modules.py` (create)

**Interfaces:**
- Consumes: `ev()`.
- Produces events (INFO unless noted): `model.loaded` (`path`, `sha256`, `features`), `scoring.batch` (DEBUG, `n`, `elapsed_ms`), `features.nan_rejected` (WARNING, `key`, `columns`), `teacher.eve_opened` (`path`), `teacher.lag` (DEBUG, `lag_s`), `incident.opened` / `incident.closed` (`incident_id`, `type`), `aggregation.on_close_failed` (WARNING, exc), `correlation.gc` (DEBUG, sizes), `gate.config` (`mode`, `mm_floor`, `mcast`), `gate.evaluated` (DEBUG, `incident_id`, `outcome`, `rule`), `triage.rules_loaded` (`n`), `sink.started` / `sink.stopped` (`sent`, `failed`, `dropped`), `health.check` (DEBUG, `name`, `ok`), `integrity.verdict` (`verdict`, `checks`), `explain.loaded`, `explain.additivity_error` (WARNING), `archive.skip` (WARNING, `path`, exc), `iface.resolved` (`iface`).

- [ ] **Step 1: Write failing tests** in `tests/test_logging_modules.py`, one per behaviour, using `assertLogs(<logger>, <level>)` around the smallest existing entry point the module's current tests already use:

```python
def test_aggregation_on_close_failure_is_logged(self):  # Aggregator(on_close=raise RuntimeError) closing one incident → WARNING on "nids.aggregation" with exc_info, record still written (existing assert)
def test_gate_config_logged(self):                      # IncidentGate(mm_floor=0.9, ...) → INFO "gate.config" with mode/mm_floor
def test_gate_evaluation_debug(self):                   # one evaluate → DEBUG "gate.evaluated"
def test_integrity_verdict_logged(self):                # nids.integrity.verify() → INFO "integrity.verdict"; stdout text unchanged (capture and compare to existing expectation)
def test_archive_oserror_logged(self):                  # existing archive OSError path → WARNING with path
def test_sink_logger_still_isolated(self):              # after configure("nids", level="DEBUG"), IncidentSink logger.propagate is False and has exactly its own handler
```

- [ ] **Step 2: Run** `python3 -m pytest tests/test_logging_modules.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement** — add `log = logging.getLogger(__name__)` and the events above at the corresponding load/open/close/evaluate points. `aggregation.py:277` `except Exception: pass` → `log.warning("on_close failed", exc_info=True, extra=ev("aggregation.on_close_failed"))`. `archive.py:241` → WARNING with `path`. `sink.py`: only add `sink.started`/`sink.stopped` on the module logger `nids.sink` — do not touch `self._logger`. Report prints in `integrity.py` stay.
- [ ] **Step 4: Run** Step 2 command — Expected: PASS.
- [ ] **Step 5: Refresh + verify + full suite** → `INTEGRITY: PASS`, green.
- [ ] **Step 6: Commit**

```bash
git add nids/ tests/test_logging_modules.py PRODUCT_MANIFEST.json
git commit -m "feat(logging): instrument scoring, teacher, aggregation, correlation, gate, triage and support modules"
```

---

### Task 5: Engine sidecar logging

**Files:**
- Create: `engine/logsetup.py` (copy of `nids/logsetup.py`)
- Modify: `engine/cli.py` (`main` L108, `_resolve_follow` L33, `cmd_run`), `engine/tail.py:276`, `engine/engine.py`, `engine/report.py`
- Modify: `service/engine.service:15`, `tests/test_service_unit.py`, `tests/test_engine_unit.py:643`, `tests/test_engine_integration.py`
- Modify: `tests/test_logsetup.py` (parity test)
- Modify: `docs/superpowers/specs/2026-09-23-ensemble-engine-design.md` §6

**Interfaces:**
- Consumes: `engine.logsetup` — same API as Task 1 with `app="engine"`, filename `"engine_app.jsonl"`, mode `"engine"`.
- Produces: events `engine.follow_resolved` (`run_dir`), `engine.started` / `engine.stopped`, `engine.report_written` (DEBUG), `engine.report_failed` (ERROR, exc), `tail.poll` (DEBUG, `lines`, `scored`, `skipped`), `engine.artifact_loaded` (`sha256`).

- [ ] **Step 1: Failing tests**

```python
# tests/test_logsetup.py
def test_engine_copy_byte_identical():
    root = Path(__file__).resolve().parent.parent
    assert (root / "nids/logsetup.py").read_bytes() == (root / "engine/logsetup.py").read_bytes()

# tests/test_engine_integration.py — extend the existing --once test
#   after main(["run", "--run-dir", rd, "--once", "--log-level", "DEBUG"]):
#   (rd / "engine_app.jsonl") exists, contains "engine.started" and "engine.stopped";
#   product files byte-identical check unchanged;
#   the isolation invariant's allowed-file set becomes {engine_decisions.jsonl, engine_report.json, engine_state.json, engine_app.jsonl}

# tests/test_engine_integration.py
def test_engine_does_not_import_nids():   # run `python3 -c "import engine.cli, sys; print([m for m in sys.modules if m == 'nids' or m.startswith('nids.')])"` → prints []
```

  `test_engine_unit.py:643` → `caplog.at_level(logging.ERROR, logger="engine.tail")`; assert `"engine: periodic report failed: boom"` in `caplog.text`.
  `test_service_unit.py` → same `--log-level INFO` assert for `service/engine.service`.
- [ ] **Step 2: Run** `python3 -m pytest tests/test_logsetup.py tests/test_engine_unit.py tests/test_engine_integration.py tests/test_service_unit.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement.** `cp nids/logsetup.py engine/logsetup.py`. In `engine/cli.py` add the same `_log_parent()` flags to `run` and `status`, configure/shutdown around dispatch (invalid level → `engine: invalid --log-level: …`, rc 2), `attach_run_dir(run_dir, run_dir.name, "engine", "engine_app.jsonl")` once `run_dir` is resolved in `cmd_run`. `_resolve_follow` refusal prints stay; `print(f"engine: following …")` stays (stdout) + `log.info(..., extra=ev("engine.follow_resolved", run_dir=str(rd)))`. `tail.py:276` print → `log.error("engine: periodic report failed: %s", e, exc_info=True)`. `service/engine.service`: insert `--log-level INFO` after `run`. Amend engine spec §6 write-isolation bullet to list `engine_app.jsonl` (+ `.1`–`.5`) with a dated note "amended 2026-10-11, application logging spec D1".
- [ ] **Step 4: Run** Step 2 command — Expected: PASS. Then full suite → green.
- [ ] **Step 5: Commit**

```bash
git add engine/ service/engine.service tests/ docs/superpowers/specs/2026-09-23-ensemble-engine-design.md
git commit -m "feat(logging): engine sidecar logging to engine_app.jsonl (isolated copy of logsetup)"
```

---

### Task 6: Fluent Bit inputs and "Logs" dashboard

**Files:**
- Modify: `deploy/observability/fluent-bit.conf`, `deploy/observability/nids-parsers.conf`
- Modify: `deploy/observability/build_dashboard.py` (`BOARDS` L229, new board block after the Sensor & runs board ~L618)
- Modify: `deploy/README.md` (one paragraph: where app logs land)

**Interfaces:**
- Consumes: record schema v1 (`ts`, `level`, `logger`, `event`, `run_id`, `exc.type`).
- Produces: index `nids-app`; dashboard id `nids-logs`, title "Logs".

- [ ] **Step 1: Fluent Bit.** Add parser `nids_app_json` (`Format json`, `Time_Key ts`, `Time_Format %Y-%m-%dT%H:%M:%S.%LZ`, `Time_Keep On`). Add one `[INPUT]` (Alias `nids_app`, Path `/out/live_runs/*/run-*/app.jsonl*, /out/live_runs/run-*/app.jsonl*, /out/live_runs/*/run-*/engine_app.jsonl*, /out/live_runs/run-*/engine_app.jsonl*`, DB `/state/app.db`, Parser `nids_app_json`, Tag `nids.app`, `Rotate_Wait 30`, `Refresh_Interval 10`, `Read_from_Head false`, `Skip_Long_Lines On`) and one `[OUTPUT]` (Match `nids.app`, Index `nids-app`, other keys as the incidents output).
- [ ] **Step 2: Dashboard.** Append `("nids-logs", "Logs")` to `BOARDS`; add index pattern for `nids-app` (time field `ts`) like the existing ones; build with existing helpers:
  - `vis("nids-lg-levels", "Log records by level", APP, "histogram", [count(), date_hist(), terms("3", "level", 5, schema="group")], params=xy())`
  - `tile("nids-lg-errors", "Errors (24 h)", APP, "errors", query="level:ERROR OR level:CRITICAL")` — the only red tile.
  - `vis("nids-lg-loggers", "Busiest modules", APP, "table", [count(), terms("2", "logger", 15)])`
  - `search("nids-lg-err-search", "Latest errors", APP, ["level", "logger", "event", "msg", "exc.type", "run_id"], query="level:ERROR OR level:CRITICAL")`
  - `search("nids-lg-all", "All records", APP, ["level", "logger", "event", "msg", "run_id"])`
  - `dashboard("nids-logs", "Logs", desc, purpose="What the software did — filter by run_id, level, logger or event.", rows=[...])`
- [ ] **Step 3: Verify.** `docker compose -f deploy/observability/docker-compose.yml config -q` → exit 0. With the stack up and one replay run done: `curl -s localhost:9200/nids-app/_count` → `count` > 0; `python3 deploy/observability/build_dashboard.py` → exits 0 and the "Logs" tab appears in the tab strip of all six boards.
- [ ] **Step 4: Commit**

```bash
git add deploy/
git commit -m "feat(observability): ship app.jsonl to nids-app and add the Logs dashboard"
```

---

### Task 7: Live rollout and performance check

**Files:**
- Create: `docs/2026-10-11-logging-rollout/RESULTS.md`

- [ ] **Step 1: Install units.** `cp service/nids.service service/engine.service ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user restart nids engine` — Expected: both `active (running)`; `journalctl --user -u nids -n 20` shows `cli.start` and `run.started` lines in the console format.
- [ ] **Step 2: Confirm file + OpenSearch.** Newest run dir under `out/live_runs/service/` contains `app.jsonl` and `engine_app.jsonl`; `nids-app` count rises over 1 minute.
- [ ] **Step 3: Throughput.** Run the existing harness `docs/2026-09-20-live-validation/harness/run.sh` at INFO, then again with `NIDS_LOG_LEVEL=DEBUG` exported (env fallback — the harness scripts need no edits). Acceptance (spec §8): ingest ≤ 2 % below the baseline at INFO; no new capture drops at DEBUG; `dropped` = 0 in the shutdown record at INFO.
- [ ] **Step 4: Record** the numbers, file sizes per hour (INFO/DEBUG), and any `dropped` counts in `RESULTS.md`.
- [ ] **Step 5: Commit**

```bash
git add docs/2026-10-11-logging-rollout/RESULTS.md
git commit -m "docs(logging): live rollout and throughput results"
```
