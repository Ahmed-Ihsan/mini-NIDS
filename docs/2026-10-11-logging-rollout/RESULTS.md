# Application logging — rollout and throughput results (2026-10-12)

## Live rollout

- `service/nids.service` and `service/engine.service` (both `--log-level INFO`)
  installed to `~/.config/systemd/user/`, `daemon-reload`, nids restarted.
  `ExecStartPre verify`: INTEGRITY: PASS (15 checks).
- journald and `<run_dir>/app.jsonl` show the full start sequence:
  `cli.start` → `run.attached` → `run.started` → `capture.started`
  (`dumpcap_pid`), and the engine's `engine_app.jsonl` shows
  `engine.follow_resolved` → `engine.started`.
- First live finding: the 18:57 run ended with `iface.switched`
  (wlp0s20f3 → enp0s20f0u4u4), exit 75, systemd restart — visible in the
  log for the first time.
- Bug found only in the real service and fixed (f31e9c2): under
  `python -m nids.cli` / `python -m engine.cli` the CLI loggers were named
  `__main__` and their records were dropped. Covered by subprocess tests.
- Fluent Bit shipper recreated (single-file bind mounts keep the old inode
  across a plain restart); index `nids-app` receives records with
  `@timestamp` = the record's own `ts`. The "Logs" dashboard (sixth tab)
  builds and shows records, levels, modules and problems.

## Throughput, INFO vs DEBUG

Replay of `tests/fixtures/lab_attacks/pcaps/nmap-syn-scan.pcap` (65,535
flows) into a scratch directory, real D28 scorer, same machine, back to back.

| Level | run elapsed (s) | flows/s | wall incl. ~30 s load (s) | max RSS (MB) | app.jsonl records | bytes | dropped |
|---|---|---|---|---|---|---|---|
| INFO  | 531.6 | 123 | 579.2 | 1070 | 8   | 2,740  | 0 |
| DEBUG | 540.8 | 121 | 579.0 | 1072 | 190 | 60,380 | 0 |

- Decisions identical between the two runs (key, verdict, route): 65,535 / 65,535.
- DEBUG costs 1.7 % run time against INFO here; INFO emits 8 records per run,
  so its own overhead is below that bound. No queue drops at either level.
- DEBUG volume: ~60 KB for a 9-minute replay (stats every 10 s + lifecycle);
  per-flow `--log-trace` was not part of this measurement.
- Not measured: live capture at lab pps (replay is CPU-bound on scoring, not
  on packet ingest). The 2026-09-20 live harness is a peer web server, not a
  benchmark; a live pps test needs the docker lab.
