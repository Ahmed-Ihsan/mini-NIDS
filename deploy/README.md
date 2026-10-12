# VPS deploy

One-command install on an Ubuntu / Debian VPS (run as root).

```bash
git clone git@github.com:Ahmed-Ihsan/mini-NIDS.git /opt/nids
sudo /opt/nids/deploy/install.sh
```

Options: `--iface IF` (default: interface of the IPv4 default route),
`--no-engine` (skip the advisory engine sidecar), `--no-observability`
(skip Docker / OpenSearch / Dashboards / Fluent Bit).

It installs Suricata, `uv` + Python 3.14 with the exact `requirements.txt`
pins, runs `nids.cli verify`, generates system units `nids.service` /
`engine.service` from `service/` with this clone's paths, and starts the
`deploy/observability` stack (loopback-only, see its `NOT_PRODUCT.md`).
Re-running it is safe. With the engine enabled it also installs
`engine-follow.path`, which restarts the engine whenever the NIDS starts a
new run (the engine resolves `latest.json` once at start).

OpenSearch indices: `nids-decisions`, `nids-incidents`, `nids-correlation`,
`nids-engine`, `nids-gate`, `nids-loop-events`, `nids-triage` (Fluent Bit
tails the JSONL files) and `nids-run-reports`, `nids-engine-reports` (the
`reports` container PUTs `live_report*.json` / `engine_report.json`, one
document per run). `engine_state.json` is the engine's internal tail
offset and is not indexed.

Application log: both services also write what the software did to
journald (`journalctl -u nids -f`) and to `<run_dir>/app.jsonl` /
`engine_app.jsonl` (rotated at 50 MB, 5 kept). Fluent Bit ships these to
the `nids-app` index, read on the "Logs" dashboard (it appears once the
first records arrive). The units run at `--log-level INFO`; change it to
`DEBUG` in the unit, then `daemon-reload` and restart, for full detail.

Update: `cd /opt/nids && git pull && sudo deploy/install.sh`

Dashboard: `ssh -L 5601:127.0.0.1:5601 root@<VPS_IP>` then
http://localhost:5601. Never expose 9200/5601 publicly — the OpenSearch
security plugin is disabled.

Needs ≥ 4 GB RAM with observability (on less, the OpenSearch heap is
shrunk to 512 MB). A VPS only sees its own traffic; the frozen models were
trained on the lab LAN, so expect false positives — the gate stays in
shadow mode.

`deploy/observability/` is a vendored copy of the lab observability layer:
not part of the product, not pinned in `PRODUCT_MANIFEST.json`, no imports
either way (`deploy/observability/NOT_PRODUCT.md`).
