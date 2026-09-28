# How to run the NIDS service and OpenSearch

Two separate things run on this machine:

| What | Where it lives | Is it the product? |
|---|---|---|
| **NIDS service** (`nids.service`) | `product/v1.9` (systemd user service) | YES — the product |
| **OpenSearch stack** (observability) | `~/Documents/myProject/ops/observability` (docker compose) | NO — optional lab tooling |

The NIDS does NOT need OpenSearch. If OpenSearch is down, the NIDS keeps
running and keeps writing evidence; the shipper catches up later.

---

## 1. Run the NIDS service

The service file is `service/nids.service`. It runs
`python -m nids.cli live -i wlp0s20f3 --eve /var/log/suricata/eve.json`
as your user (no root), with an integrity check (`nids.cli verify`)
before every start.

### One-time install

```bash
mkdir -p ~/.config/systemd/user
cp service/nids.service ~/.config/systemd/user/
systemctl --user daemon-reload
```

### Start / stop / status

```bash
systemctl --user start nids.service      # run it
systemctl --user stop nids.service       # SIGTERM -> clean flush + report
systemctl --user status nids.service     # is it running?
journalctl --user -u nids.service -f     # follow live logs
systemctl --user enable --now nids.service   # start now + at every boot
```

### Run it manually (without systemd)

```bash
cd /home/ahmed/Documents/myProject/product/v1.9
/home/ahmed/anaconda3/bin/python3 -m nids.cli verify          # integrity gate first
/home/ahmed/anaconda3/bin/python3 -m nids.cli live \
    -i wlp0s20f3 \
    --eve /var/log/suricata/eve.json \
    --out /home/ahmed/Documents/myProject/product/v1.9/out/live_runs/service
```

Always use `/home/ahmed/anaconda3/bin/python3` (the validated
interpreter), never a bare `python3`.

### Where the evidence goes

Every start creates a fresh directory under
`out/live_runs/service/run-<UTC>-<id>/` (`decisions.jsonl`,
`incidents.jsonl`, `correlation.jsonl`, ...). `latest.json` points to the
active run. Crash or restart never deletes prior evidence.

---

## 1b. Archiving finished runs

Long live runs grow the runs root by hundreds of MB per day
(`decisions.jsonl` alone is ≈67 MB per 8 h with `--record-features`).
The product never deletes evidence, so old runs are **archived**:

```bash
# always look first:
python3 -m nids.cli archive --out out/live_runs/service \
    --older-than-days 3 --dry-run

# then archive for real:
python3 -m nids.cli archive --out out/live_runs/service --older-than-days 3
```

What it does:

- Considers only `run-*` directories that are **finished**
  (`live_report.json` present) and **older** than `--older-than-days`.
  The active run (`latest.json` target), unfinished runs and young runs
  are skipped with a reason.
- Gzips each run's JSONL evidence (`decisions.jsonl`,
  `engine_decisions.jsonl`, `feedback_queue.jsonl`, `incidents.jsonl`,
  `correlation.jsonl`, `loop_events.jsonl`, `triage.jsonl`) to
  `<name>.gz`, **re-reads the archive and sha256-compares the
  decompressed bytes**, and only then removes the plain file. A
  mismatch keeps the plain file and is reported as an error — nothing
  is ever deleted unverified.
- Never touches `live_report*.json`, `engine_report.json`,
  `engine_state.json`, pcap files, loose files in the runs root, or
  anything outside `run-*` directories.
- Exits 0 when every file verified; exits 1 if any file errored (the
  report printed as JSON says which).

Notes:

- **Dry-run first** is the recommended workflow: it lists exactly what
  would be archived and the plain sizes, and writes/removes nothing.
- Consumers that read plain `.jsonl` (`status`, `engine`, `evaluate`)
  cannot read an archived run: **`gunzip` the run's files first** if you
  need to analyze it again. `live_report.json` and the engine reports
  are never archived, so `status` stays meaningful for every run.

---

## 2. Run OpenSearch (observability stack)

Lives in `~/Documents/myProject/ops/observability/` (docker compose,
project name `nids-observability`). Three containers:
OpenSearch (:9200), Dashboards (:5601), Fluent Bit shipper (reads NIDS
evidence read-only and indexes it).

### Easy way — the script

```bash
~/Documents/myProject/ops/observability/start_opensearch.sh
```

It fixes `vm.max_map_count` if needed (one-time, uses sudo), starts all
containers, and waits until OpenSearch answers on port 9200.

### Manual way — docker compose

```bash
cd ~/Documents/myProject/ops/observability

# one-time (first boot of the machine only):
sudo sysctl -w vm.max_map_count=262144

docker compose up -d        # start
docker compose ps           # wait until opensearch shows "healthy"
docker compose logs -f shipper   # watch the indexer
docker compose stop         # stop (containers kept)
docker compose down         # stop + remove containers (state/ offset DB is kept)
```

### Check it works

```bash
curl -s http://127.0.0.1:9200           # OpenSearch JSON greeting
curl -s http://127.0.0.1:5601/api/status   # Dashboards status
```

Open **http://127.0.0.1:5601** in the browser (loopback only).
First time: Stack Management → Index Patterns → create `nids-incidents*`,
then Discover shows one document per aggregated incident.

### Notes

- Ports 9200/5601 are bound to `127.0.0.1` only — never expose them
  (security plugin is disabled, lab-only).
- Fluent Bit keeps its offset DB in `ops/observability/state/`, so
  restarts never re-index old evidence.
- Stopping OpenSearch never affects the running NIDS.

---

## Quick reference

```bash
# NIDS
systemctl --user start nids.service
systemctl --user status nids.service

# OpenSearch
~/Documents/myProject/ops/observability/start_opensearch.sh
```
