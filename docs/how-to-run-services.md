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
- A run killed without a clean stop has no `live_report.json` (only
  `live_report.partial.json`), so it counts as unfinished and is never
  archived automatically.

---

## 1c. Reviewing the uncertain queue

43% of all decisions are route `uncertain` (tens of thousands per day) —
nobody can review those line by line, and the recorded dnscat2 tunnel sat
almost entirely in that bucket. The **read-only** `queue` command
collapses one run's uncertain decisions into a short ranked list of
service endpoints, with the correlation and triage evidence attached:

```bash
# the active run of the default runs root (latest.json):
python3 -m nids.cli queue

# an exact run directory; only endpoints whose fused score reached 0.97:
python3 -m nids.cli queue --run out/live_runs/service/run-<id> --min-fused 0.97

# full report as JSON (for scripting):
python3 -m nids.cli queue --out out/live_runs/service --json
```

Each row is one service endpoint (`client -> server:port/proto`; a
request flow and its response merge into one row) with its flow count,
fused mean/sd/max, first/last timestamps and sample flow keys. Rows are
ranked so the interesting endpoints come first: endpoints with a
`beacon_pair` or `dns_unexpected_server` correlation event, then ones
with an IOC triage hit, then by mean fused score, then by flow count.
A group the triage layer converted entirely to `confident_normal` is
kept for completeness but ranked last and marked `BENIGN`.
Annotations per row: `BEACON×n` (pair-stability beacon events),
`DNS×n` (unexpected DNS server), `IOC×n` (ioc triage), `SWEEP×n`
(sweep events from this client), `BENIGN`.

The command never writes anything — it is safe to run against any run,
including the active one. `--top N` (default 50) limits the rows.
Archived (`.gz`-only) runs are read transparently.

---

## 1d. Operations notes (2026-09-28 log review)

### Suricata is dropping packets

Measured on 2026-09-28: `kernel_drops` 624,676 of 1,450,164 packets
(43%) in `/var/log/suricata/eve.json` stats. Every teacher label and every
Suricata-based rule sees only part of the traffic.

The unit starts Suricata with
`OPTIONS=--set af-packet.0.interface=wlp0s20f3 …`, so the first
`af-packet` entry in `/etc/suricata/suricata.yaml` (written for `eth0`)
is used with default ring size and `threads: auto` commented out. Edit
that entry (needs sudo), then restart and re-measure:

```yaml
af-packet:
  - interface: eth0            # overridden to wlp0s20f3 by OPTIONS
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes
    ring-size: 16384           # packets per thread (default 2048)
    block-size: 1048576
```

```bash
sudo systemctl restart suricata
# after a few minutes of normal traffic:
tail -1 /var/log/suricata/eve.json | python3 -c \
  "import json,sys; c=json.load(sys.stdin)['stats']['capture']; print(c['kernel_drops'], c['kernel_packets'])"
```

The drop ratio should fall well below 1%. Wi-Fi drivers can still drop
before af-packet; if it stays high, try `cluster-type: cluster_qm` or a
wired interface.

### dnscat2 rules are not deployed

The rules in `docs/dnscat2-detection-rules.md` (SIDs 9000001-9000003)
are not in any loaded rule file, and they only cover
`$HOME_NET -> $EXTERNAL_NET:53`. The lab tunnel went to an **internal**
DNS server (`192.168.118.116`), so they would not fire even if loaded.

1. Put the known resolvers in `DNS_SERVERS` (currently `"$HOME_NET"`,
   which makes every internal host a "DNS server"), e.g.
   `DNS_SERVERS: "[192.168.31.1]"`.
2. Create `/var/lib/suricata/rules/local.rules` with the production rules
   from the doc plus an internal-direction copy:

   ```suricata
   alert dns $HOME_NET any -> ![$DNS_SERVERS] 53 (msg:"LOCAL DNS query to non-resolver internal host"; flow:to_server; threshold:type limit, track by_src, count 1, seconds 300; classtype:policy-violation; sid:9000007; rev:1;)
   alert dns $HOME_NET any -> $HOME_NET 53 (msg:"LOCAL DNS tunnel (internal) - long encoded subdomain label"; dns.query; pcre:"/^[a-z0-9]{40,}\./i"; classtype:trojan-activity; sid:9000008; rev:1;)
   ```

3. Add `- local.rules` under `rule-files:` in `suricata.yaml` (not via
   `--set rule-files=…`, which failed silently in testing), then
   `sudo suricatasc -c reload-rules`.

### Capture file mode (`--capture-file`) needs a disk policy first

`--capture-file` removes the 20-30% burst drops of the dumpcap pipe, but
the pcap file is never rotated: this interface carries roughly 8 GB/day.
Do **not** add it to `nids.service` until a size cap/rotation policy is
decided (spec 2026-09-28 §4 A5, open decision D3).

### After updating the code

The running service keeps the old code in memory. After pulling new
commits:

```bash
python3 -m nids.cli verify          # must end INTEGRITY: PASS
systemctl --user restart nids.service
```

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
