# Live attack validation sessions — 2026-09-19

Measured evidence record for the two live detection sessions referenced by
README ("Known limitations") and PRODUCT_CONTRACTS §6. Evidence only — not a
validation gate. Frozen artifacts were never altered.

## Environment

- Product tree: `v1.9` (commit `6a7de36` baseline), promoted models loaded
  (scorer load ≈ 3.2 s + rebuild 3.2 s, n_fit 4507).
- Live mode: dumpcap classic pcap stream, unprivileged (user in `wireshark`,
  dumpcap file caps `cap_net_admin,cap_net_raw=ep`).
- Teacher: existing-but-empty `eve.json` → non-degraded, metadata-only
  (zero Suricata alerts; detection is pure D28 — by contract, §3).
- Scoring budget measured: p50 1.76–1.9 ms per flow.
- Clean SIGTERM shutdown verified in both sessions (report + incidents
  written by `run_common_tail`).

## Session 1 — loopback (`lo`), artifact `out/live_runs/realtest`

Victim services on 127.0.0.1: HTTP :8000/:8080, echo :9999. Attacker tools
on the same host. 7,060 flows scored.

| Phase | Tool | Flows | Flagged | Recall |
|---|---|---|---|---|
| Baseline (successful HTTP 200 + echo) | curl/nc | 20 | 20 FP | TNR 0% |
| Port sweep (closed ports) | nmap -sT -T4 1-10000 | 3,850 | 3,850 | 100% |
| Service probes | nmap -sV | 32 | 32 | 100% |
| Aggressive (OS+NSE) | nmap -A | 126 | 118 | 93.7% |
| Web attack + flood | nikto (8,113 req) + 300 parallel | 3,010 | 2,999 | 99.6% |
| Background DNS (post-run) | system | 22 | 0 | specificity OK |

Attack-window recall: 6,999/7,018 = **99.7%**. Aggregation: 7,019 raw alerts
→ 2 incidents (reduction 99.97%).

## Session 2 — real topology (docker bridge), artifact `out/live_runs/realiface`

Victim: container `172.17.0.2` (python:3.12-alpine; HTTP :8000/:8080, echo
:9999). Attacker: host via gateway `172.17.0.1`. NIDS captured on `docker0`
— distinct IPs/MACs, L2 veth, real bridge. 10,783 flows scored.

| Phase | Flows | Flagged | Rate |
|---|---|---|---|
| Baseline (same profile as S1) | 15 | 15 FP | TNR 0% |
| Port sweep (SYN→RST, closed ports) | 6,896 | 2 | 0.03% |
| Service probes | nmap -sV | 53 | 49 | 92.5% |
| Aggressive | nmap -A | 110 | 107 | 97.3% |
| Web attack + flood | 3,706 | 3,665 | 98.9% |
| Background (SSDP :1900) | 3 | 0 | specificity OK |

Aggregation: 3,838 raw alerts → 3 incidents (reduction 99.92%).

## Interpretation (measured, not asserted)

1. **FP is flow-shape-driven, not addressing-driven.** Short/fast interactive
   sessions (13 pkts, ~1.1 KB, sub-ms) are OOD for the CICIDS-manifold model
   on loopback AND on a real bridge.
2. **Loopback sweep detection was an artifact.** Same-IP 2-packet flows
   alarmed (100%); realistic distinct-IP SYN/RST flows score normal
   (6,894/6,896). The per-flow D28 contract cannot see sweep *volume*;
   cross-flow scan detection is out of v1.9 scope (post-detection
   aggregation never alters verdicts, §5).
3. **Payload/volumetric phases stay detected** (92–99%) in both regimes.
4. Aggregate attack-window recall flipped from 99.7% (loopback) to 35.5%
   (docker) purely because of the sweep phase.

## Operational notes

- dumpcap captures `lo` and `docker0` unprivileged via file caps.
- docker group membership added mid-session requires `newgrp docker`
  (session predates the group change; `sg` on this host is ast-grep, not
  setgroups).
- Shutdown latency grows with decision count (merge_teacher rewrites the
  whole decisions file; ~10⁴ flows → tens of seconds). stdout log may stay
  empty (block buffering) while on-disk outputs complete — check
  `live_report.json`, not the log.
- `nids.cli verify` fails on this machine for pre-existing environment
  reasons only (P13 pins numpy 2.5.2/sklearn 1.9.0 vs installed
  2.1.3/1.6.1; research-tree layout) — the runtime itself loads and scores
  correctly on the installed versions, as these sessions demonstrate.

## Reproduction (session 2)

```bash
# victim (needs docker group; newgrp docker if membership is newer than login)
docker run -d --name victim --hostname victim \
  -v <dir>:/mnt:ro python:3.12-alpine sh /mnt/run.sh   # http 8000/8080 + echo 9999
# NIDS on the host
python3 -m nids.cli live -i docker0 --eve <empty-eve.json> --out out/live_runs/<name>
# attacker (host): baseline curls + ncat echo, then
nmap -sT -T4 -p 1-10000 172.17.0.2; nmap -sT -sV -p 8000,8080,9999 172.17.0.2
nmap -sT -A -p 8000,8080,9999 172.17.0.2; nikto -h http://172.17.0.2:8000
# stop: SIGTERM -> live_report.json + incidents.jsonl
```
