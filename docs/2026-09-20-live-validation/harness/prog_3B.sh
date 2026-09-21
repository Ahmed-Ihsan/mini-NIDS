#!/bin/bash
# Phase 3B program: controlled attacks with exact ground truth.
# src (attacker) = host on docker0 = 172.17.0.1; victim = 172.17.0.2;
# peers = 172.17.0.3..57 (HTTP :8000).
P=$1
GT="$(dirname "$(readlink -f "$0")")/gt"
HERE="$(dirname "$(readlink -f "$0")")"

# quiet baseline window first (separation from phase start)
sleep 20

# ---- attack 1: vertical sweep (closed + open ports) ----
T0=$(date +%s.%N)
$GT "$P" attack_start "name=vertical src=172.17.0.1 dst=172.17.0.2 ports=1-10000 tool=nmap-sT-T4"
nmap -sT -T4 -p 1-10000 -oN "$P/nmap_vertical.txt" 172.17.0.2 >/dev/null 2>&1
T1=$(date +%s.%N)
$GT "$P" attack_end "name=vertical"
sleep 40

# ---- attack 2: service probes (open ports only) ----
T2=$(date +%s.%N)
$GT "$P" attack_start "name=service_probes src=172.17.0.1 dst=172.17.0.2 ports=8000,8080,9999 tool=nmap-sT-sV-T4"
nmap -sT -sV -T4 -p 8000,8080,9999 -oN "$P/nmap_sv.txt" 172.17.0.2 >/dev/null 2>&1
T3=$(date +%s.%N)
$GT "$P" attack_end "name=service_probes"
sleep 40

# ---- attack 3: horizontal sweep (1 port across 55 peer IPs) ----
T4=$(date +%s.%N)
$GT "$P" attack_start "name=horizontal src=172.17.0.1 dst_ips=55-peers port=8000 tool=nmap-sT-T4"
nmap -sT -T4 -p 8000 -iL "$HERE/peer_ips.txt" -oN "$P/nmap_horizontal.txt" >/dev/null 2>&1
T5=$(date +%s.%N)
$GT "$P" attack_end "name=horizontal"
sleep 30

# ---- ground truth JSON (exact epochs) ----
python3 - "$T0" "$T1" "$T2" "$T3" "$T4" "$T5" <<'EOF'
import json, sys
t = [float(x) for x in sys.argv[1:7]]
peers = [l.strip() for l in open('peer_ips.txt') if l.strip()]
wins = [
  {"name": "vertical", "tool": "nmap -sT -T4 -p 1-10000", "src_ip": "172.17.0.1",
   "dst_ip": "172.17.0.2", "expected": "K_V arms (10000 distinct ports); per-flow normal-dominated",
   "start": t[0], "end": t[1], "expect_sweep": True},
  {"name": "service_probes", "tool": "nmap -sT -sV -T4 -p 8000,8080,9999", "src_ip": "172.17.0.1",
   "dst_ip": "172.17.0.2", "expected": "per-flow attack verdicts; no sweep arm (3 ports)",
   "start": t[2], "end": t[3], "expect_sweep": False},
  {"name": "horizontal", "tool": "nmap -sT -T4 -p 8000 (55 IPs)", "src_ip": "172.17.0.1",
   "dst_ips": peers, "expected": "K_H arms (>=50 distinct dst IPs)",
   "start": t[4], "end": t[5], "expect_sweep": True},
]
json.dump(wins, open('attack_windows.json', 'w'), indent=1)
print("attack_windows.json written")
EOF
