#!/bin/bash
# Phase 3C program: normal traffic + controlled attacks simultaneously.
P=$1
GT="$(dirname "$(readlink -f "$0")")/gt"
HERE="$(dirname "$(readlink -f "$0")")"
# normal background traffic for the entire phase (300s)
"$HERE/normal_traffic.sh" 300 "$P/" "$HERE/peers5.txt" normal &
TRAFFIC_PID=$!
$GT "$P" normal_traffic_started "pid=$TRAFFIC_PID"

sleep 30
# vertical sweep under normal background
T0=$(date +%s.%N)
$GT "$P" attack_start "name=vertical src=172.17.0.1 dst=172.17.0.2 ports=1-10000 tool=nmap-sT-T4"
nmap -sT -T4 -p 1-10000 -oN "$P/nmap_vertical.txt" 172.17.0.2 >/dev/null 2>&1
T1=$(date +%s.%N)
$GT "$P" attack_end "name=vertical"

sleep 90
# horizontal sweep under normal background
T2=$(date +%s.%N)
$GT "$P" attack_start "name=horizontal src=172.17.0.1 dst_ips=55-peers port=8000 tool=nmap-sT-T4"
nmap -sT -T4 -p 8000 -iL "$HERE/peer_ips.txt" -oN "$P/nmap_horizontal.txt" >/dev/null 2>&1
T3=$(date +%s.%N)
$GT "$P" attack_end "name=horizontal"

# ~3 min of normal traffic remains -> quiescence emissions happen mid-run
wait $TRAFFIC_PID

# ground truth windows from recorded epochs
python3 - "$T0" "$T1" "$T2" "$T3" <<'EOF'
import json, sys
t = [float(x) for x in sys.argv[1:5]]
peers = [l.strip() for l in open('peer_ips.txt') if l.strip()]
wins = [
  {"name": "vertical", "tool": "nmap -sT -T4 -p 1-10000", "src_ip": "172.17.0.1",
   "dst_ip": "172.17.0.2", "expected": "K_V arms", "start": t[0], "end": t[1],
   "expect_sweep": True},
  {"name": "horizontal", "tool": "nmap -sT -T4 -p 8000 (55 IPs)", "src_ip": "172.17.0.1",
   "dst_ips": peers, "expected": "K_H arms", "start": t[2], "end": t[3],
   "expect_sweep": True},
]
json.dump(wins, open('attack_windows.json', 'w'), indent=1)
print("attack_windows.json written")
EOF
