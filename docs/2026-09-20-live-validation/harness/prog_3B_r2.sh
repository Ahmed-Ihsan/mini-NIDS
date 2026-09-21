#!/bin/bash
# Phase 3B-r2 program: full professional attack repertoire, exact ground truth.
P=$1
GT="$(dirname "$(readlink -f "$0")")/gt"
HERE="$(dirname "$(readlink -f "$0")")"

sleep 20

# ---- attack 1: vertical sweep ----
$GT "$P" attack_start "name=vertical src=172.17.0.1 dst=172.17.0.2 ports=1-10000 tool=nmap-sT-T4"
nmap -sT -T4 -p 1-10000 -oN "$P/nmap_vertical.txt" 172.17.0.2 >/dev/null 2>&1
$GT "$P" attack_end "name=vertical"
sleep 40

# ---- attack 2: service probes ----
$GT "$P" attack_start "name=service_probes src=172.17.0.1 dst=172.17.0.2 ports=8000,8080,9999 tool=nmap-sT-sV-T4"
nmap -sT -sV -T4 -p 8000,8080,9999 -oN "$P/nmap_sv.txt" 172.17.0.2 >/dev/null 2>&1
$GT "$P" attack_end "name=service_probes"
sleep 40

# ---- attack 3: horizontal sweep (55 peers) ----
$GT "$P" attack_start "name=horizontal src=172.17.0.1 dst_ips=55-peers port=8000 tool=nmap-sT-T4"
nmap -sT -T4 -p 8000 -iL "$HERE/peer_ips.txt" -oN "$P/nmap_horizontal.txt" >/dev/null 2>&1
$GT "$P" attack_end "name=horizontal"
sleep 40

# ---- attack 4: aggressive OS+script scan ----
$GT "$P" attack_start "name=aggressive src=172.17.0.1 dst=172.17.0.2 ports=8000,8080,9999 tool=nmap-A-T4"
nmap -sT -A -T4 -p 8000,8080,9999 -oN "$P/nmap_aggressive.txt" 172.17.0.2 >/dev/null 2>&1
$GT "$P" attack_end "name=aggressive"
sleep 40

# ---- attack 5: web vulnerability scanner ----
$GT "$P" attack_start "name=web_scanner src=172.17.0.1 dst=172.17.0.2 port=8000 tool=nikto"
timeout 180 nikto -h http://172.17.0.2:8000 -o "$P/nikto.txt" >/dev/null 2>&1
$GT "$P" attack_end "name=web_scanner"
sleep 30

# ---- ground truth windows ----
python3 - <<EOF
import json
peers = [l.strip() for l in open('$HERE/peer_ips.txt') if l.strip()]
ev = [json.loads(l) for l in open('$P/ground_truth.jsonl')]
starts = {e['detail'].split()[0].split('=')[1]: e for e in ev if e['event']=='attack_start'}
ends   = {e['detail'].split()[0].split('=')[1]: e for e in ev if e['event']=='attack_end'}
meta = {
 'vertical': dict(tool='nmap -sT -T4 -p 1-10000', src_ip='172.17.0.1', dst_ip='172.17.0.2',
   expected='K_V arms (10000 ports, full evidence post-F3)', expect_sweep=True),
 'service_probes': dict(tool='nmap -sT -sV -T4 -p 8000,8080,9999', src_ip='172.17.0.1', dst_ip='172.17.0.2',
   expected='per-flow attack verdicts; no sweep arm', expect_sweep=False),
 'horizontal': dict(tool='nmap -sT -T4 -p 8000 (55 IPs)', src_ip='172.17.0.1', dst_ips=peers,
   expected='K_H arms (>=50 distinct dst IPs)', expect_sweep=True),
 'aggressive': dict(tool='nmap -sT -A -T4 -p 8000,8080,9999', src_ip='172.17.0.1', dst_ip='172.17.0.2',
   expected='per-flow attack verdicts; no sweep arm', expect_sweep=False),
 'web_scanner': dict(tool='nikto http://172.17.0.2:8000', src_ip='172.17.0.1', dst_ip='172.17.0.2',
   expected='per-flow attack verdicts (payload flows); no sweep arm', expect_sweep=False),
}
wins=[{'name':n, **m, 'start':starts[n]['ts_epoch'], 'end':ends[n]['ts_epoch']} for n,m in meta.items() if n in starts and n in ends]
json.dump(wins, open('$P/attack_windows.json','w'), indent=1)
print('windows:', [(w['name'], round(w['end']-w['start'],1)) for w in wins])
EOF
