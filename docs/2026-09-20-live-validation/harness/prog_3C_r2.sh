#!/bin/bash
P=$1
GT="$(dirname "$(readlink -f "$0")")/gt"
HERE="$(dirname "$(readlink -f "$0")")"
"$HERE/normal_traffic.sh" 300 "$P/" "$HERE/peers5.txt" normal &
TRAFFIC_PID=$!
$GT "$P" normal_traffic_started "pid=$TRAFFIC_PID"
sleep 30
$GT "$P" attack_start "name=vertical src=172.17.0.1 dst=172.17.0.2 ports=1-10000 tool=nmap-sT-T4"
nmap -sT -T4 -p 1-10000 -oN "$P/nmap_vertical.txt" 172.17.0.2 >/dev/null 2>&1
$GT "$P" attack_end "name=vertical"
sleep 90
$GT "$P" attack_start "name=horizontal src=172.17.0.1 dst_ips=55-peers port=8000 tool=nmap-sT-T4"
nmap -sT -T4 -p 8000 -iL "$HERE/peer_ips.txt" -oN "$P/nmap_horizontal.txt" >/dev/null 2>&1
$GT "$P" attack_end "name=horizontal"
wait $TRAFFIC_PID
python3 - <<PYEOF
import json
peers = [l.strip() for l in open('$HERE/peer_ips.txt') if l.strip()]
ev = [json.loads(l) for l in open('$P/ground_truth.jsonl')]
starts = {e['detail'].split()[0].split('=')[1]: e for e in ev if e['event']=='attack_start'}
ends   = {e['detail'].split()[0].split('=')[1]: e for e in ev if e['event']=='attack_end'}
meta = {
 'vertical': dict(tool='nmap -sT -T4 -p 1-10000', src_ip='172.17.0.1', dst_ip='172.17.0.2', expected='K_V arms', expect_sweep=True),
 'horizontal': dict(tool='nmap -sT -T4 -p 8000 (55 IPs)', src_ip='172.17.0.1', dst_ips=peers, expected='K_H arms', expect_sweep=True),
}
wins=[{'name':n, **m, 'start':starts[n]['ts_epoch'], 'end':ends[n]['ts_epoch']} for n,m in meta.items()]
json.dump(wins, open('$P/attack_windows.json','w'), indent=1)
print('windows:', [(w['name'], round(w['end']-w['start'],1)) for w in wins])
PYEOF
