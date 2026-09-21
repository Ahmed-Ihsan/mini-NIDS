#!/bin/bash
# Memory soak: 35 min live run, 7 nmap bursts every 5 min + light curls.
# Question: does RSS keep growing (leak) or track retained decisions and
# plateau between bursts (by-design retention)?
set -u
D=out/live_validation/diagnostics/soak
mkdir -p "$D/nids"
HERE="$(dirname "$(readlink -f "$0")")"
GT="$HERE/gt"

dumpcap -i docker0 -P -q -w "$D/traffic.pcap" 2>"$D/dumpcap.err" & echo $! > "$D/dump.pid"
python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json --out "$D/nids" > "$D/nids.stdout" 2>&1 &
NIDS=$!
echo $NIDS > "$D/nids.pid"
for i in $(seq 1 40); do pgrep -P $NIDS -f "dumpcap -i docker0" >/dev/null && break; sleep 1; done
date +%s.%N > "$D/soak.start"
"$HERE/monitor.sh" $NIDS "$D/monitor.csv" 5 & echo $! > "$D/mon.pid"

( # decisions-count sampler every 20s
  while kill -0 $NIDS 2>/dev/null; do
    n=$(wc -l < "$D/nids/decisions.jsonl" 2>/dev/null || echo 0)
    echo "$(date +%s.%N),$n" >> "$D/decisions_growth.csv"
    sleep 20
  done ) & echo $! > "$D/cnt.pid"

( # light normal traffic every 10s
  while kill -0 $NIDS 2>/dev/null; do
    curl -s -o /dev/null --max-time 4 http://172.17.0.2:8000/index.html &
    sleep 10
  done ) & echo $! > "$D/trf.pid"

# 7 bursts @ 5 min
for b in 1 2 3 4 5 6 7; do
  sleep 300
  date +%s.%N > "$D/burst$b.start"
  nmap -sT -T4 -p 1-10000 -oN "$D/nmap_burst$b.txt" 172.17.0.2 >/dev/null 2>&1
  date +%s.%N > "$D/burst$b.end"
  echo "$(date +%s.%N),burst$b" >> "$D/bursts.csv"
done

# 5-min quiet tail (plateau observation)
sleep 300
date +%s.%N > "$D/soak.end"

kill -TERM $NIDS 2>/dev/null
sleep 10
CHILD=$(pgrep -P $NIDS -f "dumpcap -i docker0" | head -1)
[ -n "$CHILD" ] && kill -TERM "$CHILD" 2>/dev/null
for i in $(seq 1 90); do kill -0 $NIDS 2>/dev/null || break; sleep 1; done
kill -INT $(cat "$D/dump.pid") 2>/dev/null
kill $(cat "$D/mon.pid") $(cat "$D/cnt.pid") $(cat "$D/trf.pid") 2>/dev/null
echo "SOAK DONE $(date +%s.%N)"
