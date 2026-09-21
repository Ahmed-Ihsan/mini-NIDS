#!/bin/bash
# F3 capture-loss ladder: all consumers run CONCURRENTLY on identical bursts.
# Per-socket kernel drop stats isolate the failing boundary.
set -u
D=out/live_validation/diagnostics
mkdir -p "$D/ladder"
HERE="$(dirname "$(readlink -f "$0")")"

# ---- start all stages ----
# REF: file consumer (control — matches 3B evidence capture)
dumpcap -i docker0 -P -q -w "$D/ladder/ref.pcap" 2>"$D/ladder/ref.err" & echo $! > "$D/ladder/ref.pid"
# S2: pipe + trivial consumer (cat)
dumpcap -i docker0 -P -q -w - 2>"$D/ladder/s2.err" | cat > /dev/null & echo $! > "$D/ladder/s2.pid"
declare -p 2>/dev/null; S2_DUMP=$(pgrep -n -f "dumpcap -i docker0 -P -q -w -"); echo $S2_DUMP >> "$D/ladder/s2.pid"
# S3: pipe + scapy PcapReader count only
dumpcap -i docker0 -P -q -w - 2>"$D/ladder/s3.err" | python3 -c "
import sys
from scapy.all import PcapReader
n = 0
with PcapReader(sys.stdin.buffer) as r:
    for p in r: n += 1
print(n, file=sys.stderr)" 2>"$D/ladder/s3.count" & echo $! > "$D/ladder/s3.pid"
# S4: pipe + PcapReader + cicflowmeter FlowSession (NIDS ingest minus scoring)
dumpcap -i docker0 -P -q -w - 2>"$D/ladder/s4.err" | PYTHONPATH="$PWD" python3 -c "
import sys
from scapy.all import PcapReader
from nids.flow import make_session
sess = make_session(lambda data, em: None)
n = 0
with PcapReader(sys.stdin.buffer) as r:
    for p in r:
        sess.process(p); n += 1
print(n, file=sys.stderr)" 2>"$D/ladder/s4.count" & echo $! > "$D/ladder/s4.pid"
# S5: full NIDS (adds D28 scoring) — drops measured as REF minus NIDS ingest
mkdir -p "$D/ladder/s5"
python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json --out "$D/ladder/s5" > "$D/ladder/s5.stdout" 2>&1 & echo $! > "$D/ladder/s5.pid"
# S6: dumpcap with 64MB ring + trivial consumer (buffer-size variable)
dumpcap -i docker0 -P -q -B 65536 -w - 2>"$D/ladder/s6.err" | cat > /dev/null & echo $! > "$D/ladder/s6.pid"

# wait for S5 internal dumpcap (scorer load ~25s)
sleep 30

# ---- burst window ----
date +%s.%N > "$D/ladder/burst1.start"
nmap -sT -T4 -p 1-10000 -oN "$D/ladder/nmap_10k.txt" 172.17.0.2 >/dev/null 2>&1
date +%s.%N > "$D/ladder/burst1.end"
sleep 50
date +%s.%N > "$D/ladder/burst2.start"
nmap -sT -T4 -p 1-65535 -oN "$D/ladder/nmap_65k.txt" 172.17.0.2 >/dev/null 2>&1
date +%s.%N > "$D/ladder/burst2.end"
sleep 40

# ---- stop everything (SIGINT -> dumpcap prints per-socket drop stats) ----
NIDS=$(cat "$D/ladder/s5.pid")
kill -TERM $NIDS 2>/dev/null; sleep 10
CHILD=$(pgrep -P $NIDS -f "dumpcap -i docker0" | head -1)
[ -n "$CHILD" ] && kill -TERM $CHILD 2>/dev/null
sleep 15
for f in "$D"/ladder/{ref,s2,s6}.pid; do p=$(cat $f); kill -INT $p 2>/dev/null; done
sleep 3
pkill -INT -f "dumpcap -i docker0" 2>/dev/null
sleep 3
echo "=== dropped stats per stage ==="
for f in "$D"/ladder/{ref,s2,s3,s4,s6}.err; do echo "--- $f"; grep -E "Packets (captured|received)" "$f" 2>/dev/null; done
echo "=== consumer counts (S3/S4) ==="; cat "$D"/ladder/s3.count "$D"/ladder/s4.count 2>/dev/null
echo "=== S5 NIDS ingest ==="
python3 -c "import json; r=json.load(open('$D/ladder/s5/live_report.json')); print('ingest:', r['ingest'])" 2>/dev/null
capinfos "$D/ladder/ref.pcap" 2>/dev/null | grep -E "Number of packets"
