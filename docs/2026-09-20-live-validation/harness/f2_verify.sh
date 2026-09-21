#!/bin/bash
# F2 live verification: sweep + attacks, then QUIET interface -> stop.
# Pre-fix: the drain-emitted sweep event joined 0 incidents (measured 3B).
# Post-fix expectation: every closed incident referencing the sweep window
# carries a non-empty correlation.sweep_event_ids.
set -u
D=out/live_validation/diagnostics/f2_verify
mkdir -p "$D/nids"
GT=docs/2026-09-20-live-validation/harness/gt

dumpcap -i docker0 -P -q -w "$D/traffic.pcap" 2>"$D/dumpcap.err" & DUMP=$!
python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json --out "$D/nids" > "$D/nids.stdout" 2>&1 &
NIDS=$!
for i in $(seq 1 40); do pgrep -P $NIDS -f "dumpcap -i docker0" >/dev/null && break; sleep 1; done
date +%s.%N > "$D/t0"
nmap -sT -T4 -p 1-10000 -oN "$D/nmap.txt" 172.17.0.2 >/dev/null 2>&1
date +%s.%N > "$D/t1"
sleep 45   # flush sweep flows; NO further traffic -> quiescence never proven
kill -TERM $NIDS; sleep 10
CHILD=$(pgrep -P $NIDS -f "dumpcap -i docker0" | head -1)
[ -n "$CHILD" ] && kill -TERM "$CHILD"
for i in $(seq 1 90); do kill -0 $NIDS 2>/dev/null || break; sleep 1; done
kill -INT $DUMP 2>/dev/null
sleep 2
python3 - "$D" <<'EOF'
import json, sys
d = sys.argv[1]
corr = [json.loads(l) for l in open(f"{d}/nids/correlation.jsonl")]
incs = [json.loads(l) for l in open(f"{d}/nids/incidents.jsonl")]
events = [e["event_id"] for e in corr if e["type"] == "sweep_event"]
print("sweep events:", events)
joined = {i["incident_id"]: i.get("correlation", {}).get("sweep_event_ids")
          for i in incs}
print("incidents:", json.dumps(joined, indent=1))
ok = bool(events) and all(joined.values()) and len(incs) > 0
print("F2 LIVE VERIFICATION:", "PASS" if ok else "FAIL")
EOF
