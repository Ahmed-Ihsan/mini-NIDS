#!/bin/bash
# Live phase runner: production live path + independent evidence capture.
# Usage: run_phase.sh PHASE_DIR PROGRAM_FILE
#   PROGRAM_FILE: bash script executed after capture is ready.
# As-run version from the 2026-09-20 live validation session.
set -u
P=$(readlink -f "$1"); PROG=$2
mkdir -p "$P/nids"
GT=$(dirname "$(readlink -f "$0")")/gt
$GT "$P" phase_start "phase=$(basename $P)"
$GT "$P" runtime_command "python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json --out $P/nids"

# 1. independent evidence capture (raw packets)
dumpcap -i docker0 -P -q -w "$P/traffic.pcap" 2>"$P/dumpcap_evidence.log" & DUMP_PID=$!
$GT "$P" evidence_dumpcap_started "pid=$DUMP_PID"

# 2. NIDS production live path (default env; no tuning)
python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json \
  --out "$P/nids" > "$P/nids_stdout.log" 2>&1 &
NIDS_PID=$!
$GT "$P" nids_started "pid=$NIDS_PID"

# 3. wait for its internal dumpcap (capture ready)
READY=no
for i in $(seq 1 40); do
  if pgrep -P $NIDS_PID -f "dumpcap -i docker0" >/dev/null; then READY=yes; break; fi
  sleep 1
done
$GT "$P" nids_capture_ready "ready=$READY"
[ "$READY" = yes ] || echo "FATAL: nids capture not ready"

# 4. resource monitors
"$(dirname "$(readlink -f "$0")")/monitor.sh" $NIDS_PID "$P/monitor.csv" 5 & MON_PID=$!
( while kill -0 $NIDS_PID 2>/dev/null; do
    top -H -b -n1 -p $NIDS_PID 2>/dev/null | tail -n +8 >> "$P/cpu_threads.txt"
    echo "=== $(date +%s.%N) ===" >> "$P/cpu_threads.txt"
    sleep 30
  done ) & TOP_PID=$!

# 5. run the phase program (traffic/attacks with own gt events)
bash "$PROG" "$P"
PROG_RC=$?
$GT "$P" program_done "rc=$PROG_RC"

# 6. settle for idle-flow GC (30s idle sweeper) then clean stop
sleep 35
$GT "$P" nids_sigterm_sent
kill -TERM $NIDS_PID 2>/dev/null
EXITED=no
for i in $(seq 1 10); do kill -0 $NIDS_PID 2>/dev/null || { EXITED=yes; break; }; sleep 1; done
if [ "$EXITED" = no ]; then
  $GT "$P" quiet_interface_no_exit_after_10s "fallback: EOF internal dumpcap"
  CHILD=$(pgrep -P $NIDS_PID -f "dumpcap -i docker0" | head -1)
  [ -n "$CHILD" ] && kill -TERM "$CHILD" 2>/dev/null
  for i in $(seq 1 90); do kill -0 $NIDS_PID 2>/dev/null || { EXITED=yes; break; }; sleep 1; done
fi
$GT "$P" nids_exited "clean=$EXITED"
kill -0 $NIDS_PID 2>/dev/null && kill -KILL $NIDS_PID 2>/dev/null

# 7. stop evidence capture + monitors
kill -INT $DUMP_PID 2>/dev/null; sleep 2
kill $MON_PID $TOP_PID 2>/dev/null
$GT "$P" evidence_dumpcap_stopped

# 8. authoritative capture stats
capinfos "$P/traffic.pcap" 2>/dev/null | grep -E "Number of packets|First packet time|Last packet time|Duration|Captured on" > "$P/capture_stats.txt"
$GT "$P" phase_end
echo "=== PHASE $(basename $P) DONE (clean_exit=$EXITED) ==="
