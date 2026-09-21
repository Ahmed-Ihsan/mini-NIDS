#!/bin/bash
# Live phase runner v2 — post F1/F2/F3 fixes.
# Changes vs v1: NIDS uses --capture-file (F3 file-tail, no burst drops);
# stop = SIGTERM ONLY (F1 fixed; child-EOF kept as last-resort safety net).
# Usage: run_phase2.sh PHASE_DIR PROGRAM_FILE
set -u
mkdir -p "$1"
P=$(readlink -f "$1"); PROG=$(readlink -f "$2")
HERE="$(dirname "$(readlink -f "$0")")"
mkdir -p "$P/nids"
GT="$HERE/gt"
$GT "$P" phase_start "phase=$(basename $P)"
$GT "$P" runtime_command "python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json --capture-file $P/capture.pcap --out $P/nids"

# 1. independent reference capture (raw packets, file consumer)
dumpcap -i docker0 -P -q -w "$P/reference.pcap" 2>"$P/dumpcap_reference.log" & DUMP_PID=$!
$GT "$P" reference_dumpcap_started "pid=$DUMP_PID"

# 2. NIDS production live path — F3 file-tail mode
python3 -m nids.cli live -i docker0 --eve out/live_validation/eve.json \
  --capture-file "$P/capture.pcap" --out "$P/nids" \
  > "$P/nids_stdout.log" 2>&1 &
NIDS_PID=$!
$GT "$P" nids_started "pid=$NIDS_PID"

# 3. wait for the pcap global header (capture ready)
READY=no
for i in $(seq 1 60); do
  if [ -f "$P/capture.pcap" ] && [ "$(stat -c%s "$P/capture.pcap" 2>/dev/null || echo 0)" -ge 24 ]; then
    READY=yes; break
  fi
  kill -0 $NIDS_PID 2>/dev/null || break
  sleep 1
done
$GT "$P" nids_capture_ready "ready=$READY"
[ "$READY" = yes ] || echo "FATAL: nids capture not ready"

# 4. resource monitors
"$HERE/monitor.sh" $NIDS_PID "$P/monitor.csv" 5 & MON_PID=$!
( while kill -0 $NIDS_PID 2>/dev/null; do
    top -H -b -n1 -p $NIDS_PID 2>/dev/null | tail -n +8 >> "$P/cpu_threads.txt"
    echo "=== $(date +%s.%N) ===" >> "$P/cpu_threads.txt"
    sleep 30
  done ) & TOP_PID=$!

# 5. run the phase program (traffic/attacks with own gt events)
bash "$PROG" "$P"
$GT "$P" program_done "rc=$?"

# 6. settle for idle-flow GC then SIGTERM-only stop (F1)
sleep 35
$GT "$P" nids_sigterm_sent
kill -TERM $NIDS_PID 2>/dev/null
EXITED=no
for i in $(seq 1 420); do kill -0 $NIDS_PID 2>/dev/null || { EXITED=yes; break; }; sleep 1; done
if [ "$EXITED" = no ]; then
  $GT "$P" sigterm_no_exit_420s "fallback: EOF internal dumpcap (safety net)"
  CHILD=$(pgrep -P $NIDS_PID -f "dumpcap -i docker0" | head -1)
  [ -n "$CHILD" ] && kill -TERM "$CHILD" 2>/dev/null
  for i in $(seq 1 180); do kill -0 $NIDS_PID 2>/dev/null || { EXITED=yes; break; }; sleep 1; done
fi
$GT "$P" nids_exited "clean=$EXITED"
kill -0 $NIDS_PID 2>/dev/null && { kill -KILL $NIDS_PID 2>/dev/null; EXITED=killed; }

# 7. stop reference capture + monitors
kill -INT $DUMP_PID 2>/dev/null; sleep 2
kill $MON_PID $TOP_PID 2>/dev/null
$GT "$P" reference_dumpcap_stopped

# 8. authoritative capture stats
capinfos "$P/reference.pcap" 2>/dev/null | grep -E "Number of packets|First packet time|Last packet time|Duration|Captured on" > "$P/capture_stats.txt"
$GT "$P" phase_end
echo "=== PHASE $(basename $P) DONE (clean_exit=$EXITED) ==="
