#!/bin/bash
# Sample CPU/RSS of a process tree every IV seconds.
# Usage: monitor.sh PID OUT.csv IV_S
PID=$1; OUT=$2; IV=${3:-5}
echo "ts,etime,cpu_pct,rss_kb" > "$OUT"
while kill -0 "$PID" 2>/dev/null; do
  line=$(ps -p "$PID" -o etime=,%cpu=,rss= --no-headers 2>/dev/null)
  if [ -n "$line" ]; then
    echo "$(date +%s.%N),$line" >> "$OUT"
  fi
  sleep "$IV"
done
