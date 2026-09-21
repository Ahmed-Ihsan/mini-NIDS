#!/bin/bash
# Normal background traffic generator (Phase 3A/3C/3D).
# Usage: normal_traffic.sh DURATION_S LOG_PREFIX [PEERS_FILE] [CADENCE]
# All traffic originates from host (172.17.0.1) on docker0.
DUR=$1; LOG=$2; PEERS=${3:-peers5.txt}
CAD=${4:-normal}   # normal | light
VICTIM=172.17.0.2
mapfile -t PEERIPS < "$PEERS"
FILES=(index.html hello.html big64k.txt big300k.txt)
end=$((SECONDS+DUR))
i=0
echo "$(date +%s.%N) traffic_start" >> "$LOG.events"
while [ $SECONDS -lt $end ]; do
  i=$((i+1))
  f=${FILES[$((RANDOM % 4))]}
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8000/$f" &
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8080/alt.html" &
  wait
  if [ "$CAD" = normal ]; then sleep 0.7; else sleep 2.2; fi
  if [ $((i % 5)) -eq 0 ]; then
    for ip in "${PEERIPS[@]}"; do
      curl -s -o /dev/null --max-time 4 "http://$ip:8000/" &
    done
    wait
  fi
  if [ $((i % 10)) -eq 0 ]; then
    echo "ping-$i" | timeout 3 ncat --send-only "$VICTIM" 9999 >/dev/null 2>&1
  fi
  if [ "$CAD" = normal ]; then sleep 0.6; else sleep 1.0; fi
done
echo "$(date +%s.%N) traffic_end n_iter=$i" >> "$LOG.events"
