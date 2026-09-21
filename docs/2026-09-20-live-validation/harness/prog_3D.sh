#!/bin/bash
# Phase 3D program: stability — periodic traffic bursts + long quiet gaps.
# ~70s cadence => victim incidents close between bursts (>=5 closes within
# 600s exercises D30 burst_repeat tagging). ~15 min total.
P=$1
GT="$(dirname "$(readlink -f "$0")")/gt"
HERE="$(dirname "$(readlink -f "$0")")"
VICTIM=172.17.0.2
mapfile -t PEERIPS < "$HERE/peers5.txt"
$GT "$P" traffic_pattern "bursts_every_70s x12: 3 victim curls + 5 peer curls + 1 echo"
end=$((SECONDS+880))
i=0
while [ $SECONDS -lt $end ]; do
  i=$((i+1))
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8000/index.html" &
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8080/alt.html" &
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8000/big64k.txt" &
  for ip in "${PEERIPS[@]}"; do curl -s -o /dev/null --max-time 4 "http://$ip:8000/" & done
  wait
  echo "ping-$i" | timeout 3 ncat --send-only "$VICTIM" 9999 >/dev/null 2>&1
  $GT "$P" burst "n=$i"
  sleep 70
done
