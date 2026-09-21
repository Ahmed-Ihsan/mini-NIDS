#!/bin/bash
P=$1
GT="$(dirname "$(readlink -f "$0")")/gt"
HERE="$(dirname "$(readlink -f "$0")")"
VICTIM=172.17.0.2
mapfile -t PEERIPS < "$HERE/peers5.txt"
end=$((SECONDS+640))
i=0
while [ $SECONDS -lt $end ]; do
  i=$((i+1))
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8000/index.html" &
  curl -s -o /dev/null --max-time 5 "http://$VICTIM:8080/alt.html" &
  for ip in "${PEERIPS[@]}"; do curl -s -o /dev/null --max-time 4 "http://$ip:8000/" & done
  wait
  $GT "$P" burst "n=$i"
  sleep 70
done
