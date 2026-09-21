#!/bin/sh
mkdir -p /www /www2
cp /mnt/www/* /www/ 2>/dev/null
cp /mnt/www2/* /www2/ 2>/dev/null
cd /www && python -m http.server 8000 >/tmp/h8000.log 2>&1 &
cd /www2 && python -m http.server 8080 >/tmp/h8080.log 2>&1 &
while true; do nc -l -p 9999 -e /bin/cat >/dev/null 2>&1; sleep 0.2; done
