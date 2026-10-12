#!/usr/bin/env bash
# zeek-notice.sh — live Zeek notice channel for the NIDS (change list
# item 5). Run by zeek-notice.service (user service, no root).
#
#   dumpcap -i <default-route iface> -w -  |  zeek -r - nids-notice.zeek
#
# dumpcap already holds cap_net_raw (the same capture path the NIDS
# uses); Zeek only reads the pipe. deploy/zeek/nids-notice.zeek loads
# misc/scan + ssh/ftp detect-bruteforcing and writes notice.log ONLY
# (JSON, flushed per notice). No pcap is kept and nothing is written to
# the zeek-recorder tree — this is a separate capture.
#
# Every start gets a fresh out/zeek_live/run-<UTC>/ directory (previous
# runs are never deleted) and the `current` symlink is flipped to it;
# the NIDS tails out/zeek_live/current/notice.log.
#
# The interface is resolved at start with the NIDS law (nids.cli iface).
# The unit is bound to nids.service, so a NIDS restart on an interface
# move restarts this channel on the new interface too.
set -euo pipefail

PRODUCT=${NIDS_PRODUCT:-$(dirname "$(dirname "$(readlink -f "$0")")")}
PY=${NIDS_PYTHON:-/home/ahmed/anaconda3/bin/python3}
DUMPCAP=${DUMPCAP:-/usr/bin/dumpcap}
ZEEK=${ZEEK:-/usr/bin/zeek}
ROOT=${ZEEK_NOTICE_ROOT:-$PRODUCT/out/zeek_live}

iface=${ZEEK_NOTICE_IFACE:-$(cd "$PRODUCT" && PYTHONPATH="$PRODUCT" "$PY" -m nids.cli iface)}
run="$ROOT/run-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$run"
ln -sfn "$(basename "$run")" "$ROOT/current.tmp"
mv -T "$ROOT/current.tmp" "$ROOT/current"
printf 'iface=%s\nstarted=%s\n' "$iface" "$(date -Is)" > "$run/run.txt"
echo "zeek-notice: $iface -> $run"

cd "$run"
"$DUMPCAP" -q -i "$iface" -w - 2> dumpcap.err \
    | "$ZEEK" -C -r - "$PRODUCT/deploy/zeek/nids-notice.zeek" 2> zeek.err
