#!/bin/sh
# install-rules.sh — install the product's Suricata rule policy (change
# list items 3-4). Run ONCE as root from the product tree:
#
#   sudo sh deploy/suricata/install-rules.sh
#
# 1. /etc/suricata/rules/local-nids.rules  (dnscat2 SIDs 9000001-9000002)
# 2. /etc/suricata/disable.conf            (INFO/policy groups, .to TLD,
#    SimpleHTTP banner)
# 3. suricata-update --offline (cached ET Open; no download), then a
#    rule reload of the running suricata (no restart).
#
# The local rules are passed with --local: without an update.yaml,
# suricata-update merges NO local files (its built-in "local" list is
# empty), so they would silently be left out.
#
# --offline finds its cache by the md5 of the ET Open URL, and that URL
# carries the Suricata version: after a Suricata upgrade the cached
# tarball is still there but --offline cannot find it (seen 2026-10-18,
# 8.0.7). The fallback rebuilds from the newest cached tarball via a
# file:// URL — the same ET rule set the product was evaluated on. With
# no cached tarball it stops and says so (never a silent download).
#
# Suricata is reloaded only when both dnscat2 SIDs are in suricata.rules.
#
# An existing disable.conf is backed up once to disable.conf.orig.
# The product applies the same severity/INFO/policy filter on its own
# side (nids/rules.py), so it is correct even before this runs; this
# script removes the noise at the source and adds the dnscat2 rules,
# which the product cannot add itself.
set -eu
HERE=$(dirname "$(readlink -f "$0")")
ETC=${SURICATA_ETC:-/etc/suricata}
DATA=${SURICATA_DATA:-/var/lib/suricata}
LOCAL="$ETC/rules/local-nids.rules"
RULES="$DATA/rules/suricata.rules"

install -m 0640 -o root -g suricata "$HERE/local-nids.rules" "$LOCAL"
if [ -f "$ETC/disable.conf" ] && [ ! -e "$ETC/disable.conf.orig" ]; then
    cp -p "$ETC/disable.conf" "$ETC/disable.conf.orig"
fi
install -m 0640 -o root -g suricata "$HERE/disable.conf" "$ETC/disable.conf"

if ! suricata-update --offline --no-reload --local "$LOCAL"; then
    cached=$(ls -t "$DATA"/update/cache/*.tar.gz 2>/dev/null | head -n 1)
    if [ -z "$cached" ]; then
        echo "no cached ET Open in $DATA/update/cache; run online:" \
            "suricata-update --no-reload --local $LOCAL" >&2
        exit 1
    fi
    echo "--offline found no cache for this Suricata version;" \
        "using $cached"
    suricata-update --no-reload --url "file://$cached" --local "$LOCAL"
fi

n=$(grep -c 'sid:900000[12];' "$RULES" || true)
echo "local dnscat2 rules in suricata.rules: $n (expect 2)"
if [ "$n" != 2 ]; then
    echo "dnscat2 rules missing; suricata NOT reloaded" >&2
    exit 1
fi

if command -v suricatasc >/dev/null 2>&1 && suricatasc -c reload-rules; then
    echo "suricata rules reloaded"
else
    echo "reload-rules failed; restarting suricata"
    systemctl restart suricata
fi
