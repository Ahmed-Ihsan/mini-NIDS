#!/bin/sh
# install-rules.sh — install the product's Suricata rule policy (change
# list items 3-4). Run ONCE as root from the product tree:
#
#   sudo sh deploy/suricata/install-rules.sh
#
# 1. /etc/suricata/rules/local-nids.rules  (dnscat2 SIDs 9000001-9000003;
#    the default suricata-update config merges /etc/suricata/rules/*.rules)
# 2. /etc/suricata/disable.conf            (INFO/policy groups, .to TLD,
#    SimpleHTTP banner)
# 3. suricata-update --offline (cached ET Open; no download), then a
#    rule reload of the running suricata (no restart).
#
# An existing disable.conf is backed up once to disable.conf.orig.
# The product applies the same severity/INFO/policy filter on its own
# side (nids/rules.py), so it is correct even before this runs; this
# script removes the noise at the source and adds the dnscat2 rules,
# which the product cannot add itself.
set -eu
HERE=$(dirname "$(readlink -f "$0")")
ETC=${SURICATA_ETC:-/etc/suricata}

install -m 0640 -o root -g suricata "$HERE/local-nids.rules" \
    "$ETC/rules/local-nids.rules"
if [ -f "$ETC/disable.conf" ] && [ ! -e "$ETC/disable.conf.orig" ]; then
    cp -p "$ETC/disable.conf" "$ETC/disable.conf.orig"
fi
install -m 0640 -o root -g suricata "$HERE/disable.conf" "$ETC/disable.conf"

suricata-update --offline --no-reload
grep -c 'sid:900000[123];' /var/lib/suricata/rules/suricata.rules \
    | xargs printf 'local dnscat2 rules in suricata.rules: %s (expect 3)\n'

if command -v suricatasc >/dev/null 2>&1 && suricatasc -c reload-rules; then
    echo "suricata rules reloaded"
else
    echo "reload-rules failed; restarting suricata"
    systemctl restart suricata
fi
