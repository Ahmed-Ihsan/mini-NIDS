#!/bin/sh
set -euf   # -f: word-split lists (EXCLUDES, OPTIONS) must never glob
# suricata-iface-dispatcher.sh — keep the Suricata teacher on the same
# interface the NIDS captures (V1.10; contract PRODUCT_CONTRACTS.md §8.3).
#
# NetworkManager dispatcher hook ($1 iface, $2 action). Owner install:
#   sudo install -m 0755 -o root -g root \
#       service/suricata-iface-dispatcher.sh \
#       /etc/NetworkManager/dispatcher.d/90-suricata-iface
#   sudo /etc/NetworkManager/dispatcher.d/90-suricata-iface "" up
#
# On up, down, dhcp4-change and connectivity-change it re-resolves the
# interface carrying the IPv4 default route with the SAME law as
# nids.netiface (lowest metric, ties broken by name, the same
# virtual/container exclusion list) and compares it with the `-i X`
# token of $OPTIONS in the sysconfig file. On a difference it replaces
# ONLY that token (every other flag — e.g. --user suricata — is kept),
# writes the file atomically (tmp + mv, one-time .orig backup) and
# restarts suricata. Idempotent: unchanged or unresolvable -> no-op.
#
# Env overrides (tests): SURICATA_SYSCONFIG (sysconfig path),
# SURICATA_IFACE_DRY_RUN=1 (print the restart instead of running it).
# ip, systemctl and logger are used from PATH.

SYSCONFIG=${SURICATA_SYSCONFIG:-/etc/sysconfig/suricata}
DRY_RUN=${SURICATA_IFACE_DRY_RUN:-0}
TAG=suricata-iface
EXCLUDES="lo docker* br-* virbr* veth* vnet* tun* tap* wg* tailscale* zt*"

LC_ALL=C
export LC_ALL
umask 077    # the tmp copy of the root-only sysconfig is never world-readable

log() {
    logger -t "$TAG" "$@" 2>/dev/null \
        || printf '%s: %s\n' "$TAG" "$*" >&2
}

excluded() {
    for pat in $EXCLUDES; do
        case $1 in
            $pat) return 0 ;;
        esac
    done
    return 1
}

# default_iface: print the best IPv4 default-route interface
# (lowest metric, ties broken by name, exclusions applied) or nothing.
default_iface() {
    ip -4 route show default 2>/dev/null \
        | while IFS= read -r line; do
            case $line in
                default\ *) ;;
                *) continue ;;
            esac
            dev=
            metric=0
            # shellcheck disable=SC2086  # intentional word split
            set -- $line
            while [ "$#" -ge 2 ]; do
                if [ "$1" = "dev" ]; then
                    dev=$2
                fi
                if [ "$1" = "metric" ]; then
                    metric=$2
                fi
                shift
            done
            if [ -z "$dev" ]; then
                continue
            fi
            if excluded "$dev"; then
                continue
            fi
            case $metric in
                ''|*[!0-9]*) metric=0 ;;
            esac
            printf '%s %s\n' "$metric" "$dev"
        done \
        | sort -n -k 1,1 -k 2,2 \
        | awk 'NR == 1 && NF >= 2 { print $2 }'
}

# options_value LINE: print the value of an OPTIONS= assignment with
# ONE matching pair of surrounding quotes removed (no expansion).
options_value() {
    _v=${1#*=}
    case $_v in
        \"*\") _v=${_v#\"}; _v=${_v%\"} ;;
        \'*\') _v=${_v#\'}; _v=${_v%\'} ;;
    esac
    printf '%s\n' "$_v"
}

# replace_iface_line LINE NEW_IFACE: print the OPTIONS= assignment with
# ONLY the token after -i replaced (quoting style preserved; all other
# tokens and their order untouched).
replace_iface_line() {
    _line=$1
    _nif=$2
    _key=${_line%%=*}
    _val=${_line#*=}
    _open=
    _close=
    case $_val in
        \"*\")
            _open='"'
            _close='"'
            _val=${_val#\"}
            _val=${_val%\"}
            ;;
        \'*\')
            _open="'"
            _close="'"
            _val=${_val#\'}
            _val=${_val%\'}
            ;;
    esac
    _new=
    _prev=
    # shellcheck disable=SC2086  # intentional word split
    for _word in $_val; do
        if [ "$_prev" = "-i" ]; then
            _new="$_new $_nif"
        else
            _new="$_new $_word"
        fi
        _prev=$_word
    done
    _new=${_new# }
    printf '%s=%s%s%s\n' "$_key" "$_open" "$_new" "$_close"
}

action=${2:-}
case $action in
    up|down|dhcp4-change|connectivity-change) ;;
    *) exit 0 ;;
esac

iface=$(default_iface)
if [ -z "$iface" ]; then
    log "no default-route interface resolved; nothing to do"
    exit 0
fi

if [ ! -f "$SYSCONFIG" ]; then
    log "sysconfig $SYSCONFIG missing; nothing to do"
    exit 0
fi

# Read the LAST OPTIONS= assignment as TEXT — never `.`-source the
# file: sourcing executed root-owned content as code under set -eu, so
# an unset variable or a command substitution aborted the hook silently
# (2026-10-07 review fix). Same quote-stripping as replace_iface_line.
OPTIONS=
while IFS= read -r line || [ -n "$line" ]; do
    case $line in
        OPTIONS=*) OPTIONS=$(options_value "$line") ;;
    esac
done < "$SYSCONFIG"

current=
prev=
# shellcheck disable=SC2086  # intentional word split
for word in $OPTIONS; do
    if [ "$prev" = "-i" ]; then
        current=$word
        break
    fi
    prev=$word
done

if [ -z "$current" ]; then
    log "no -i token in OPTIONS of $SYSCONFIG; nothing to do"
    exit 0
fi

if [ "$current" = "$iface" ]; then
    exit 0    # already on the default-route interface: idempotent no-op
fi

tmp=${SYSCONFIG}.tmp.$$
trap 'rm -f "$tmp"' EXIT HUP INT TERM
replaced=0
while IFS= read -r line || [ -n "$line" ]; do
    case $line in
        OPTIONS=*)
            replace_iface_line "$line" "$iface" >> "$tmp"
            replaced=1
            ;;
        *)
            printf '%s\n' "$line" >> "$tmp"
            ;;
    esac
done < "$SYSCONFIG"

if [ "$replaced" -ne 1 ]; then
    log "no OPTIONS= line in $SYSCONFIG; nothing to do"
    exit 0
fi

# Refuse when the rewrite changed nothing (e.g. a trailing comment
# after the quoted OPTIONS value hides the -i token from
# replace_iface_line): restarting suricata would leave it on the old
# interface while logging a move — on EVERY NM event (2026-10-07
# review fix).
if cmp -s "$tmp" "$SYSCONFIG"; then
    log "could not rewrite the -i token in $SYSCONFIG (unsupported" \
        "OPTIONS syntax?); suricata stays on $current — edit it by hand"
    exit 0
fi

if [ ! -e "${SYSCONFIG}.orig" ]; then
    cp -p "$SYSCONFIG" "${SYSCONFIG}.orig"
fi
# Keep the original mode; if stat is unavailable fall back NARROW
# (0600, root-readable only) — never widen a restricted file.
mode=$(stat -c '%a' "$SYSCONFIG" 2>/dev/null || printf '600')
chmod "$mode" "$tmp"
mv "$tmp" "$SYSCONFIG"

if [ "$DRY_RUN" = "1" ]; then
    printf '%s: DRY-RUN suricata -i %s -> %s (would restart suricata)\n' \
        "$TAG" "$current" "$iface"
    log "DRY-RUN: OPTIONS -i $current -> $iface; restart suppressed"
    exit 0
fi

log "suricata -i $current -> $iface: restarting suricata"
systemctl restart suricata
