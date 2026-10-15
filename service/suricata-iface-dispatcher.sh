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
# HOME_NET follower (2026-10-15, opt-in): a line NIDS_HOME_NET=self in
# the sysconfig file makes the hook also keep ONE token
# `--set vars.address-groups.HOME_NET=[<ipv4>,...]` in $OPTIONS equal to
# the IPv4 addresses of that interface (suricata.yaml is never edited),
# so every other LAN host is $EXTERNAL_NET and the ET rules that watch
# EXTERNAL -> HOME see a LAN attacker (lab: 2/7 -> 6/7 attacks, 0 extra
# false alarms on 19 h of work traffic; v53/v54). An address change on
# the same interface (dhcp4-change) also rewrites + restarts; an
# interface without IPv4 leaves the token as it is. Without the line
# the hook behaves exactly as before.
#
# Env overrides (tests): SURICATA_SYSCONFIG (sysconfig path),
# SURICATA_IFACE_DRY_RUN=1 (print the restart instead of running it).
# ip, systemctl and logger are used from PATH.

SYSCONFIG=${SURICATA_SYSCONFIG:-/etc/sysconfig/suricata}
DRY_RUN=${SURICATA_IFACE_DRY_RUN:-0}
TAG=suricata-iface
EXCLUDES="lo docker* br-* virbr* veth* vnet* tun* tap* wg* tailscale* zt*"
HN_KEY=vars.address-groups.HOME_NET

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

# homenet_of IFACE: print "[a,b,...]" — the IPv4 addresses of IFACE in
# `ip` order — or nothing when it has none.
homenet_of() {
    _addrs=$(ip -4 -o addr show dev "$1" 2>/dev/null \
        | awk '{ for (i = 1; i < NF; i++) if ($i == "inet") {
                     split($(i + 1), a, "/"); print a[1] } }' \
        | paste -s -d , -)
    if [ -n "$_addrs" ]; then
        printf '[%s]\n' "$_addrs"
    fi
}

# replace_iface_line LINE NEW_IFACE [HOME_NET]: print the OPTIONS=
# assignment with ONLY the token after -i replaced (quoting style
# preserved; all other tokens and their order untouched). A non-empty
# HOME_NET also replaces the value of the `--set
# vars.address-groups.HOME_NET=` token, appending that pair when absent.
replace_iface_line() {
    _line=$1
    _nif=$2
    _hn=${3:-}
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
    _hn_done=0
    # shellcheck disable=SC2086  # intentional word split
    for _word in $_val; do
        if [ "$_prev" = "-i" ]; then
            _new="$_new $_nif"
        elif [ -n "$_hn" ] && [ "$_prev" = "--set" ] \
                && [ "${_word%%=*}" = "$HN_KEY" ]; then
            _new="$_new $HN_KEY=$_hn"
            _hn_done=1
        else
            _new="$_new $_word"
        fi
        _prev=$_word
    done
    if [ -n "$_hn" ] && [ "$_hn_done" -eq 0 ]; then
        _new="$_new --set $HN_KEY=$_hn"
    fi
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
HN_MODE=
while IFS= read -r line || [ -n "$line" ]; do
    case $line in
        OPTIONS=*) OPTIONS=$(options_value "$line") ;;
        NIDS_HOME_NET=*) HN_MODE=$(options_value "$line") ;;
    esac
done < "$SYSCONFIG"

current=
current_hn=
prev=
# shellcheck disable=SC2086  # intentional word split
for word in $OPTIONS; do
    if [ "$prev" = "-i" ] && [ -z "$current" ]; then
        current=$word
    elif [ "$prev" = "--set" ] && [ "${word%%=*}" = "$HN_KEY" ]; then
        current_hn=${word#*=}
    fi
    prev=$word
done

if [ -z "$current" ]; then
    log "no -i token in OPTIONS of $SYSCONFIG; nothing to do"
    exit 0
fi

want_hn=
if [ "$HN_MODE" = "self" ]; then
    want_hn=$(homenet_of "$iface")
    if [ -z "$want_hn" ]; then
        log "HOME_NET: $iface has no IPv4 address; HOME_NET left as is"
    fi
fi

if [ "$current" = "$iface" ] \
        && { [ -z "$want_hn" ] || [ "$want_hn" = "$current_hn" ]; }; then
    exit 0    # interface and HOME_NET already current: idempotent no-op
fi

tmp=${SYSCONFIG}.tmp.$$
trap 'rm -f "$tmp"' EXIT HUP INT TERM
replaced=0
while IFS= read -r line || [ -n "$line" ]; do
    case $line in
        OPTIONS=*)
            replace_iface_line "$line" "$iface" "$want_hn" >> "$tmp"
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

change="-i $current -> $iface"
if [ -n "$want_hn" ]; then
    change="$change, HOME_NET ${current_hn:-unset} -> $want_hn"
fi

if [ "$DRY_RUN" = "1" ]; then
    printf '%s: DRY-RUN suricata %s (would restart suricata)\n' \
        "$TAG" "$change"
    log "DRY-RUN: OPTIONS $change; restart suppressed"
    exit 0
fi

log "suricata $change: restarting suricata"
systemctl restart suricata
