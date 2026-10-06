#!/usr/bin/env bash
# run_attacks.sh — ISOLATED docker attack lab for the nids V1.9 detector.
#
# AUTHORIZED USE ONLY: the operator's own detector, on hardware the
# operator owns. Every target is a lab container on the --internal
# docker network `labnet` (172.30.0.0/24) — no route to the host LAN
# or the internet. This script hard-refuses (exit 1) any target that
# resolves outside 172.30.0.0/24, refuses a non-internal labnet, and
# refuses a container attached to more than labnet.
#
# Per attack: start dumpcap on the labnet bridge (host side, uses the
# operator's cap_net_raw dumpcap — no sudo), run the tool inside the
# attacker container, stop the capture, record the UTC [start,end]
# window. Afterwards writes labels.generated.json in the exact
# nids.labeval schema. --dry-run prints every resolved command and
# launches nothing.
set -euo pipefail

DRY_RUN=0
case "${1:-}" in
  "") ;;
  --dry-run) DRY_RUN=1 ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$LAB_DIR/../.." && pwd)"
[ "$LAB_DIR" = "$REPO_ROOT/tests/lab_docker" ] || {
  echo "run_attacks: expected to live at <repo>/tests/lab_docker" >&2; exit 1; }
LAB_REL="tests/lab_docker"
PCAP_DIR="$LAB_DIR/pcaps"
LABELS_FILE="$LAB_DIR/labels.generated.json"

NETWORK=labnet
SUBNET="172.30.0.0/24"
ATTACKER=attacker
ATTACKER_IP=172.30.0.50
TARGET_WEB=172.30.0.10
TARGET_SSH=172.30.0.11
DUMPCAP="${DUMPCAP:-dumpcap}"
BRIDGE="br-<unresolved>"

CAPTURE_SETTLE_S=0.5
TIMEOUT_S=900
CAP_PID=""

ATTACK_NAMES=() ATTACK_TYPES=() ATTACK_MITRE=() ATTACK_START=() ATTACK_END=()

die() { echo "run_attacks: $*" >&2; exit 1; }
step() { echo; echo "==> $*"; }

now_epoch() { date -u +%s.%N; }

in_subnet() { # in_subnet IP -> 0 iff IP is inside 172.30.0.0/24
  python3 - "$1" "$SUBNET" <<'PY'
import ipaddress, sys
sys.exit(0 if ipaddress.ip_address(sys.argv[1])
         in ipaddress.ip_network(sys.argv[2]) else 1)
PY
}

maybe() { # maybe CMD... — print in dry-run, execute otherwise
  if [ "$DRY_RUN" = 1 ]; then
    printf '  [dry-run] %s\n' "$(printf '%q ' "$@")"
  else
    "$@"
  fi
}

on_exit() {
  if [ -n "$CAP_PID" ] && [ "$DRY_RUN" = 0 ]; then
    kill -INT "$CAP_PID" 2>/dev/null || true
    wait "$CAP_PID" 2>/dev/null || true
    CAP_PID=""
  fi
}
trap on_exit EXIT

resolve_bridge() {
  local name id
  name="$(docker network inspect "$NETWORK" \
            --format '{{ index .Options "com.docker.network.bridge.name" }}' \
            2>/dev/null || true)"
  if [ -n "$name" ] && [ "$name" != "<no value>" ]; then
    printf '%s' "$name"
    return 0
  fi
  id="$(docker network inspect "$NETWORK" --format '{{.Id}}' 2>/dev/null || true)"
  if [ -n "$id" ]; then
    printf 'br-%.12s' "$id"
  else
    printf 'br-<labnet-missing>'
  fi
}

preflight() {
  step "preflight — isolation rails"
  local ip
  for ip in "$TARGET_WEB" "$TARGET_SSH" "$ATTACKER_IP"; do
    in_subnet "$ip" \
      || die "planned target $ip is outside $SUBNET — refusing"
  done
  echo "  planned targets $TARGET_WEB $TARGET_SSH all inside $SUBNET"

  if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
    [ "$DRY_RUN" = 1 ] || die "docker network $NETWORK missing (run: make -C tests/lab_docker net-up)"
    echo "  [dry-run] labnet missing; commands below assume it exists"
    BRIDGE="$(resolve_bridge)"
    return 0
  fi

  local internal subnet
  internal="$(docker network inspect "$NETWORK" --format '{{.Internal}}')"
  [ "$internal" = "true" ] || die "$NETWORK is NOT internal — refusing"
  subnet="$(docker network inspect "$NETWORK" \
              --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}')"
  case "$subnet" in
    *"$SUBNET"*) ;;
    *) die "$NETWORK subnet is '$subnet', expected $SUBNET — refusing" ;;
  esac
  echo "  $NETWORK Internal=true subnet=$SUBNET"

  BRIDGE="$(resolve_bridge)"
  [ "$DRY_RUN" = 1 ] || [ -e "/sys/class/net/$BRIDGE" ] \
    || die "labnet bridge iface $BRIDGE not found on host"
  echo "  capture iface (labnet bridge): $BRIDGE"

  local c nets rip expected
  for c in victim-web victim-ssh attacker; do
    if ! docker inspect "$c" >/dev/null 2>&1; then
      [ "$DRY_RUN" = 1 ] || die "container $c missing (run: make -C tests/lab_docker up)"
      echo "  [dry-run] container $c not found yet"
      continue
    fi
    [ "$DRY_RUN" = 1 ] || [ "$(docker inspect "$c" --format '{{.State.Running}}')" = "true" ] \
      || die "container $c is not running"
    nets="$(docker inspect "$c" \
              --format '{{range $k,$_ := .NetworkSettings.Networks}}{{$k}} {{end}}')"
  # trim trailing space; must be exactly "labnet"
    nets="${nets% }"
    [ "$nets" = "$NETWORK" ] \
      || die "container $c networks '$nets' — must be attached ONLY to $NETWORK"
    rip="$(docker inspect "$c" \
             --format '{{.NetworkSettings.Networks.labnet.IPAddress}}')"
    in_subnet "$rip" || die "container $c resolved $rip outside $SUBNET — refusing"
    case "$c" in
      victim-web) expected="$TARGET_WEB" ;;
      victim-ssh) expected="$TARGET_SSH" ;;
      attacker)   expected="$ATTACKER_IP" ;;
    esac
    [ "$rip" = "$expected" ] \
      || die "container $c resolved $rip, expected $expected — refusing"
    echo "  $c: $rip (networks: $nets)"
  done

  if [ "$DRY_RUN" != 1 ]; then
    docker exec "$ATTACKER" \
      bash -c 'command -v nmap sqlmap hydra nikto curl >/dev/null' \
      || die "attacker container missing tools (rebuild: make -C tests/lab_docker up)"
    echo "  attacker tools present: nmap sqlmap hydra nikto curl"
  fi
}

start_capture() { # start_capture NAME
  local pcap="$PCAP_DIR/$1.pcap"
  if [ "$DRY_RUN" = 1 ]; then
    printf '  [dry-run] %s -q -i %s -w %s   (background capture)\n' \
      "$DUMPCAP" "$BRIDGE" "$pcap"
    return 0
  fi
  rm -f "$pcap"
  "$DUMPCAP" -q -i "$BRIDGE" -w "$pcap" &
  CAP_PID=$!
  sleep "$CAPTURE_SETTLE_S"
}

stop_capture() { # stop_capture NAME
  local pcap="$PCAP_DIR/$1.pcap"
  if [ "$DRY_RUN" = 1 ]; then
    echo "  [dry-run] kill -INT <dumpcap pid> ; wait"
    return 0
  fi
  [ -n "$CAP_PID" ] || return 0
  kill -INT "$CAP_PID" 2>/dev/null || true
  local i
  for i in $(seq 1 50); do
    kill -0 "$CAP_PID" 2>/dev/null || break
    sleep 0.1
  done
  kill -TERM "$CAP_PID" 2>/dev/null || true
  wait "$CAP_PID" 2>/dev/null || true
  CAP_PID=""
  [ -s "$pcap" ] || die "capture produced no pcap: $pcap"
  echo "  captured: $pcap ($(stat -c%s "$pcap") bytes)"
}

exec_attacker() { # exec_attacker NAME CMD...
  local name="$1"; shift
  local log="$PCAP_DIR/$name.log"
  if [ "$DRY_RUN" = 1 ]; then
    printf '  [dry-run] timeout %ss docker exec %s %s > %s\n' \
      "$TIMEOUT_S" "$ATTACKER" "$(printf '%q ' "$@")" "$log"
    return 0
  fi
  if ! timeout "$TIMEOUT_S" docker exec "$ATTACKER" "$@" >"$log" 2>&1; then
    echo "  WARN: $name exited nonzero (see $log) — captured traffic is kept"
  else
    echo "  tool output: $log"
  fi
}

record_attack() { # record_attack NAME TYPE MITRE START END
  ATTACK_NAMES+=("$1"); ATTACK_TYPES+=("$2"); ATTACK_MITRE+=("$3")
  ATTACK_START+=("$4"); ATTACK_END+=("$5")
}

run_attack() { # run_attack NAME TYPE MITRE CMD...
  local name="$1" atype="$2" mitre="$3"; shift 3
  step "attack: $name ($atype, $mitre)"
  local t0 t1
  start_capture "$name"
  t0="$(now_epoch)"
  exec_attacker "$name" "$@"
  t1="$(now_epoch)"
  stop_capture "$name"
  record_attack "$name" "$atype" "$mitre" "$t0" "$t1"
}

wait_for_dvwa() {
  step "waiting for DVWA login page at http://$TARGET_WEB/login.php"
  if [ "$DRY_RUN" = 1 ]; then
    printf '  [dry-run] docker exec %s curl -fsS http://%s/login.php (retry 60x2s)\n' \
      "$ATTACKER" "$TARGET_WEB"
    return 0
  fi
  local i
  for i in $(seq 1 60); do
    if docker exec "$ATTACKER" curl -fsS -o /dev/null --max-time 5 \
         "http://$TARGET_WEB/login.php"; then
      echo "  DVWA is up"
      return 0
    fi
    sleep 2
  done
  die "DVWA did not come up at $TARGET_WEB"
}

dvwa_session() { # prints the authenticated PHPSESSID on stdout (stderr: log)
  step "DVWA setup: login admin, create/reset DB, set security=low" >&2
  if [ "$DRY_RUN" = 1 ]; then
    echo "  [dry-run] docker exec -i -e TGT=$TARGET_WEB $ATTACKER bash -s <<'EOF'" >&2
    echo "  [dry-run]   curl token-scraped POSTs: login.php, setup.php(create_db)," >&2
    echo "  [dry-run]   security.php(security=low); prints PHPSESSID" >&2
    return 0
  fi
  local sid="" attempt
  for attempt in 1 2 3; do
    if sid="$(docker exec -i -e TGT="$TARGET_WEB" "$ATTACKER" bash -s <<'EOS'
set -euo pipefail
jar=/tmp/dvwa.jar; rm -f "$jar"
base="http://$TGT"
tok() {
  curl -fsS -L -b "$jar" -c "$jar" "$base/$1" \
    | grep -oP "name=['\"]user_token['\"] value=['\"]\K[a-f0-9]+" | head -n1
}
t="$(tok login.php)"; [ -n "$t" ] || exit 1
curl -fsS -L -b "$jar" -c "$jar" -o /dev/null \
  --data-urlencode "username=admin" --data-urlencode "password=password" \
  --data-urlencode "Login=Login" --data-urlencode "user_token=$t" \
  "$base/login.php" || exit 1
t="$(tok setup.php)"; [ -n "$t" ] || exit 1
curl -fsS -L -b "$jar" -c "$jar" -o /dev/null \
  --data-urlencode "create_db=Create / Reset Database" \
  --data-urlencode "user_token=$t" "$base/setup.php" || exit 1
t="$(tok security.php)"; [ -n "$t" ] || exit 1
curl -fsS -L -b "$jar" -c "$jar" -o /dev/null \
  --data-urlencode "security=low" --data-urlencode "seclev_submit=Submit" \
  --data-urlencode "user_token=$t" "$base/security.php" || exit 1
sid="$(awk '$6 ~ /PHPSESSID/ {print $7}' "$jar" | tail -n1)"
[ -n "$sid" ] || exit 1
code="$(curl -s -o /dev/null -w '%{http_code}' \
  -b "PHPSESSID=$sid; security=low" \
  "$base/vulnerabilities/sqli/?id=1&Submit=Submit")"
[ "$code" = "200" ] || exit 1
printf '%s' "$sid"
EOS
    )"; then
      echo "  PHPSESSID acquired (attempt $attempt); sqli page answers 200" >&2
      printf '%s' "$sid"
      return 0
    fi
    echo "  DVWA setup attempt $attempt failed — retrying in 5s" >&2
    sleep 5
  done
  die "could not establish an authenticated low-security DVWA session"
}

write_labels() {
  step "labels"
  if [ "$DRY_RUN" = 1 ]; then
    printf '  [dry-run] write %s with %d attack rows (nids.labeval schema)\n' \
      "$LABELS_FILE" "${#ATTACK_NAMES[@]}"
    return 0
  fi
  local args=("$LABELS_FILE" "$LAB_REL" "$ATTACKER_IP")
  local i
  for i in "${!ATTACK_NAMES[@]}"; do
    args+=("${ATTACK_NAMES[$i]}" "${ATTACK_TYPES[$i]}" "${ATTACK_MITRE[$i]}" \
           "${ATTACK_START[$i]}" "${ATTACK_END[$i]}")
  done
  python3 - "${args[@]}" <<'PY'
import json, sys
path, lab_rel, attacker_ip = sys.argv[1:4]
rest = sys.argv[4:]
assert len(rest) % 5 == 0, "bad attack row args"
attacks = []
for i in range(0, len(rest), 5):
    name, atype, mitre, start, end = rest[i:i + 5]
    attacks.append({
        "name": name,
        "pcap": "%s/pcaps/%s.pcap" % (lab_rel, name),
        "attack_type": atype,
        "attacker_ip": attacker_ip,
        "start": float(start),
        "end": float(end),
        "mitre": mitre,
    })
labels = {"tol_s": 2.0, "attacks": attacks, "baselines": []}
with open(path, "w") as f:
    f.write(json.dumps(labels, indent=2) + "\n")
print("wrote %s (%d attacks)" % (path, len(attacks)))
PY
}

main() {
  echo "nids docker attack lab — AUTHORIZED USE ONLY (isolated labnet $SUBNET)"
  [ "$DRY_RUN" = 1 ] && echo "DRY RUN — nothing will be launched"
  mkdir -p "$PCAP_DIR"
  preflight
  wait_for_dvwa
  DVWA_SID="$(dvwa_session)"
  [ "$DRY_RUN" = 1 ] && DVWA_SID="DRYRUNPLACEHOLDER"

  run_attack nmap-syn-sv-scan port_scan T1046 \
    nmap -sS -sV -p- -T4 "$TARGET_WEB"

  run_attack sqlmap-sqli sqli T1190 \
    sqlmap -u "http://$TARGET_WEB/vulnerabilities/sqli/?id=1&Submit=Submit" \
    --batch "--cookie=PHPSESSID=$DVWA_SID; security=low"

  run_attack nikto-web-scan web_scan T1595 \
    nikto -h "http://$TARGET_WEB/"

  run_attack hydra-ssh-bruteforce brute_force T1110.001 \
    hydra -l labuser -P /opt/lab/wordlist.txt -t 4 -f "ssh://$TARGET_SSH:22"

  write_labels

  step "done"
  echo "  pcaps:   $PCAP_DIR/{nmap-syn-sv-scan,sqlmap-sqli,nikto-web-scan,hydra-ssh-bruteforce}.pcap"
  echo "  labels:  $LABELS_FILE"
  if [ "$DRY_RUN" != 1 ]; then
    echo "  next:    make -C tests/lab_docker validate"
  fi
}

main
