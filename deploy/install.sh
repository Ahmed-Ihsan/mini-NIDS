#!/usr/bin/env bash
# deploy/install.sh — one-command VPS install of the V1.9 NIDS
# (Ubuntu / Debian, run as root from a git clone of this repo).
#
#   git clone git@github.com:Ahmed-Ihsan/mini-NIDS.git /opt/nids
#   sudo /opt/nids/deploy/install.sh [--iface IF] [--no-engine] [--no-observability]
#
# What it does (idempotent — safe to re-run after `git pull`):
#   1. apt: Suricata, libpcap, curl, git
#   2. uv + Python 3.14 venv at <repo>/.venv with the EXACT pins of
#      requirements.txt (nids.cli verify enforces installed == pinned)
#   3. Suricata on the default-route interface, eve.json at
#      /var/log/suricata/eve.json (the path nids.service reads)
#   4. system units nids.service (+ engine.service) generated from
#      service/*.service with this repo's paths and the venv interpreter;
#      ExecStartPre `nids.cli verify` still gates every start
#   5. optional: Docker + deploy/observability (OpenSearch, Dashboards,
#      Fluent Bit) bound to 127.0.0.1 only, and the dashboard build
#
# The product itself (nids/, models/, config/, requirements.txt) is never
# modified; only generated files outside the repo are written.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
IFACE=""
WITH_ENGINE=1
WITH_OBS=1

while (($#)); do
    case $1 in
        --iface) IFACE=$2; shift ;;
        --no-engine) WITH_ENGINE=0 ;;
        --no-observability) WITH_OBS=0 ;;
        -h|--help) sed -n 2,22p "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
command -v apt-get >/dev/null || die "only Ubuntu/Debian (apt) is supported"

if [[ -z $IFACE ]]; then
    IFACE=$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
fi
[[ -n $IFACE ]] || die "no default-route interface found; pass --iface IF"
echo "repo: $REPO   capture interface: $IFACE"

# ---- 1. system packages ------------------------------------------------
say "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q suricata libpcap0.8 curl git ca-certificates python3

# ---- 2. Python 3.14 venv with exact pins -------------------------------
say "Installing uv + Python 3.14 environment"
if ! command -v uv >/dev/null; then
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
fi
export UV_PYTHON_INSTALL_DIR=/opt/uv-python   # root-owned, survives $HOME
uv venv --allow-existing --python 3.14 "$REPO/.venv"
uv pip install --python "$REPO/.venv/bin/python" -r "$REPO/requirements.txt"
PY="$REPO/.venv/bin/python"

say "Integrity check (nids.cli verify)"
(cd "$REPO" && PYTHONPATH="$REPO" "$PY" -m nids.cli verify) \
    || die "nids.cli verify failed — see output above"

# ---- 3. Suricata teacher -----------------------------------------------
say "Configuring Suricata on $IFACE"
SURI=/etc/suricata/suricata.yaml
[[ -f $SURI.orig ]] || cp "$SURI" "$SURI.orig"
# first af-packet interface entry -> capture interface
sed -i "0,/^  - interface: .*/s//  - interface: $IFACE/" "$SURI"
if [[ -f /etc/default/suricata ]]; then
    sed -i "s/^IFACE=.*/IFACE=$IFACE/" /etc/default/suricata
fi
suricata-update -q || echo "WARN: suricata-update failed; Suricata runs with bundled rules"
systemctl enable suricata
systemctl restart suricata

# ---- 4. NIDS system units ----------------------------------------------
say "Installing systemd units"
gen_unit() {   # laptop user unit -> system unit with this repo's paths
    sed -e "s#/home/ahmed/Documents/myProject/product/v1.9#$REPO#g" \
        -e "s#/home/ahmed/anaconda3/bin/python3#$PY#g" \
        -e "s#WantedBy=default.target#WantedBy=multi-user.target#" \
        -e "s#^After=network-online.target#After=network-online.target suricata.service#" \
        -e "s#systemctl --user #systemctl #" \
        "$REPO/service/$1" > "/etc/systemd/system/$1"
}
mkdir -p "$REPO/out/live_runs/service"
gen_unit nids.service
units=(nids.service)
if ((WITH_ENGINE)); then
    gen_unit engine.service; units+=(engine.service)
    # engine-follow: re-points the engine at each new run (latest.json)
    gen_unit engine-follow.service; gen_unit engine-follow.path
fi
systemctl daemon-reload
systemctl enable "${units[@]}"
systemctl restart "${units[@]}"
if ((WITH_ENGINE)); then systemctl enable --now engine-follow.path; fi

# ---- 5. OpenSearch + Dashboards + Fluent Bit ---------------------------
if ((WITH_OBS)); then
    say "Installing Docker + observability stack"
    command -v docker >/dev/null || curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker
    echo "vm.max_map_count=262144" > /etc/sysctl.d/99-opensearch.conf
    sysctl -q -p /etc/sysctl.d/99-opensearch.conf
    OBS="$REPO/deploy/observability"
    [[ -f $OBS/.env ]] || echo "NIDS_OUT_DIR=$REPO/out" > "$OBS/.env"
    mem_kb=$(awk '/MemTotal/{print $2}' /proc/meminfo)
    if ((mem_kb < 3500000)); then
        echo "WARN: < 4 GB RAM — shrinking OpenSearch heap to 512m"
        # override file (gitignored) so `git pull` never conflicts
        cat > "$OBS/docker-compose.override.yml" <<'YML'
services:
  opensearch:
    environment:
      - OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m
YML
    fi
    (cd "$OBS" && docker compose up -d)

    say "Waiting for Dashboards on 127.0.0.1:5601"
    for _ in $(seq 1 90); do
        curl -fsS http://127.0.0.1:5601/api/status >/dev/null 2>&1 && break
        sleep 2
    done
    python3 "$OBS/build_dashboard.py" \
        || echo "WARN: dashboard build failed — re-run later: python3 $OBS/build_dashboard.py"
fi

# ---- summary -----------------------------------------------------------
say "Done"
systemctl --no-pager --lines=0 status suricata "${units[@]}" || true
cat <<EOF

  NIDS logs      : journalctl -u nids -f
  Evidence       : $REPO/out/live_runs/service/
  Update         : cd $REPO && git pull && sudo deploy/install.sh
EOF
if ((WITH_OBS)); then cat <<EOF
  Dashboard      : from your laptop run
                     ssh -L 5601:127.0.0.1:5601 root@<VPS_IP>
                   then open http://localhost:5601
                   (ports 9200/5601 are loopback-only: security plugin is OFF —
                    never publish them to the internet)
EOF
fi
