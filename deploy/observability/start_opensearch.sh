#!/usr/bin/env bash
# start_opensearch.sh — start the nids-observability stack
# (OpenSearch + Dashboards + Fluent Bit shipper). Lab-only, see NOT_PRODUCT.md.
# Ports 9200/5601 stay bound to loopback (enforced in docker-compose.yml).
set -euo pipefail

cd "$(dirname "$0")"

# One-time host requirement: OpenSearch needs vm.max_map_count >= 262144
current=$(cat /proc/sys/vm/max_map_count)
if (( current < 262144 )); then
    echo "vm.max_map_count is ${current} (needs >= 262144). Fixing with sudo..."
    sudo sysctl -w vm.max_map_count=262144
    echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-opensearch.conf >/dev/null
fi

echo "Starting nids-observability stack..."
docker compose up -d

echo "Waiting for OpenSearch to become healthy..."
for _ in $(seq 1 60); do
    if curl -fsS http://127.0.0.1:9200 >/dev/null 2>&1; then
        echo
        echo "OpenSearch is up : http://127.0.0.1:9200"
        echo "Dashboards       : http://127.0.0.1:5601"
        echo
        docker compose ps
        exit 0
    fi
    sleep 2
done

echo "ERROR: OpenSearch did not become healthy in 120s. Last logs:" >&2
docker compose logs --tail 50 opensearch >&2
exit 1
