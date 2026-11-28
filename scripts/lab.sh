#!/usr/bin/env bash
# Easy start/stop/status/logs helper for the Pop!_OS Wazuh + Fibratus test lab.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/deploy/docker/docker-compose.yml"
ENV_FILE="${REPO_ROOT}/deploy/docker/.env"

if [ ! -f "${ENV_FILE}" ]; then
  cp "${REPO_ROOT}/deploy/docker/.env.example" "${ENV_FILE}"
fi

compose() {
  docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" "$@"
}

usage() {
  cat <<EOF
Usage: $0 <command>

Commands:
  up          Start Wazuh Manager, Indexer, Dashboard, and Linux Agent in background
  down        Stop and remove containers (preserves persistent volumes)
  stop        Pause/stop running containers without removing them
  restart     Restart all lab services
  status      Show container status and host connection endpoints
  logs [svc]  Tail logs (optionally for a specific service, e.g. wazuh.manager)
  logtest     Launch interactive wazuh-logtest inside wazuh-lab-manager
  reset       Stop containers AND remove volumes (clean slate)
EOF
}

case "${1:-}" in
  up)
    echo "[lab] Starting Wazuh + Fibratus test lab..."
    compose up -d --build
    echo "[lab] Lab started."
    echo "  Dashboard:      http://localhost:5601"
    echo "  Wazuh Manager:  1514/tcp (events), 1515/tcp (enrollment), 55000/tcp (API)"
    ;;
  down)
    compose down
    ;;
  stop)
    compose stop
    ;;
  restart)
    compose restart
    ;;
  status)
    compose ps
    echo ""
    echo "Host IP(s) for external Windows agent:"
    hostname -I || true
    ;;
  logs)
    shift
    compose logs -f "${@}"
    ;;
  logtest)
    docker exec -it wazuh-lab-manager /var/ossec/bin/wazuh-logtest
    ;;
  reset)
    read -r -p "This deletes all lab volumes (alerts, keys, indexer data). Continue? [y/N] " ans
    if [[ "${ans}" =~ ^[Yy]$ ]]; then
      compose down -v
    else
      echo "Aborted."
    fi
    ;;
  *)
    usage
    exit 1
    ;;
esac
