#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/flipple-lan-relay"
APP_USER="flipple"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if ! id "${APP_USER}" >/dev/null 2>&1; then
  sudo useradd --system --home "${APP_DIR}" --shell /usr/sbin/nologin "${APP_USER}"
fi

sudo mkdir -p "${APP_DIR}"
sudo cp "${SCRIPT_DIR}/server.js" "${SCRIPT_DIR}/package.json" "${SCRIPT_DIR}/package-lock.json" "${APP_DIR}/"
sudo chown -R "${APP_USER}:${APP_USER}" "${APP_DIR}"

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)"
if [ "${NODE_MAJOR}" -lt 18 ]; then
  sudo apt-get update
  sudo apt-get install -y ca-certificates curl gnupg
  curl -fsSL https://deb.nodesource.com/setup_20.x | sudo bash -
  sudo apt-get install -y nodejs
fi

cd "${APP_DIR}"
sudo -u "${APP_USER}" npm ci --omit=dev

sudo cp "${SCRIPT_DIR}/flipple-lan-relay.service" /etc/systemd/system/flipple-lan-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now flipple-lan-relay
sudo systemctl status flipple-lan-relay --no-pager
