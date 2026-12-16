#!/usr/bin/env bash
#
# install-wazuh-docker.sh — Wazuh 4.9 single-node deployment via Docker.
#
# Automates Path A of deploy/wazuh-server-install.md:
#   checks → host tuning → clone wazuh-docker → generate certs → compose up.
#
# Usage:
#   ./install-wazuh-docker.sh [install-dir]
# Default install-dir: ~/wazuh-docker-deploy
#
# Requirements: 64-bit Linux, Docker Engine + Compose plugin, git, ~60 GB
# free disk, 8 GB RAM recommended. Run as a user with sudo + docker rights.
# Nothing here touches an existing Wazuh install; it deploys into its own
# directory and can be removed by deleting that directory.

set -euo pipefail

WAZUH_VERSION="v4.9.2"
INSTALL_DIR="${1:-$HOME/wazuh-docker-deploy}"

echo "==> Checking prerequisites"
command -v docker >/dev/null 2>&1 || { echo "ERROR: docker not found. Install Docker Engine first."; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: 'docker compose' plugin not found."; exit 1; }
command -v git >/dev/null 2>&1 || { echo "ERROR: git not found."; exit 1; }

echo "==> Tuning host for the Wazuh indexer (vm.max_map_count=262144)"
if [ "$(sysctl -n vm.max_map_count)" -lt 262144 ]; then
  sudo sysctl -w vm.max_map_count=262144
  grep -q '^vm.max_map_count' /etc/sysctl.conf || echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf >/dev/null
fi

echo "==> Cloning wazuh-docker ${WAZUH_VERSION} into ${INSTALL_DIR}"
if [ -d "${INSTALL_DIR}/single-node" ]; then
  echo "    Directory already exists — skipping clone (delete it to start over)."
else
  git clone https://github.com/wazuh/wazuh-docker.git -b "${WAZUH_VERSION}" "${INSTALL_DIR}"
fi
cd "${INSTALL_DIR}/single-node"

echo "==> Generating indexer/dashboard certificates"
docker compose -f generate-indexer-certs.yml run --rm generator

echo "==> Starting the single-node stack (manager + indexer + dashboard)"
docker compose up -d

echo "==> Waiting 60s for services to initialise"
sleep 60
docker compose ps

cat <<'EOF'

Done. Next steps:
  1. Open the dashboard:  https://<this-host-ip>  (user: admin)
  2. Set your own admin password:
       docker compose exec wazuh.manager /var/ossec/bin/wazuh-passwords-tool -u admin -p 'YourNewPassword1!'
  3. Copy in the lab rules from the home-soc-lab repo and restart the manager:
       docker compose cp /path/to/home-soc-lab/rules/local_rules.xml   wazuh.manager:/var/ossec/etc/rules/local_rules.xml
       docker compose cp /path/to/home-soc-lab/rules/local_decoder.xml wazuh.manager:/var/ossec/etc/decoders/local_decoder.xml
       docker compose restart wazuh.manager
  4. Enrol your endpoints — see deploy/agent-enrollment.md
EOF
