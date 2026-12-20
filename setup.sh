#!/usr/bin/env bash
# Installs everything AgentBox needs. Non-interactive; needs internet only here.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v apt-get >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  sudo -n apt-get update -y -q || true
  sudo -n apt-get install -y -q python3 python3-yaml || true
fi

python3 -c 'import yaml' || { echo "setup: PyYAML (python3-yaml) is missing" >&2; exit 1; }
command -v docker >/dev/null || { echo "setup: docker is not installed" >&2; exit 1; }

# Build the sandbox image now, so no network is needed at run time.
DOCKER=docker
if ! docker info >/dev/null 2>&1; then DOCKER="sudo -n docker"; fi
$DOCKER build -q -t agentbox-sandbox:1 "$ROOT/sandbox"

echo "setup: done"
