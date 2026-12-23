#!/usr/bin/env bash
# Installs everything AgentBox needs. Never asks questions; needs internet only here.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Run a command as root without ever prompting: directly if we are root,
# otherwise through `sudo -n` (fails instead of asking for a password).
as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo -n "$@"; fi
}
can_be_root() {
  [ "$(id -u)" -eq 0 ] || { command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; }
}

# 1. Python 3 and PyYAML: install only what is missing.
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import yaml' 2>/dev/null; then
  if command -v apt-get >/dev/null 2>&1 && can_be_root; then
    echo "setup: installing python3 and python3-yaml"
    export DEBIAN_FRONTEND=noninteractive
    as_root apt-get update -q
    as_root apt-get install -y -q python3 python3-yaml
  fi
  python3 -c 'import yaml' 2>/dev/null || {
    echo "setup: python3 and PyYAML are needed and could not be installed" >&2
    echo "setup: run setup.sh with sudo available, or: sudo apt-get install python3 python3-yaml" >&2
    exit 1
  }
fi

# 2. Docker must already be there (the VM provides it).
command -v docker >/dev/null 2>&1 || { echo "setup: docker is not installed" >&2; exit 1; }

# 3. Build the sandbox image now, so no network is needed at run time.
if docker info >/dev/null 2>&1; then
  docker build -q -t agentbox-sandbox:1 "$ROOT/sandbox"
elif can_be_root; then
  as_root docker build -q -t agentbox-sandbox:1 "$ROOT/sandbox"
else
  echo "setup: cannot reach the docker daemon (is it running, and are you in the docker group?)" >&2
  exit 1
fi

echo "setup: done"
