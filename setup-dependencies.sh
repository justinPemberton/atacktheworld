#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/venv"
FRONTEND_DIR="${SCRIPT_DIR}/attacktheworld-ui/frontend"
BACKEND_REQ="${SCRIPT_DIR}/attacktheworld-ui/backend/requirements.txt"
MAIN_REQ="${SCRIPT_DIR}/requirements.txt"

log() {
    printf '[*] %s\n' "$*"
}

warn() {
    printf '[!] %s\n' "$*" >&2
}

require_command() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        warn "Missing required command: ${cmd}"
        exit 1
    fi
}

require_command python3
require_command npm

if [[ ! -d "${VENV_DIR}" ]]; then
    log "Creating Python virtual environment"
    python3 -m venv "${VENV_DIR}"
fi

log "Upgrading pip tooling"
"${VENV_DIR}/bin/python" -m pip install --upgrade pip setuptools wheel

log "Installing SpiderFoot Python dependencies"
"${VENV_DIR}/bin/pip" install -r "${MAIN_REQ}"

log "Installing custom backend Python dependencies"
"${VENV_DIR}/bin/pip" install -r "${BACKEND_REQ}"

log "Installing custom frontend dependencies"
(
    cd "${FRONTEND_DIR}"
    npm install
)

cat <<EOF

Setup complete.

Next step:
  ./start

Notes:
  - This installs the supported Python and frontend dependencies for the local UI.
  - It does not install external OSINT binaries or Metasploit.
EOF
