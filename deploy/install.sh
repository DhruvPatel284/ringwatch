#!/usr/bin/env bash
set -euo pipefail

ACTION="install"
RUN_DOCTOR=1
PURGE=0
BIN_SRC="./bin/ringwatch"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    install|uninstall)
      ACTION="$1"
      shift
      ;;
    --bin)
      BIN_SRC="$2"
      shift 2
      ;;
    --no-doctor)
      RUN_DOCTOR=0
      shift
      ;;
    --purge)
      PURGE=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [install|uninstall] [--bin <path>] [--no-doctor] [--purge]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: this script must be run as root (use sudo)" >&2
  exit 1
fi

install_ringwatch() {
  if [[ ! -f "${BIN_SRC}" ]]; then
    echo "error: binary not found at ${BIN_SRC} (run 'make build' first or pass --bin)" >&2
    exit 1
  fi

  install -d -m 0755 /usr/local/bin
  install -m 0755 "${BIN_SRC}" /usr/local/bin/ringwatch

  install -d -m 0755 /etc/ringwatch /etc/ringwatch/rules
  if [[ ! -f /etc/ringwatch/config.yaml ]]; then
    install -m 0644 "${SCRIPT_DIR}/config.example.yaml" /etc/ringwatch/config.yaml
    echo "Installed starter config to /etc/ringwatch/config.yaml"
  fi
  if [[ ! -f /etc/ringwatch/rules/default.yaml ]]; then
    install -m 0644 "${REPO_ROOT}/rules/default.yaml" /etc/ringwatch/rules/default.yaml
    echo "Installed default rules to /etc/ringwatch/rules/default.yaml"
  fi

  install -d -m 0755 /etc/systemd/system
  install -m 0644 "${SCRIPT_DIR}/systemd/ringwatch.service" /etc/systemd/system/ringwatch.service

  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    echo "Reloaded systemd units (enable with: systemctl enable --now ringwatch)"
  fi

  /usr/local/bin/ringwatch validate --config /etc/ringwatch/config.yaml

  if [[ "${RUN_DOCTOR}" -eq 1 ]]; then
    /usr/local/bin/ringwatch doctor || true
  fi
}

uninstall_ringwatch() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now ringwatch.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/ringwatch.service
    systemctl daemon-reload || true
  else
    rm -f /etc/systemd/system/ringwatch.service
  fi

  rm -f /usr/local/bin/ringwatch
  if [[ "${PURGE}" -eq 1 ]]; then
    rm -rf /etc/ringwatch
    echo "Removed /usr/local/bin/ringwatch, systemd unit, and /etc/ringwatch"
  else
    echo "Removed /usr/local/bin/ringwatch and systemd unit (preserved /etc/ringwatch)"
  fi
}

case "${ACTION}" in
  install) install_ringwatch ;;
  uninstall) uninstall_ringwatch ;;
esac
