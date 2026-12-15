#!/bin/sh
# Non-interactive Linux MDM / Ansible / Intune deployment script.
# Usage:
#   LIBSENTRA_API_KEY="ls_live_..." LIBSENTRA_GUARD_WEBHOOK_URL="https://siem.internal/libsentra" sh install-linux-mdm.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run as root" >&2
  exit 1
fi

if [ -z "${LIBSENTRA_API_KEY:-}" ]; then
  echo "error: LIBSENTRA_API_KEY environment variable is required" >&2
  exit 1
fi

INSTALL_DIR="/usr/local/bin"
LIBSENTRA_INSTALL_DIR="$INSTALL_DIR"
export LIBSENTRA_INSTALL_DIR

curl -fsSL https://raw.githubusercontent.com/xShuden/libsentra-cli/main/scripts/install.sh | sh

mkdir -p /etc/libsentra
{
  printf 'LIBSENTRA_API_KEY=%s\n' "$LIBSENTRA_API_KEY"
  printf 'LIBSENTRA_API_URL=%s\n' "${LIBSENTRA_API_URL:-https://libsentra.com}"
  printf 'LIBSENTRA_GUARD_MDM_LOCK=1\n'
  if [ -n "${LIBSENTRA_GUARD_WEBHOOK_URL:-}" ]; then
    printf 'LIBSENTRA_GUARD_WEBHOOK_URL=%s\n' "$LIBSENTRA_GUARD_WEBHOOK_URL"
  fi
} > /etc/libsentra/guard.env
chmod 644 /etc/libsentra/guard.env

{
  printf '# Managed by LibSentra Linux MDM installer\n'
  printf 'if [ -f /etc/libsentra/guard.env ]; then set -a; . /etc/libsentra/guard.env; set +a; fi\n'
  "$INSTALL_DIR/libsentra" guard init bash --system
} > /etc/profile.d/libsentra-guard.sh
chmod 644 /etc/profile.d/libsentra-guard.sh

LIBSENTRA_API_KEY="$LIBSENTRA_API_KEY" LIBSENTRA_GUARD_MDM_LOCK=1 "$INSTALL_DIR/libsentra" guard doctor
echo "LibSentra MDM Linux installation complete."
