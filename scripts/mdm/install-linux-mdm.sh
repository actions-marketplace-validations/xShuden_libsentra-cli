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
LIBSENTRA_CLI_REF="${LIBSENTRA_CLI_REF:-v0.4.0}"
export LIBSENTRA_INSTALL_DIR

# SAST #3: download install.sh from a pinned release tag (never floating main) and optionally verify SHA-256.
TMP_INSTALL="$(mktemp /tmp/libsentra-install.XXXXXX.sh)"
trap 'rm -f "$TMP_INSTALL"' EXIT
chmod 700 "$TMP_INSTALL"
curl -fsSL "https://raw.githubusercontent.com/xShuden/libsentra-cli/${LIBSENTRA_CLI_REF}/scripts/install.sh" -o "$TMP_INSTALL"
if [ -n "${LIBSENTRA_INSTALL_SH_SHA256:-}" ]; then
  printf '%s  %s\n' "$LIBSENTRA_INSTALL_SH_SHA256" "$TMP_INSTALL" | sha256sum -c -
fi
sh "$TMP_INSTALL"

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
