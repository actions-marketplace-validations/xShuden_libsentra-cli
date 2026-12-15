#!/bin/sh
# Non-interactive macOS MDM deployment script (Jamf Pro, Kandji, Mosyle, Intune).
# Usage:
#   LIBSENTRA_API_KEY="ls_live_..." LIBSENTRA_GUARD_WEBHOOK_URL="https://siem.internal/libsentra" sh install-macos-mdm.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run as root from your MDM deployment policy" >&2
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
chmod 755 /etc/libsentra

UMASK_OLD="$(umask)"
umask 077
{
  printf 'LIBSENTRA_API_KEY=%s\n' "$LIBSENTRA_API_KEY"
  printf 'LIBSENTRA_API_URL=%s\n' "${LIBSENTRA_API_URL:-https://libsentra.com}"
  printf 'LIBSENTRA_GUARD_MDM_LOCK=1\n'
  if [ -n "${LIBSENTRA_GUARD_WEBHOOK_URL:-}" ]; then
    printf 'LIBSENTRA_GUARD_WEBHOOK_URL=%s\n' "$LIBSENTRA_GUARD_WEBHOOK_URL"
  fi
} > /etc/libsentra/guard.env
# Readable by local developers executing shell wrappers; managed/protected under root ownership.
chmod 644 /etc/libsentra/guard.env
umask "$UMASK_OLD"

HOOK_SNIPPET='/etc/libsentra/guard-init.sh'
{
  printf '# Managed by LibSentra MDM installer — do not edit manually\n'
  printf 'if [ -f /etc/libsentra/guard.env ]; then set -a; . /etc/libsentra/guard.env; set +a; fi\n'
  "$INSTALL_DIR/libsentra" guard init zsh --system
} > "$HOOK_SNIPPET"
chmod 644 "$HOOK_SNIPPET"

for rc in /etc/zshrc /etc/bashrc; do
  if [ ! -f "$rc" ]; then
    touch "$rc"
  fi
  if ! grep -q '/etc/libsentra/guard-init.sh' "$rc" 2>/dev/null; then
    printf '\n# LibSentra Enterprise Workstation Guard\n[ -r /etc/libsentra/guard-init.sh ] && . /etc/libsentra/guard-init.sh\n' >> "$rc"
  fi
done

LIBSENTRA_API_KEY="$LIBSENTRA_API_KEY" LIBSENTRA_GUARD_MDM_LOCK=1 "$INSTALL_DIR/libsentra" guard doctor
echo "LibSentra MDM macOS installation complete."
