#!/usr/bin/env sh
set -eu

if [ "$#" -eq 0 ]; then
  exit 0
fi

if ! command -v libsentra >/dev/null 2>&1; then
  cat >&2 <<'EOF'
error: libsentra CLI is not installed on PATH.
Install with Homebrew:
  brew install xShuden/tap/libsentra
Or with the SHA256-verified install script:
  curl -fsSL https://raw.githubusercontent.com/xShuden/libsentra-cli/main/scripts/install.sh | sh
EOF
  exit 1
fi

fail=0
for f in "$@"; do
  [ -f "$f" ] || continue
  rc=0
  libsentra scan --fail-on malicious "$f" || rc=$?
  if [ "$rc" -ne 0 ]; then
    fail=$rc
  fi
done
exit "$fail"
