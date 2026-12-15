#!/usr/bin/env sh
set -eu

REPO="xShuden/libsentra-cli"
INSTALL_DIR="${LIBSENTRA_INSTALL_DIR:-/usr/local/bin}"
VERSION="${LIBSENTRA_VERSION:-latest}"
REQUIRE_SIG="${LIBSENTRA_REQUIRE_SIGNATURE:-1}"
COSIGN_IDENTITY_RE='^https://github\.com/xShuden/libsentra-cli/\.github/workflows/release\.yml@refs/tags/v'
COSIGN_ISSUER='https://token.actions.githubusercontent.com'

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "${OS}" in
  linux|darwin) ;;
  *)
    echo "error: unsupported OS '${OS}' (download Windows archives from GitHub Releases)" >&2
    exit 1
    ;;
esac

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture '${ARCH}'" >&2
    exit 1
    ;;
esac

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  TAG="${VERSION#v}"
  BASE_URL="https://github.com/${REPO}/releases/download/v${TAG}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

ARCHIVE="libsentra_${OS}_${ARCH}.tar.gz"
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

SIG_BUNDLE="${TMP_DIR}/checksums.txt.sigstore.json"
if curl -fsSL "${BASE_URL}/checksums.txt.sigstore.json" -o "${SIG_BUNDLE}" 2>/dev/null; then
  if command -v cosign >/dev/null 2>&1; then
    cosign verify-blob \
      --bundle "${SIG_BUNDLE}" \
      --certificate-identity-regexp "${COSIGN_IDENTITY_RE}" \
      --certificate-oidc-issuer "${COSIGN_ISSUER}" \
      "${TMP_DIR}/checksums.txt" >/dev/null
  elif [ "${REQUIRE_SIG}" = "1" ]; then
    echo "error: Cosign signature verification is enabled by default; install cosign or set LIBSENTRA_REQUIRE_SIGNATURE=0 to skip" >&2
    exit 1
  fi
elif [ "${REQUIRE_SIG}" = "1" ]; then
  echo "error: Cosign signature bundle missing for ${VERSION} (checksums.txt.sigstore.json); set LIBSENTRA_REQUIRE_SIGNATURE=0 to override" >&2
  exit 1
fi

EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
if [ -z "${EXPECTED}" ]; then
  echo "error: checksum missing for ${ARCHIVE}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "error: sha256sum or shasum is required" >&2
  exit 1
fi

if [ "${EXPECTED}" != "${ACTUAL}" ]; then
  echo "error: SHA256 verification failed for ${ARCHIVE}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}" libsentra
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/libsentra" "${INSTALL_DIR}/libsentra"
echo "Installed libsentra to ${INSTALL_DIR}/libsentra"
