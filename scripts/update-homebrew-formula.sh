#!/usr/bin/env sh
set -eu

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <tag-e.g.-v0.1.4> [output-formula-path]" >&2
  exit 2
fi

TAG="$1"
case "${TAG}" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "error: invalid release tag ${TAG} (expected vX.Y.Z)" >&2; exit 2 ;;
esac
VERSION="${TAG#v}"
case "${VERSION}" in
  *[!0-9.]*) echo "error: invalid numeric version ${VERSION}" >&2; exit 2 ;;
esac
OUT_PATH="${2:-}"
BASE_URL="https://github.com/xShuden/libsentra-cli/releases/download/v${VERSION}"
CHECKSUMS="$(curl -fsSL "${BASE_URL}/checksums.txt")"

sha_for() {
  printf '%s\n' "${CHECKSUMS}" | awk -v f="$1" '$2 == f { print $1; exit }'
}

SHA_DARWIN_ARM64="$(sha_for libsentra_darwin_arm64.tar.gz)"
SHA_DARWIN_AMD64="$(sha_for libsentra_darwin_amd64.tar.gz)"
SHA_LINUX_ARM64="$(sha_for libsentra_linux_arm64.tar.gz)"
SHA_LINUX_AMD64="$(sha_for libsentra_linux_amd64.tar.gz)"

for v in "${SHA_DARWIN_ARM64}" "${SHA_DARWIN_AMD64}" "${SHA_LINUX_ARM64}" "${SHA_LINUX_AMD64}"; do
  if [ -z "$v" ] || [ "${#v}" -ne 64 ]; then
    echo "error: invalid or missing 64-hex archive checksum in checksums.txt for v${VERSION}" >&2
    exit 1
  fi
  case "$v" in
    *[!0-9a-f]*) echo "error: non-hex characters in checksum: $v" >&2; exit 1 ;;
  esac
done

FORMULA="$(cat <<EOF
class Libsentra < Formula
  desc "Explainable supply-chain security CLI for open-source package ecosystems"
  homepage "https://libsentra.com"
  version "${VERSION}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "${BASE_URL}/libsentra_darwin_arm64.tar.gz"
      sha256 "${SHA_DARWIN_ARM64}"
    end
    on_intel do
      url "${BASE_URL}/libsentra_darwin_amd64.tar.gz"
      sha256 "${SHA_DARWIN_AMD64}"
    end
  end

  on_linux do
    on_arm do
      url "${BASE_URL}/libsentra_linux_arm64.tar.gz"
      sha256 "${SHA_LINUX_ARM64}"
    end
    on_intel do
      url "${BASE_URL}/libsentra_linux_amd64.tar.gz"
      sha256 "${SHA_LINUX_AMD64}"
    end
  end

  def install
    bin.install "libsentra"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/libsentra version")
  end
end
EOF
)"

if [ -n "${OUT_PATH}" ]; then
  mkdir -p "$(dirname "${OUT_PATH}")"
  printf '%s\n' "${FORMULA}" > "${OUT_PATH}"
else
  printf '%s\n' "${FORMULA}"
fi
