#!/usr/bin/env sh
# RebootCheck installer — strictly read-only single static Linux binary
# Inspect before running: https://github.com/canireboot/rebootcheck
set -eu

REPO="${REBOOTCHECK_REPO:-canireboot/rebootcheck}"
VERSION="${REBOOTCHECK_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

if [ "$OS" != "linux" ]; then
  echo "Error: rebootcheck targets Linux hosts (detected: $OS)." >&2
  exit 1
fi

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Error: unsupported architecture '$ARCH'. Build from source with: go install github.com/canireboot/rebootcheck/cmd/rebootcheck@latest" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BIN_NAME="rebootcheck-linux-${ARCH}"
echo "Downloading ${BIN_NAME} from ${BASE_URL}..."
curl -fsSL "${BASE_URL}/${BIN_NAME}" -o "${TMP_DIR}/rebootcheck"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

echo "Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${BIN_NAME}$" "${TMP_DIR}/SHA256SUMS" | awk '{print $1}')"
ACTUAL="$(sha256sum "${TMP_DIR}/rebootcheck" | awk '{print $1}')"
if [ -z "$EXPECTED" ] || [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Error: SHA-256 checksum mismatch!" >&2
  exit 1
fi

chmod +x "${TMP_DIR}/rebootcheck"
if [ -w "$INSTALL_DIR" ]; then
  mv "${TMP_DIR}/rebootcheck" "${INSTALL_DIR}/rebootcheck"
else
  sudo mv "${TMP_DIR}/rebootcheck" "${INSTALL_DIR}/rebootcheck"
fi

echo "Installed rebootcheck to ${INSTALL_DIR}/rebootcheck"
"${INSTALL_DIR}/rebootcheck" version
echo "Next: run 'sudo rebootcheck' to assess reboot risk."
