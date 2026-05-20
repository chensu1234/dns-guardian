#!/usr/bin/env bash
set -e

REPO="dns-guardian/dns-guardian"
LATEST=$(curl -sSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')

# Detect OS and architecture
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH"
    exit 1
    ;;
esac

case "$OS" in
  Linux) OS="Linux" ;;
  Darwin) OS="macOS" ;;
  *)
    echo "Unsupported OS: $OS"
    exit 1
    ;;
esac

FILENAME="dns-guardian_${LATEST#v}_${OS}_${ARCH}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${LATEST}/${FILENAME}"

echo "Downloading dns-guardian ${LATEST} for ${OS}/${ARCH}..."
curl -sSL "$URL" -o "/tmp/${FILENAME}"

echo "Extracting..."
mkdir -p "/tmp/dns-guardian-install"
tar -xzf "/tmp/${FILENAME}" -C "/tmp/dns-guardian-install"

echo "Installing to /usr/local/bin..."
sudo mv "/tmp/dns-guardian-install/dns-guardian" /usr/local/bin/
sudo chmod +x /usr/local/bin/dns-guardian

echo "Done! Run 'dns-guardian version' to verify."