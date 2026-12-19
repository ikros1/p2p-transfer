#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export CGO_ENABLED=0
BUNDLE=dist/p2p-transfer
rm -rf "$BUNDLE"
mkdir -p "$BUNDLE/bin" "$BUNDLE/certs" "$BUNDLE/configs" "$BUNDLE/deploy"

echo "[1/4] building Linux manager"
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$BUNDLE/p2p-transfer" ./cmd/p2p-transfer

echo "[2/4] building Linux server"
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$BUNDLE/bin/p2p-server" ./cmd/server

echo "[3/4] building Ubuntu client"
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$BUNDLE/bin/p2p-ubuntu" ./cmd/ubuntu-client

echo "[4/4] building Windows GUI client"
if [ ! -f cmd/windows-client/rsrc_windows_amd64.syso ]; then
  go run github.com/akavel/rsrc@latest -manifest cmd/windows-client/app.manifest -o cmd/windows-client/rsrc_windows_amd64.syso
fi
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$BUNDLE/p2p-transfer.exe" ./cmd/windows-client

cp README.md "$BUNDLE/README.md"
cp certs/README.md "$BUNDLE/certs/README.md"
cp configs/README.md "$BUNDLE/configs/README.md"
for d in systemd fail2ban nginx; do
  cp -R "deploy/$d" "$BUNDLE/deploy/$d"
done

# Executable bits are mainly useful when this script runs on Linux/macOS or
# Git Bash. They cannot be stored on a plain Windows filesystem; the README
# therefore also tells Linux users to chmod after uploading.
if command -v chmod >/dev/null 2>&1; then
  chmod 755 "$BUNDLE/p2p-transfer" "$BUNDLE/bin/p2p-server" "$BUNDLE/bin/p2p-ubuntu" || true
fi

echo "bundle:"
find "$BUNDLE" -maxdepth 3 -type f | sort
