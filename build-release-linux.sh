#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
  echo "[ERROR] cargo not found. Run ./setup-linux.sh first to install prerequisites." >&2
  exit 1
fi

rm -f dist/helmx
if [[ -f dist/HelmX ]]; then
  echo "Removing previous dist/HelmX..."
  rm -f dist/HelmX
fi

echo "============================================="
echo "Building HelmX for Linux (release)"
echo "============================================="
cargo build --release

mkdir -p dist/core
cp -f target/release/HelmX dist/HelmX
chmod +x dist/HelmX

if [[ -f core/sing-box ]]; then
  cp -f core/sing-box dist/core/sing-box
  chmod +x dist/core/sing-box
else
  echo "[WARNING] core/sing-box not found. Run ./setup-linux.sh to download it."
fi

echo
echo "[OK] Linux release output is ready:"
ls -lh dist/HelmX
if [[ -f dist/core/sing-box ]]; then
  ls -lh dist/core/sing-box
fi
echo "Run with: sudo ./dist/HelmX"
