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
  sb_arg=(--sing-box dist/core/sing-box)
else
  echo "[WARNING] core/sing-box not found. Run ./setup-linux.sh to download it."
  sb_arg=()
fi

version="$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
case "$(uname -m)" in
  x86_64|amd64)
    arch_label="linux-x64"
    deb_arch="amd64"
    ;;
  aarch64|arm64)
    arch_label="linux-arm64"
    deb_arch="arm64"
    ;;
  *)
    arch_label="linux-$(uname -m)"
    deb_arch="$(dpkg --print-architecture 2>/dev/null || uname -m)"
    ;;
esac

if command -v dpkg-deb >/dev/null 2>&1; then
  bash packaging/build-linux-deb.sh \
    --arch-label "${arch_label}" \
    --deb-arch "${deb_arch}" \
    --version "${version}" \
    --tag "v${version}" \
    --binary dist/HelmX \
    --out-dir dist \
    ${sb_arg[@]+"${sb_arg[@]}"}
fi

echo
echo "[OK] Linux release output is ready:"
ls -lh dist/HelmX
if [[ -f "dist/HelmX-v${version}-${arch_label}.deb" ]]; then
  ls -lh "dist/HelmX-v${version}-${arch_label}.deb"
fi
if [[ -f dist/core/sing-box ]]; then
  ls -lh dist/core/sing-box
fi
if [[ -f "dist/HelmX-v${version}-${arch_label}.deb" ]]; then
  echo "Install with: sudo apt install ./dist/HelmX-v${version}-${arch_label}.deb"
fi
echo "For portable usage: sudo ./dist/HelmX"
