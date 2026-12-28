#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
  echo "[ERROR] cargo not found. Run ./setup-macos.sh first to install prerequisites." >&2
  exit 1
fi

target="${1:-}"

rm -f dist/helmx
if [[ -f dist/HelmX ]]; then
  echo "Removing previous dist/HelmX..."
  rm -f dist/HelmX
fi

echo "============================================="
echo "Building HelmX for macOS (release)"
echo "============================================="
if [[ -n "${target}" ]]; then
  echo "Target: ${target}"
  rustup target add "${target}"
  cargo build --release --target "${target}"
  built_bin="target/${target}/release/HelmX"
else
  cargo build --release
  built_bin="target/release/HelmX"
fi

mkdir -p dist/core
cp -f "${built_bin}" dist/HelmX
chmod +x dist/HelmX

if [[ -f core/sing-box ]]; then
  cp -f core/sing-box dist/core/sing-box
  chmod +x dist/core/sing-box
  sb_arg=(--sing-box dist/core/sing-box)
else
  echo "[WARNING] core/sing-box not found. Run ./setup-macos.sh to download it."
  sb_arg=()
fi

version="$(grep -m1 '^version' Cargo.toml | sed -E 's/.*"([^"]+)".*/\1/')"
if [[ -n "${target}" ]]; then
  if [[ "${target}" == x86_64-* ]]; then
    arch_label="macos-x64"
  else
    arch_label="macos-arm64"
  fi
elif [[ "$(uname -m)" == "x86_64" ]]; then
  arch_label="macos-x64"
else
  arch_label="macos-arm64"
fi

bash packaging/build-macos-dmg.sh \
  --arch-label "${arch_label}" \
  --version "${version}" \
  --tag "v${version}" \
  --binary dist/HelmX \
  --out-dir dist \
  --app-only-dir dist \
  ${sb_arg[@]+"${sb_arg[@]}"}

echo
echo "[OK] macOS release output is ready:"
ls -lh dist/HelmX "dist/HelmX-v${version}-${arch_label}.dmg"
if [[ -f dist/core/sing-box ]]; then
  ls -lh dist/core/sing-box
fi
echo "Open dist/HelmX.app (or install from dist/HelmX-v${version}-${arch_label}.dmg)."
echo "For CLI usage: sudo ./dist/HelmX"
