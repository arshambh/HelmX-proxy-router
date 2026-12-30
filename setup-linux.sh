#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
SING_BOX_VER="1.14.11"

echo "============================================="
echo "HelmX Linux Prerequisites Setup"
echo "============================================="
echo

echo "[1/3] Installing system libraries (apt)..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    tar \
    pkg-config \
    libssl-dev \
    libgtk-3-dev \
    libayatana-appindicator3-dev \
    libglib2.0-dev \
    libxkbcommon-dev \
    libwayland-dev \
    libxcb-render0-dev \
    libxcb-shape0-dev \
    libxcb-xfixes0-dev \
    libx11-dev \
    libfontconfig1-dev
else
  echo "[WARNING] apt-get not found. Install equivalent dev packages for gcc, pkg-config, openssl, gtk3, glib2, libxkbcommon, wayland, xcb, x11, and fontconfig using your distro's package manager."
fi

echo
echo "[2/3] Checking Rust toolchain (cargo)..."
if ! command -v cargo >/dev/null 2>&1; then
  echo "Installing Rust via rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # shellcheck disable=SC1091
  source "${HOME}/.cargo/env"
fi
cargo --version

echo
echo "[3/3] Checking sing-box core (v${SING_BOX_VER})..."
if [[ -f core/sing-box ]]; then
  echo "Found core/sing-box"
  ./core/sing-box version
else
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) sb_arch="amd64" ;;
    aarch64|arm64) sb_arch="arm64" ;;
    *)
      echo "[ERROR] Unsupported architecture: ${arch}" >&2
      exit 1
      ;;
  esac
  mkdir -p core core/tmp
  sb_url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VER}/sing-box-${SING_BOX_VER}-linux-${sb_arch}.tar.gz"
  echo "Downloading ${sb_url}..."
  curl -fsSL -o core/sing-box.tar.gz "${sb_url}"
  tar -xzf core/sing-box.tar.gz -C core/tmp
  sb_bin="$(find core/tmp -type f -name 'sing-box' | head -n 1)"
  cp -f "${sb_bin}" core/sing-box
  chmod +x core/sing-box
  rm -rf core/tmp core/sing-box.tar.gz
  echo "[OK] Installed core/sing-box"
fi

echo
echo "[DONE] Setup finished. You can now run ./build-release-linux.sh"
