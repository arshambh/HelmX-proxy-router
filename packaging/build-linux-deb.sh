#!/usr/bin/env bash
set -euo pipefail

# Packages a Linux installable .deb package for HelmX.
# Usage:
#   packaging/build-linux-deb.sh \
#     --arch-label linux-x64 \
#     --deb-arch amd64 \
#     --version 0.2.0 \
#     --tag v0.2.0 \
#     --binary target/x86_64-unknown-linux-gnu/release/HelmX \
#     --out-dir release-out/artifacts \
#     [--sing-box path/to/sing-box]

APP_NAME="HelmX"
PKG_NAME="helmx"
ARCH_LABEL=""
DEB_ARCH=""
VERSION=""
TAG=""
BUILT_BIN=""
OUT_DIR=""
SING_BOX_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch-label) ARCH_LABEL="$2"; shift 2 ;;
    --deb-arch) DEB_ARCH="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --binary) BUILT_BIN="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --sing-box) SING_BOX_BIN="$2"; shift 2 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${ARCH_LABEL}" || -z "${DEB_ARCH}" || -z "${VERSION}" || -z "${TAG}" || -z "${BUILT_BIN}" || -z "${OUT_DIR}" ]]; then
  echo "Missing required arguments." >&2
  exit 1
fi

if [[ ! -f "${BUILT_BIN}" ]]; then
  echo "Built binary not found: ${BUILT_BIN}" >&2
  exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "[ERROR] dpkg-deb not found. Cannot build .deb package on this system." >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ICON_PNG="${REPO_ROOT}/assets/helmx.png"
if [[ ! -f "${ICON_PNG}" ]]; then
  echo "Icon PNG not found: ${ICON_PNG}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/helmx-deb.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE="${WORK_DIR}/pkg"
mkdir -p \
  "${STAGE}/DEBIAN" \
  "${STAGE}/opt/${PKG_NAME}" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/pixmaps" \
  "${STAGE}/usr/share/polkit-1/actions" \
  "${OUT_DIR}"

# Install main binary
install -m 0755 "${BUILT_BIN}" "${STAGE}/opt/${PKG_NAME}/${APP_NAME}"

# Bundle sing-box core if provided
if [[ -n "${SING_BOX_BIN}" && -f "${SING_BOX_BIN}" ]]; then
  mkdir -p "${STAGE}/opt/${PKG_NAME}/core"
  install -m 0755 "${SING_BOX_BIN}" "${STAGE}/opt/${PKG_NAME}/core/sing-box"
fi

if [[ -f "${REPO_ROOT}/README.md" ]]; then
  install -m 0644 "${REPO_ROOT}/README.md" "${STAGE}/opt/${PKG_NAME}/README.md"
fi

# Launcher script in /usr/bin/helmx
cat > "${STAGE}/usr/bin/${PKG_NAME}" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -euo pipefail

BIN="/opt/helmx/HelmX"
DATA_DIR="${HELMX_DATA_DIR:-${XDG_DATA_HOME:-${HOME:-/tmp}/.local/share}/helmx}"

if [[ "$(id -u)" -eq 0 ]]; then
  exec env "HELMX_DATA_DIR=${DATA_DIR}" "${BIN}" "$@"
fi

if command -v pkexec >/dev/null 2>&1 && [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
  env_args=("HELMX_DATA_DIR=${DATA_DIR}")
  if [[ -n "${DISPLAY:-}" ]]; then env_args+=("DISPLAY=${DISPLAY}"); fi
  if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then env_args+=("WAYLAND_DISPLAY=${WAYLAND_DISPLAY}"); fi
  if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then env_args+=("XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR}"); fi
  if [[ -n "${XAUTHORITY:-}" ]]; then env_args+=("XAUTHORITY=${XAUTHORITY}"); fi
  if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then env_args+=("DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS}"); fi
  exec pkexec env "${env_args[@]}" "${BIN}" "$@"
fi

exec env "HELMX_DATA_DIR=${DATA_DIR}" "${BIN}" "$@"
LAUNCHER_EOF
chmod 0755 "${STAGE}/usr/bin/${PKG_NAME}"

# Icon
install -m 0644 "${ICON_PNG}" "${STAGE}/usr/share/pixmaps/${PKG_NAME}.png"

# Desktop entry (displays "HelmX" in app menus)
cat > "${STAGE}/usr/share/applications/${PKG_NAME}.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=${APP_NAME}
GenericName=Proxy Router
Comment=Rule-based proxy router powered by sing-box TUN
Exec=/usr/bin/${PKG_NAME}
Icon=${PKG_NAME}
Terminal=false
Categories=Network;Utility;
StartupWMClass=${APP_NAME}
EOF
chmod 0644 "${STAGE}/usr/share/applications/${PKG_NAME}.desktop"

# Polkit action allowing GUI elevation via pkexec
cat > "${STAGE}/usr/share/polkit-1/actions/com.arshambh.helmx.policy" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>${APP_NAME}</vendor>
  <vendor_url>https://github.com/arshambh/helmx-proxy-router</vendor_url>
  <action id="com.arshambh.helmx.run">
    <description>Run ${APP_NAME}</description>
    <message>Authentication is required to run ${APP_NAME} and create the TUN network interface.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/opt/${PKG_NAME}/${APP_NAME}</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
EOF
chmod 0644 "${STAGE}/usr/share/polkit-1/actions/com.arshambh.helmx.policy"

# Compute Installed-Size in KiB
INSTALLED_SIZE="$(du -sk "${STAGE}" | cut -f1)"

# DEBIAN/control
cat > "${STAGE}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: arshambh <https://github.com/arshambh/helmx-proxy-router>
Homepage: https://github.com/arshambh/helmx-proxy-router
Depends: libc6, libgcc-s1, libssl3t64 | libssl3 | libssl1.1, libgtk-3-0t64 | libgtk-3-0, libglib2.0-0t64 | libglib2.0-0, libxkbcommon0, libx11-6, libfontconfig1
Recommends: policykit-1 | pkexec
Description: ${APP_NAME} rule-based proxy router powered by sing-box TUN
 Lightweight desktop application that routes selected processes, IPs/CIDRs,
 domains, ports, and protocols through an upstream SOCKS5 or HTTP proxy.
EOF

# DEBIAN/postinst
cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

# DEBIAN/postrm
cat > "${STAGE}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/postrm"

DEB_PATH="${OUT_DIR}/${APP_NAME}-${TAG}-${ARCH_LABEL}.deb"
rm -f "${DEB_PATH}"
dpkg-deb --build --root-owner-group "${STAGE}" "${DEB_PATH}"
ls -lh "${DEB_PATH}"
