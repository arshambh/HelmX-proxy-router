#!/usr/bin/env bash
set -euo pipefail

# Packages a macOS HelmX.app bundle and compressed HelmX-<tag>-<arch>.dmg installer.
# Usage:
#   packaging/build-macos-dmg.sh \
#     --arch-label macos-arm64 \
#     --version 0.2.0 \
#     --tag v0.2.0 \
#     --binary target/aarch64-apple-darwin/release/HelmX \
#     --out-dir release-out/artifacts \
#     [--sing-box path/to/sing-box] \
#     [--app-only-dir dist]

APP_NAME="HelmX"
BUNDLE_ID="com.arshambh.helmx"
ARCH_LABEL=""
VERSION=""
TAG=""
BUILT_BIN=""
OUT_DIR=""
SING_BOX_BIN=""
APP_ONLY_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch-label) ARCH_LABEL="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --binary) BUILT_BIN="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --sing-box) SING_BOX_BIN="$2"; shift 2 ;;
    --app-only-dir) APP_ONLY_DIR="$2"; shift 2 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${ARCH_LABEL}" || -z "${VERSION}" || -z "${TAG}" || -z "${BUILT_BIN}" || -z "${OUT_DIR}" ]]; then
  echo "Missing required arguments." >&2
  exit 1
fi

if [[ ! -f "${BUILT_BIN}" ]]; then
  echo "Built binary not found: ${BUILT_BIN}" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ICON_PNG="${REPO_ROOT}/assets/helmx.png"
if [[ ! -f "${ICON_PNG}" ]]; then
  echo "Icon PNG not found: ${ICON_PNG}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/helmx-dmg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

APP_DIR="${WORK_DIR}/${APP_NAME}.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

mkdir -p "${MACOS_DIR}" "${RESOURCES_DIR}" "${OUT_DIR}"

# Copy compiled Rust binary as HelmX-bin (avoids case-insensitive collision with HelmX launcher on APFS)
cp -f "${BUILT_BIN}" "${MACOS_DIR}/${APP_NAME}-bin"
chmod +x "${MACOS_DIR}/${APP_NAME}-bin"

# Bundle sing-box inside Contents/Resources/core/sing-box when provided
if [[ -n "${SING_BOX_BIN}" && -f "${SING_BOX_BIN}" ]]; then
  mkdir -p "${RESOURCES_DIR}/core"
  cp -f "${SING_BOX_BIN}" "${RESOURCES_DIR}/core/sing-box"
  chmod +x "${RESOURCES_DIR}/core/sing-box"
fi

if [[ -f "${REPO_ROOT}/README.md" ]]; then
  cp -f "${REPO_ROOT}/README.md" "${RESOURCES_DIR}/README.md"
fi

# Create macOS elevation launcher so double-clicking HelmX.app prompts for admin privileges
# (required to create the utun interface) while keeping user config inside ~/Library/Application Support/HelmX.
cat > "${MACOS_DIR}/${APP_NAME}" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REAL_BIN="${SCRIPT_DIR}/HelmX-bin"

if [[ "$(id -u)" -eq 0 ]]; then
  exec "${REAL_BIN}" "$@"
fi

sq() {
  printf "'%s'" "${1//\'/\'\\\'\'}"
}

as_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

DATA_DIR="${HELMX_DATA_DIR:-${HOME:-/tmp}/Library/Application Support/HelmX}"
SHELL_CMD="HELMX_DATA_DIR=$(sq "${DATA_DIR}") exec $(sq "${REAL_BIN}")"
if [[ $# -gt 0 ]]; then
  for arg in "$@"; do
    SHELL_CMD+=" $(sq "${arg}")"
  done
fi

AS_CMD="$(as_escape "${SHELL_CMD}")"
/usr/bin/osascript \
  -e "do shell script \"${AS_CMD}\" with prompt \"HelmX needs administrator privileges to create the TUN network interface.\" with administrator privileges"
LAUNCHER_EOF
chmod +x "${MACOS_DIR}/${APP_NAME}"

# Generate HelmX.icns from assets/helmx.png
ICONSET_DIR="${WORK_DIR}/${APP_NAME}.iconset"
mkdir -p "${ICONSET_DIR}"
sips -z 16 16     "${ICON_PNG}" --out "${ICONSET_DIR}/icon_16x16.png" >/dev/null
sips -z 32 32     "${ICON_PNG}" --out "${ICONSET_DIR}/icon_16x16@2x.png" >/dev/null
sips -z 32 32     "${ICON_PNG}" --out "${ICONSET_DIR}/icon_32x32.png" >/dev/null
sips -z 64 64     "${ICON_PNG}" --out "${ICONSET_DIR}/icon_32x32@2x.png" >/dev/null
sips -z 128 128   "${ICON_PNG}" --out "${ICONSET_DIR}/icon_128x128.png" >/dev/null
sips -z 256 256   "${ICON_PNG}" --out "${ICONSET_DIR}/icon_128x128@2x.png" >/dev/null
sips -z 256 256   "${ICON_PNG}" --out "${ICONSET_DIR}/icon_256x256.png" >/dev/null
sips -z 512 512   "${ICON_PNG}" --out "${ICONSET_DIR}/icon_256x256@2x.png" >/dev/null
sips -z 512 512   "${ICON_PNG}" --out "${ICONSET_DIR}/icon_512x512.png" >/dev/null
sips -z 1024 1024 "${ICON_PNG}" --out "${ICONSET_DIR}/icon_512x512@2x.png" >/dev/null
iconutil -c icns "${ICONSET_DIR}" -o "${RESOURCES_DIR}/${APP_NAME}.icns"

# Write Info.plist
cat > "${CONTENTS_DIR}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>${APP_NAME}</string>
  <key>CFBundleDisplayName</key>
  <string>${APP_NAME}</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleExecutable</key>
  <string>${APP_NAME}</string>
  <key>CFBundleIconFile</key>
  <string>${APP_NAME}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
EOF

# Ad-hoc sign bundle so Apple Silicon executes HelmX.app cleanly once quarantine is cleared.
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "${APP_DIR}"
fi

# Optionally copy HelmX.app for local builds
if [[ -n "${APP_ONLY_DIR}" ]]; then
  mkdir -p "${APP_ONLY_DIR}"
  rm -rf "${APP_ONLY_DIR}/${APP_NAME}.app"
  cp -R "${APP_DIR}" "${APP_ONLY_DIR}/${APP_NAME}.app"
fi

# Build compressed DMG with drag-and-drop Applications symlink
DMG_STAGE="${WORK_DIR}/dmg-stage"
mkdir -p "${DMG_STAGE}"
cp -R "${APP_DIR}" "${DMG_STAGE}/${APP_NAME}.app"
ln -s /Applications "${DMG_STAGE}/Applications"

DMG_PATH="${OUT_DIR}/${APP_NAME}-${TAG}-${ARCH_LABEL}.dmg"
rm -f "${DMG_PATH}"
hdiutil create \
  -volname "${APP_NAME}" \
  -srcfolder "${DMG_STAGE}" \
  -ov \
  -format UDZO \
  -imagekey zlib-level=9 \
  "${DMG_PATH}"

ls -lh "${DMG_PATH}"
