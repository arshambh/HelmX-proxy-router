<p align="center">
  <img src="assets/helmx.png" alt="HelmX Icon" width="96" height="96" />
</p>

<p align="center">
  <strong>English</strong> | <a href="README.md">فارسی</a>
</p>

# HelmX

A lightweight, standalone desktop utility written in **Rust (`eframe`/`egui`)** for rule-based traffic routing through a local or remote SOCKS5/HTTP proxy, powered by **`sing-box` TUN**.

`HelmX` targets **Windows**, **Linux**, and **macOS** (Apple Silicon & Intel) as a native executable with **no .NET Runtime and no WebView2 required**. It delegates packet capture, TUN routing, DNS hijacking, and upstream forwarding to **`sing-box`**, keeping networking fast, stable, and cleanly decoupled from the UI.

---

## Features

- **Proxifier-style Host & Port rules (`Host & Port` tab):**
  - Match any combination of **Applications**, **Target Hosts** (exact domain, `*.domain.com` suffix, `*keyword*`, IPv4/IPv6, CIDR like `10.0.0.0/8`), **Target Ports** (`80; 443; 8000-9000`), and **Protocol** (`Any` / `TCP` / `UDP`).
  - Actions: **Proxy**, **Direct**, or **Block** (`reject`).
  - Evaluated top-to-bottom (first matching rule wins) with **↑ / ↓** priority controls, taking precedence over the simple Process Rules list.
  - Pure IP-level leading **Direct** rules (no applications, no target ports, `Protocol: Any`) are automatically mirrored into `tun-in.route_exclude_address` so matching LAN/intranet traffic bypasses TUN completely at the OS routing level (skipping `/0` and the `172.19.0.0/30` TUN subnet, and stopping at the first enabled `Proxy`/`Block` rule to preserve priority). You can also manage explicit `route_exclude_address` entries in **Settings & Exclusions** (Enter, `,`, or `;`-separated IPv4/IPv6, CIDR, IPv4 ranges, or trailing IPv4 wildcards like `10.*.*.*`; domains must stay in **Host & Port**).
- **Per-process routing (`Whitelist` & `Blacklist`):**
  - **Whitelist mode (default):** Only enabled processes in your list are routed through the upstream proxy; everything else connects directly.
  - **Blacklist mode:** All system traffic is routed through the upstream proxy *except* enabled processes in your list, which bypass directly.
- **Flexible process matching:** Match by executable **Name** (e.g. `chrome.exe`) or **Full Path** (useful when two apps share the same executable name).
- **Built-in process picker:** Browse a searchable, grouped list of currently running processes (with instance counts), pick an `.exe` via file dialog, or type a name/path manually.
- **Clean path display:** Long executable paths are middle-truncated (`…`) so action buttons stay visible, with full-path monospace tooltips on hover.
- **Upstream proxy flexibility:** Supports **SOCKS5** and **HTTP** upstream proxies on any `host:port`, with optional UDP/443 (QUIC) rejection when using HTTP proxies. No default IP or port is pre-filled — enter your proxy address on first launch and `HelmX` saves and reloads it automatically from `config/rules.json`.
- **DNS control:** Choose between **Proxy DNS** (**DoH** over TCP — recommended for proxies without UDP support — or **UDP**) and **Direct DNS**. Both **Proxy DNS servers** and **Direct DNS servers** support multi-line lists (separated by Enter, `,`, or `;`) with custom IPs, `:port`, full DoH URLs (e.g. `https://dns.google/dns-query`), and sequential `evaluate`/`match_response` fallback. Domain matchers in `Host & Port` rules are automatically mirrored into `dns.rules`.
- **Loop prevention:** Automatically routes `sing-box.exe`, `HelmX.exe`, configured upstream VPN executables (including **Arman VPN**), and private/LAN IP ranges (`ip_is_private: true`) directly.
- **Crash-safe teardown:** On **Windows**, attaches `sing-box` to a **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so closing or crashing `HelmX` immediately terminates `sing-box`. On **Linux/macOS**, sends `SIGTERM` on stop/exit for clean TUN teardown (falling back to `SIGKILL` after 2s).
- **Built-in updates & auto-download for `sing-box`:**
  - Checks GitHub Releases for newer **`HelmX`** and **`sing-box`** versions on startup (configurable in **Settings & Exclusions**).
  - If `HelmX` is downloaded standalone without `core/sing-box`, it automatically detects your OS/architecture (`windows/amd64`, `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`) and downloads the matching `sing-box` binary.
  - Shows a live progress bar with percentage and byte count, clearly reports any errors with a **Retry** button, and automatically installs/restarts after download (restarting TUN if `sing-box` was active).
  - Uses your configured local proxy first and falls back to a direct connection if needed.
- **Pre-flight config validation:** Runs `sing-box.exe check -c config/singbox-runtime.json` before starting TUN, and includes a manual **Check Config** button.
- **Structured logs & export:** Strips ANSI escape sequences from `sing-box` output (`NO_COLOR=1` + parser), color-codes entries by level (`ERROR` / `WARN` / `INFO` / `DEBUG`) with live counters, supports level toggles + text search, clipboard copy, and exporting filtered logs to `.log`/`.txt`. Also shows an **Apply & Restart** button whenever rules or settings change while TUN is active.
- **System tray support (Windows):** Clicking the window close button (`X`) prompts you to choose **Minimize to Tray** or **Exit** (with a **Remember my choice** checkbox, changeable anytime under **Settings & Exclusions**). Left-click/double-click the tray icon to restore the window, or right-click → **Exit** to shut down `HelmX` and stop `sing-box` completely. *(On Linux/macOS, closing exits cleanly until native tray backends are added.)*
- **Embedded UAC manifest & icon:** Release builds automatically prompt for Administrator privileges and carry an embedded application icon (and matching window/taskbar icon).

---

## Installation

### Windows (x64)
1. Download `HelmX-v<version>-windows-x64.zip` from **Releases** (includes `sing-box.exe` and `libcronet.dll`).
2. Extract the archive to a permanent folder (for example `C:\Tools\HelmX\`).
3. Run `HelmX.exe` and approve the Administrator (UAC) prompt.
   - Settings and generated configs are saved in `config/` next to `HelmX.exe`.

### macOS (Apple Silicon & Intel)
1. Download the matching installer from **Releases**:
   - **Apple Silicon (M1/M2/M3/M4):** `HelmX-v<version>-macos-arm64.dmg`
   - **Intel:** `HelmX-v<version>-macos-x64.dmg`
2. Open the `.dmg` file and drag **`HelmX.app`** into **`Applications`**.
3. **First launch (unsigned app — Gatekeeper):**
   If macOS warns that `HelmX` cannot be opened or is damaged, clear the quarantine flag once in Terminal:
   ```bash
   xattr -cr /Applications/HelmX.app
   ```
4. Launch **`HelmX`** from Applications or Spotlight and enter your macOS password when prompted (needed to create the `utun` network interface).
   - User settings are saved in `~/Library/Application Support/HelmX/config/rules.json`.
   - `sing-box` is bundled inside `HelmX.app/Contents/Resources/core/sing-box`.
   - *(Portable alternative: extract `HelmX-v<version>-macos-<arch>.tar.gz` and run `sudo ./HelmX`.)*

### Linux (Ubuntu / Debian `.deb`)
1. Download `HelmX-v<version>-linux-x64.deb` from **Releases**.
2. Install it with `apt` (automatically resolves runtime libraries):
   ```bash
   sudo apt install ./HelmX-v<version>-linux-x64.deb
   ```
3. Launch **`HelmX`** from your application menu (prompts for your password via `pkexec` on X11/Wayland) or run `helmx` in a terminal (`sudo helmx` for headless/CLI environments).
   - App binary and bundled `sing-box` are installed under `/opt/helmx/`.
   - User settings are saved in `~/.local/share/helmx/config/rules.json`.
   - To uninstall: `sudo apt remove helmx`.
   - *(Portable alternative for other distros: extract `HelmX-v<version>-linux-x64.tar.gz` and run `sudo ./HelmX`.)*

---

## Directory Layout (Runtime / Portable)

```text
dist/
├── HelmX.exe                 # Standalone Rust GUI (requires Administrator)
├── core/
│   ├── sing-box.exe          # sing-box v1.14.11 (Windows amd64)
│   └── libcronet.dll         # Bundled alongside sing-box
└── config/                   # Created automatically on first save / start
    ├── rules.json            # Your saved rules and settings
    └── singbox-runtime.json  # Generated sing-box v1.14+ configuration
```

---

## Quick Start with Arman VPN

1. **In Arman VPN:**
   - **Turn OFF TUN mode.**
   - Leave **System Proxy** cleared/off.
   - Keep Arman VPN connected so `arman-vpn-core.exe` serves SOCKS5 on **`127.0.0.1:10810`**.
2. **Launch HelmX:**
   - Run `dist\HelmX.exe` and approve the Administrator (UAC) prompt.
3. **Configure proxy & rules:**
   - Enter your upstream proxy **IP/host** and **port** in the top bar (for example `127.0.0.1` and `10810` when using Arman VPN; no default is pre-filled — `HelmX` remembers your values for future launches in `config/rules.json`).
   - If IP/host or port is empty or invalid, clicking **Start TUN**, **Apply & Restart**, or **Check Config** prompts you to enter both.
   - Choose **`Whitelist`** (only listed apps use proxy) or **`Blacklist`** (all apps use proxy except listed).
   - Add apps from **Running Processes**, via **Browse .exe...**, or manually in **Rules**.
4. **Start routing:**
   - Click **Start TUN**. Status switches to `● Running (PID ...)`.
   - Check the **Logs** tab if you want to inspect `sing-box` startup or connection messages.
5. **Apply changes:**
   - After modifying rules or settings while running, click **Apply & Restart**.

> **Important:** Never leave **two TUN adapters** enabled at the same time (e.g., Arman VPN TUN + HelmX TUN). Doing so causes routing conflicts and loops.

---

## Loop Prevention Exclusions

By default, the following processes are always routed to `direct-out` before any Whitelist/Blacklist rules are evaluated:

- `arman-vpn.exe`
- `arman-vpn-core.exe`
- `arman-vpn-tun.exe`
- `aether.exe`
- `sing-box.exe` *(locked; cannot be removed)*
- `HelmX.exe`

You can manage additional exclusions (for example `xray.exe` or `v2ray.exe` if you use a different upstream client) under **Settings & Exclusions**.

---

## Source Structure

```text
HelmX/
├── Cargo.toml                # Package metadata ("helmx"), dependencies & release profile
├── build.rs                  # Embeds Windows icon, version info & UAC manifest
├── build-release-windows.bat # One-click Windows release build -> dist\HelmX.exe
├── build-release-linux.sh    # Linux release build -> dist/HelmX
├── build-release-macos.sh    # macOS release build -> dist/HelmX
├── setup-windows.bat         # Windows prerequisites installer (Rust, MSVC, sing-box)
├── setup-linux.sh            # Linux prerequisites installer (apt libs, Rust, sing-box)
├── setup-macos.sh            # macOS prerequisites installer (CLT, Rust, sing-box)
├── AGENTS.md                 # Architecture rules & contributor guidelines
├── README.md                 # Documentation (Persian / فارسی — default)
├── README.en.md              # Documentation (English)
├── assets/
│   ├── helmx.png             # App icon (also embedded into the egui window viewport)
│   └── helmx.ico             # Multi-resolution Windows executable icon (16–256px)
└── src/
    ├── main.rs               # Entry point (no console window in release) & viewport icon
    ├── models.rs             # Settings/rule structs & atomic JSON persistence
    ├── config_gen.rs         # Pure sing-box v1.12–1.14+ JSON generator + unit tests
    ├── job_object.rs         # Windows Job Object & elevation detection
    ├── process_list.rs       # Running process enumeration via sysinfo
    ├── runner.rs             # sing-box check/start/stop lifecycle & log buffer
    ├── tray.rs               # Native Win32 system tray icon & menu (Shell_NotifyIconW)
    └── app.rs                # egui UI (Rules, Running Processes, Settings, Logs)
```

---

## Building from Source

### Prerequisites
- **Rust toolchain** (`stable`)
- **`sing-box`** binary placed in `core/sing-box` (`core\sing-box.exe` on Windows) or available on `PATH` (download from [SagerNet/sing-box Releases](https://github.com/SagerNet/sing-box/releases))
- **Windows:** Visual Studio C++ Build Tools (MSVC linker + Windows SDK)
- **Linux (Debian/Ubuntu):** `pkg-config libssl-dev libgtk-3-dev libglib2.0-dev libxkbcommon-dev libwayland-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libx11-dev libfontconfig1-dev`
- **macOS:** Xcode Command Line Tools (`xcode-select --install`). Default TUN interface uses `utun9` (macOS requires `utun[0-9]*`). Run with `sudo` for TUN privileges.

### Platform Notes
| Platform | Default TUN Interface | Elevation | Tray Support | Release Artifact |
|---|---|---|---|---|
| **Windows (`x64`)** | `HelmXTun` | UAC manifest (`requireAdministrator`) | Native Win32 tray + close dialog | `.zip` + `.exe` |
| **Linux (`x64`)** | `helmx0` | `pkexec` launcher / `sudo` (`geteuid() == 0`) | Planned | `.deb` + `.tar.gz` + binary |
| **macOS (`arm64` / `x64`)** | `utun9` | macOS admin prompt (`osascript`) / `sudo` (`geteuid() == 0`) | Planned | `.dmg` + `.tar.gz` + binary |

### Setup & Release Build Scripts

Each platform includes a prerequisite setup script and a release build script in the repository root:

| OS | Install Prerequisites | Build Release |
|---|---|---|
| **Windows** | `setup-windows.bat` *(Rust, MSVC Build Tools, `core\sing-box.exe`)* | `build-release-windows.bat` |
| **Linux** | `chmod +x setup-linux.sh && ./setup-linux.sh` *(apt GUI deps, Rust, `core/sing-box`)* | `chmod +x build-release-linux.sh && ./build-release-linux.sh` |
| **macOS** | `chmod +x setup-macos.sh && ./setup-macos.sh` *(Xcode CLT, Rust, `core/sing-box`)* | `chmod +x build-release-macos.sh && ./build-release-macos.sh` *(optional arg: `aarch64-apple-darwin` or `x86_64-apple-darwin`)* |

*(If `dist\HelmX.exe` is currently running on Windows, close it first so the file can be overwritten.)*

### Manual Commands
```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test
cargo build --release
```

### Manual GitHub Actions Release Build
This repository includes a manual-only workflow at `.github/workflows/release.yml` (`workflow_dispatch`, never runs automatically).

To build a versioned release from GitHub:
1. Open the **Actions** tab → **Manual Release Build** → **Run workflow**.
2. Enter the **version** (e.g. `0.2.0` or `v0.2.0`), choose **release_type** (`stable`, `prerelease`, or `draft`), and optionally write custom **changes** (if left empty, the `## Changes` section is auto-filled from git commits since the previous tag).
3. Optionally adjust `sing_box_version` or uncheck `bundle_sing_box` / `create_release`.
4. Download the versioned archives, standalone binaries, and `SHA256SUMS.txt` from **Artifacts** or **Releases**.

### Validate Generated Config Manually
```powershell
.\core\sing-box.exe check -c .\dist\config\singbox-runtime.json
```

---

## Troubleshooting

- **`Missing core\sing-box.exe`:** Make sure `core\sing-box.exe` (and `libcronet.dll` if present in the release zip) sits next to `HelmX.exe`.
- **`Not running as Administrator` warning:** Release builds automatically request elevation. If you run a debug build via `cargo run`, launch your terminal as Administrator to start TUN.
- **Traffic loops / connections fail immediately:** Ensure your upstream VPN client's own TUN mode is OFF and its core process name is listed in **Settings & Exclusions**.
- **HTTP proxy & UDP / QUIC:** HTTP proxies do not carry UDP traffic. Keep **"Reject UDP/443 (QUIC) for proxied traffic when using HTTP proxy"** enabled so browsers fall back to TCP, or prefer a **SOCKS5** upstream port.
- **Windows DNS Client (`svchost.exe`):** Windows often routes app DNS lookups through `svchost.exe`. If blocked domains fail to resolve in Whitelist mode, switch **DNS mode** to **Proxy DNS (`1.1.1.1`)** under **Settings & Exclusions**.
- **`Could not overwrite dist\HelmX.exe` in `build-release-windows.bat`:** Close the running `HelmX` window and re-run the script.

---

## Roadmap

- IP / CIDR routing rules (`ip_cidr`)
- Port and port-range rules (`port`, `port_range`)
- Protocol rules (`tcp` / `udp`)
- Domain & domain-suffix rules (`domain`, `domain_suffix`)
- Multiple saved rule profiles
- ~~System tray integration (minimize to tray)~~ *(Windows implemented; Linux/macOS planned)*
- Live active-connection monitor via `sing-box` Clash API

---

## Acknowledgments

- Powered by [sing-box](https://github.com/SagerNet/sing-box).
- UI built with [egui / eframe](https://github.com/emilk/egui).
