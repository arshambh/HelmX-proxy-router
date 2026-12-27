# Helmx — Project Guidelines & Architecture (`AGENTS.md`)

## 1. Project Overview & Stack
- **Name:** `Helmx` (binary: `helmx.exe` / `helmx`, directory: `D:\VsProject-2\Helmx`)
- **Language & Edition:** Rust (`edition = "2024"`, cross-platform: Windows `x86_64`, Linux `x86_64`, macOS `arm64`/`x86_64`)
- **UI Framework:** `eframe` / `egui` (`0.38.1`) — English-only, native desktop, no WebView2 or .NET runtime required
- **Core Engine:** `sing-box` (`v1.14.11`, located in `core/sing-box[.exe]` or on `PATH`)
- **Crates:** `eframe`, `egui`, `serde`, `serde_json`, `sysinfo` (`0.40.5`), `rfd`, `raw-window-handle` (`0.6.2`); Windows-only: `windows-sys` (`0.101.0`), `winresource` (`0.1.34`); Unix-only: `libc` (`0.2`)
- **Goal:** Lightweight cross-platform rule-based proxy router that creates a `sing-box` TUN interface (`HelmxTun` on Windows, `helmx0` on Linux, `utun9` on macOS) and routes traffic to a user-configured upstream proxy (SOCKS5 or HTTP; no hardcoded default IP/port — saved in `config/rules.json` and required before starting). Designed to start with per-process rules and expand cleanly to IP/CIDR, port, protocol (TCP/UDP), and domain rules.

## 2. Folder Structure
```text
Helmx/
  Cargo.toml                 # Package metadata ("helmx"), optimized release profile
  build.rs                   # Embeds Windows icon, version info (from CARGO_PKG_VERSION) & UAC manifest
  build-release-windows.bat  # One-click Windows release builder -> dist/helmx.exe
  build-release-linux.sh     # Linux release builder -> dist/helmx
  build-release-macos.sh     # macOS release builder -> dist/helmx
  setup-windows.bat          # Windows prerequisites installer (Rust, MSVC, sing-box)
  setup-linux.sh             # Linux prerequisites installer (apt libs, Rust, sing-box)
  setup-macos.sh             # macOS prerequisites installer (CLT, Rust, sing-box)
  .github/workflows/release.yml # Manual-only (workflow_dispatch) versioned release workflow
  README.md                  # User setup and usage guide
  AGENTS.md                  # Project guidelines for contributors & agents
  src/
    main.rs                  # Entry point (windows_subsystem = "windows" in release)
    models.rs                # AppSettings, ProcessRule, MatchBy, RoutingMode, DnsMode, config I/O
    config_gen.rs            # Pure sing-box v1.12–1.14+ JSON config generator + unit tests
    job_object.rs            # Windows Job Object (KILL_ON_JOB_CLOSE) + elevation check
    process_list.rs          # Running process enumeration & grouping via sysinfo
    runner.rs                # Manages sing-box check/start/stop/restart & background log buffer
    tray.rs                  # Native Win32 system tray icon & menu (Shell_NotifyIconW) on dedicated thread
    updater.rs               # Semver checks, OS/arch sing-box auto-download, progress streaming & self-update
    app.rs                   # egui UI (header, mode bar, Rules / Processes / Settings / Logs tabs)
  core/                      # Unversioned sing-box.exe + libcronet.dll (gitignored)
  dist/                      # Portable release output: helmx.exe + core/ (gitignored)
  config/                    # Runtime JSON files: rules.json, singbox-runtime.json (gitignored)
```

## 3. Architecture & Safety Rules (Mandatory)
- **Decouple UI from core config generation:** Keep `config_gen.rs` pure and unit-tested. Never build `sing-box` JSON directly inside `app.rs`.
- **Always validate before starting TUN:** `SingBoxRunner::start` must run `sing-box.exe check -c config/singbox-runtime.json` and abort cleanly on failure before spawning `sing-box.exe run`.
- **Windows Job Object safety:** Every spawned `sing-box.exe` child must be assigned to a `ChildJobObject` configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so closing or crashing `helmx.exe` tears down `sing-box.exe` and the TUN adapter immediately.
- **No console window:** Spawn `sing-box.exe` with `CREATE_NO_WINDOW` (`0x0800_0000`) and keep `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` in `main.rs`.
- **Loop prevention (critical):** Always keep `sing-box.exe` and configured upstream VPN executables (`arman-vpn.exe`, `arman-vpn-core.exe`, `arman-vpn-tun.exe`, `aether.exe`, `helmx.exe`) routed to `direct-out` *before* Whitelist/Blacklist rules. Also keep `ip_is_private: true` → `direct-out` enabled by default.
- **Never run two TUN adapters together:** Remind users to turn off TUN and System Proxy inside Arman VPN so only `127.0.0.1:10810` SOCKS5 stays active.
- **Atomic settings persistence:** Write `config/rules.json` via a `.tmp` file followed by `fs::rename`.
- **Release UAC manifest & icon:** `build.rs` uses `winresource` to embed `assets/helmx.ico`, version metadata, and `requireAdministrator` for `release` builds (`asInvoker` for `debug` builds). `main.rs` also embeds `assets/helmx.png` for the `egui` window/taskbar icon.
- **System tray close behavior:** Main window **must** always open visibly on startup. Obtain the Win32 `HWND` directly via `raw_window_handle::HasWindowHandle` on `CreationContext`/`Frame` (never call `EnumWindows` + `GetWindowTextW` across threads, which deadlocks against the tray thread). On close (`X`), check `settings.close_behavior` (`Ask` / `MinimizeToTray` / `Exit`); `Ask` cancels close and shows a modal dialog with a `Remember my choice` checkbox. `tray.rs` runs a dedicated Win32 message-loop thread (`Shell_NotifyIconW`) with non-blocking `WM_UPDATE_TIP` tooltip updates; left-click restores the window and right-click → `Exit` sets `quit_requested`, removes the icon, and posts `WM_CLOSE` to exit cleanly and stop `sing-box.exe`. Handles `TaskbarCreated` to re-add the icon if `explorer.exe` restarts.

## 4. `sing-box` v1.12–1.14+ Config Conventions
- Put `{ "action": "sniff" }` and `{ "protocol": "dns", "action": "hijack-dns" }` at the top of `route.rules`.
- Use structured `dns.servers` entries (`type: "udp"`, `server`, `server_port`, optional `detour`). Avoid `type: "local"` under TUN (`auto_route: true`) to prevent DNS routing loops.
- Set `route.auto_detect_interface: true`, `route.default_domain_resolver: "direct-dns"`, and `route.find_process: true`.
- For `HTTP` upstream proxies, optionally reject `udp/443` (QUIC) for proxied traffic so browsers fall back to TCP.
- Keep `config_gen.rs` rule ordering deterministic:
  1. `sniff`
  2. `hijack-dns`
  3. `ip_is_private` → `direct-out`
  4. Loop-prevention exclusions (`process_name`) → `direct-out`
  5. Proxifier-style `traffic_rules` (Applications, Target Hosts, Target Ports, Protocol → `Proxy`/`Direct`/`Block`), evaluated top-to-bottom
  6. Mode-specific simple process rules (`process_name` / `process_path`)
  7. `route.final` (`direct-out` for `Whitelist`, `proxy-out` for `Blacklist`)

## 5. Crate API Notes (Current Versions)
- **`eframe` / `egui 0.38.1`:** Implement `eframe::App::ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame)` (not legacy `update`), and use `egui::Panel::top(...)` / `egui::Panel::bottom(...)` (not removed `TopBottomPanel`).
- **`sysinfo 0.40.5`:** `System::new()` returns `Result<System, Error>`.
- **`winresource 0.1.34`:** Embeds the Windows icon, version strings, and UAC manifest in a single `.res` file (replaces `embed-manifest`).
- **UI table hygiene:** Truncate long names/paths with `truncate_middle` (UTF-8 char-safe) and display the full string on hover tooltip so action buttons never overflow the window.

## 6. Extending Rules (Roadmap: Process, IP, Port, Protocol, Domain)
When adding new rule types (IP/CIDR, port/port_range, TCP/UDP protocol, domain/domain_suffix):
1. Add typed fields or a tagged enum (e.g. `RuleTarget` / `RuleMatch`) in `models.rs` with `#[serde(default)]` so existing `rules.json` files stay backward-compatible.
2. Translate them cleanly in `config_gen.rs` using `sing-box` rule fields (`ip_cidr`, `port`, `port_range`, `network`, `domain`, `domain_suffix`, `rule_set`) and add unit tests validated with `core\sing-box.exe check`.
3. Keep `app.rs` controls compact with middle-truncation + hover tooltips for long values.

## 7. Build & Verification
Rust lives in `%USERPROFILE%\.cargo\bin` (add to `PATH` if missing).
```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test
cargo build --release
```
Validate generated configs against the bundled core when modifying `config_gen.rs`:
```powershell
.\core\sing-box.exe check -c .\config\singbox-runtime.json
```
Or run the OS-specific scripts (`setup-windows.bat` / `build-release-windows.bat`, `setup-linux.sh` / `build-release-linux.sh`, `setup-macos.sh` / `build-release-macos.sh`). Keep builds at `0 warnings / 0 errors`.

- **Cross-platform discipline:** Keep all Win32/Unix APIs gated with `#[cfg(windows)]` / `#[cfg(unix)]` (`windows-sys`, `winresource`, and `libc` live in target-specific sections of `Cargo.toml`). Never hardcode `.exe` extensions or `HelmxTun` outside `models.rs` helpers (`sing_box_binary_name()`, `default_tun_interface_name()`, `default_excluded_processes()`). On macOS, TUN interface names must match `utun[0-9]*`.

## 8. Git Hygiene
- **Never commit or push automatically without asking the user first.**
- Never commit `/target/`, `/dist/`, `/core/`, `/config/`, or `/logs/`.
- Never commit personal proxy credentials, server configs, or runtime logs.
