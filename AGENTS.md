# HelmX — Project Guidelines & Architecture (`AGENTS.md`)

## 1. Project Overview & Stack
- **Name:** `HelmX` (binary: `HelmX.exe` / `helmx`, directory: `D:\VsProject-2\HelmX`, repo: `https://github.com/arshambh/helmx-proxy-router`, site: `https://arshambh.github.io/helmx-proxy-router/`)
- **Language & Edition:** Rust (`edition = "2024"`, cross-platform: Windows `x86_64`, Linux `x86_64`, macOS `arm64`/`x86_64`)
- **UI Framework:** `eframe` / `egui` (`0.38.1`) — English-only, native desktop, no WebView2 or .NET runtime required
- **Core Engine:** `sing-box` (`v1.14.11`, located in `core/sing-box[.exe]`, on `PATH`, or auto-downloaded on startup when missing)
- **Crates:** `eframe`, `egui`, `serde`, `serde_json`, `sysinfo` (`0.40.5`), `rfd` (`0.18.0`), `raw-window-handle` (`0.6.2`), `ureq` (`3.6.1`, `native-tls`, `socks-proxy`, `json`, `gzip`), `zip` (`9.10.1`, `deflate-flate2`), `tar` (`0.4.47`), `flate2` (`1.1.11`); Windows-only: `windows-sys` (`0.101.0`), `winresource` (`0.1.34`); Unix-only: `libc` (`0.2`); Linux/macOS: `tray-icon` (`0.29.0`, `ksni` on Linux, `default-features = false` on macOS)
- **Goal:** Lightweight cross-platform rule-based proxy router creating a `sing-box` TUN interface (`HelmXTun` on Windows, `helmx0` on Linux, `utun9` on macOS) and routing traffic to a user-configured upstream proxy (SOCKS5, HTTP, or HTTPS, with optional username/password auth; **no hardcoded default IP/port** — saved in `config/rules.json` and validated before start).

## 2. Folder Structure
```text
HelmX/
  Cargo.toml                 # Package metadata ("helmx"), target-gated deps & release profile
  build.rs                   # Embeds Windows icon, version info (from CARGO_PKG_VERSION) & UAC manifest
  build-release-windows.bat  # Removes old dist\HelmX.exe, builds release, copies to dist\, waits for Enter
  build-release-linux.sh     # Removes old dist/HelmX, builds release & .deb (via packaging/), copies to dist/
  build-release-macos.sh     # Removes old dist/HelmX, builds release, HelmX.app & .dmg (via packaging/), copies to dist/
  packaging/
    build-linux-deb.sh       # Builds installable HelmX-<tag>-linux-<arch>.deb (/opt/helmx, /usr/bin/helmx, .desktop, polkit)
    build-macos-dmg.sh       # Builds HelmX.app (HelmX-bin + osascript launcher + .icns + ad-hoc codesign) & .dmg
  setup-windows.bat          # Flat goto-based setup (Rust, MSVC, sing-box); waits for Enter
  setup-linux.sh             # Linux prerequisites installer (apt GUI deps, Rust, sing-box)
  setup-macos.sh             # macOS prerequisites installer (Xcode CLT, Rust, sing-box)
  .github/workflows/release.yml # Manual-only (workflow_dispatch) release workflow (windows-x64, linux-x64, combined macos)
  docs/
    index.html               # Bilingual (EN/FA) GitHub Pages landing site with live GitHub Releases API downloads
    helmx.png                # Site logo / favicon
  assets/
    helmx.png                # App icon (256x256 RGBA, also embedded into egui viewport)
    helmx.ico                # Multi-resolution Windows icon (16–256px)
  README.md                  # User setup and usage guide (Persian default)
  README.en.md               # User setup and usage guide (English)
  plan.md                    # Roadmap of remaining/planned HelmX features (Persian)
  AGENTS.md                  # Project guidelines for contributors & agents
  src/
    main.rs                  # Entry point (windows_subsystem = "windows" in release) & viewport icon
    autostart.rs             # Cross-platform OS login autostart (Windows Task Scheduler XML + path sync, Linux .desktop, macOS LaunchAgent)
    models.rs                # AppSettings (incl. active_proxy_id, dialog_sizes), ProcessRule, TrafficRule, ProxyEndpoint, parse_proxy_uri, RuleSetConfig (+ presets), OS data-dir helpers, enums & I/O
    config_gen.rs            # Pure sing-box v1.12–1.14+ JSON generator (LiveApiConfig, selector/urltest, kill switch, rule_set, TUN/IPv6/log) & unit tests
    connections.rs           # Loopback clash_api client (/connections monitor, /proxies/proxy-out live active proxy, speeds, close actions, tests)
    job_object.rs            # Windows Job Object (KILL_ON_JOB_CLOSE) / Unix SIGTERM teardown + elevation check
    process_list.rs          # Running process enumeration & grouping via sysinfo
    runner.rs                # sing-box check/start/stop/restart, loopback clash_api allocation, is_dirty() tracking, Wintun delay, ANSI stripping & LogEntry buffer
    tray.rs                  # Cross-platform system tray (Win32 Shell_NotifyIconW, Linux ksni & macOS NSStatusItem) with Start/Stop TUN & mode quick-switch
    updater.rs               # Semver & local rule-set update checks (NativeTls, ETag/Last-Modified), proxy test, rule-set downloads, sing-box auto-download & self-update
    app.rs                   # egui UI (Proxies, Process Rules, Host & Port, Rule Sets, Running Processes, Connections, Settings, Logs)
  core/                      # Unversioned sing-box[.exe] + libcronet.dll (gitignored)
  dist/                      # Portable release output: HelmX[.exe] + core/ (gitignored)
  config/                    # Runtime JSON files: rules.json, singbox-runtime.json, rule-sets/ cache (gitignored)
```

## 3. Architecture & Safety Rules (Mandatory)
- **Decouple UI from core config generation:** Keep `config_gen.rs` pure and unit-tested. Never build `sing-box` JSON directly inside `app.rs`.
- **Always require explicit proxy IP & port:** `AppSettings::default()` uses `proxy_host = ""` and `proxy_port = 0`. Validate both before `Start TUN`, `Apply & Restart`, and `Check Config`. Persist changes immediately to `config/rules.json` via atomic `.tmp` + `fs::rename`.
- **Pending changes & explicit restart:** Saving a `ProcessRule`, `TrafficRule`, `RuleSetConfig`, or `ProxyEndpoint` calls `persist()` only and does **not** restart `sing-box` automatically. Track runtime-relevant drift with `runner.is_dirty(&settings)` (`settings_affect_tun` in `runner.rs`, including `active_proxy_id`, `extra_proxies`, `enable_proxy_failover`, `failover_test_url`, `enable_kill_switch`, `tun_stack`, `tun_mtu`, `enable_ipv6`, `dns_strategy`, `log_level`, `enable_live_monitor`, and `rule_sets`; excluding UI/lifecycle fields `start_on_login`, `auto_start_tun`, `dialog_sizes`, `auto_check_updates`, `close_behavior`) to show the `● Pending Changes` badge and highlight `Apply & Restart`.
- **Installed package data dirs & bundled core (`src/models.rs`):**
  - **macOS `.app` bundle (`HelmX.app`):** Inside `Contents/MacOS/`, the launcher script is named `HelmX` and the compiled binary is `HelmX-bin` (avoids case-insensitive collision on APFS). `app_base_dir()` resolves writable data to `HELMX_DATA_DIR`, then `/Users/<SUDO_USER>/Library/Application Support/HelmX`, then `$HOME/Library/Application Support/HelmX`. `find_sing_box_binary()` checks `base_dir/core/sing-box` first (for user updates), then `Contents/Resources/core/sing-box`.
  - **Linux `.deb` install (`/opt/helmx`):** Binary is installed at `/opt/helmx/HelmX`, launcher at `/usr/bin/helmx` (uses `pkexec` on X11/Wayland with polkit policy `com.arshambh.helmx.policy`). `app_base_dir()` resolves writable data to `HELMX_DATA_DIR`, then `/home/<SUDO_USER>/.local/share/helmx`, then `$XDG_DATA_HOME/helmx`, then `$HOME/.local/share/helmx`. `find_sing_box_binary()` checks `base_dir/core/sing-box` first, then `/opt/helmx/core/sing-box`.
  - **Portable builds (Windows & standalone Unix):** Keep `config/` and `core/` next to the executable.
- **OS login autostart (`src/autostart.rs`):**
  - **Windows:** Uses Task Scheduler task `HelmX` (`UTF-16LE BOM` XML with `HighestAvailable`, `DisallowStartIfOnBatteries=false`, `StopIfGoingOnBatteries=false`, `ExecutionTimeLimit=PT0S`, `WorkingDirectory`) and deletes any legacy `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HelmX` value.
  - **Linux / macOS:** Writes/removes `~/.config/autostart/helmx.desktop` / `~/Library/LaunchAgents/io.helmx.app.plist`.
  - In delayed startup (`startup_checks_done`, **never** in `HelmXApp::new`), call `autostart::sync_if_enabled(settings.start_on_login)` to automatically update the registered executable path if the binary was moved (decoding `UTF-16LE BOM` from `schtasks /Query /XML`). Optionally auto-starts TUN when `settings.auto_start_tun` is enabled and proxy host/port are configured.
- **Rule sets & cached local update checks:**
  - Built-in presets in `models.rs`: `geosite-ir.srs` / `geoip-ir.srs` (`Chocolate4U/Iran-sing-box-rules`, `Direct`) and `geosite-category-ads-all.srs` (`SagerNet/sing-geosite`, `Block`).
  - `Save` / `Save Local` downloads `.srs`/`.json` atomically (`.tmp` + `fs::rename`) into `config/rule-sets/<tag>.<ext>` via `updater::spawn_rule_set_download` (using `NativeTls` + optional proxy with direct fallback), switches `source_type` to `Local`, and preserves `source_url`, `remote_etag`, and `remote_last_modified`.
  - `spawn_update_check` inspects locally cached rule sets (those with `source_type == Local` and non-empty `source_url`) via HTTP `HEAD` with `If-None-Match` / `If-Modified-Since` (`has_rule_set_update`: `304`/errors = skip, compares `ETag`, then `Last-Modified`, then `Content-Length`). Outdated sets appear in the top update banner, **Versions & Updates**, and highlighted `Update` buttons in the **Rule Sets** tab; updating downloads sequentially and prompts `Apply & Restart` if TUN is running.
- **Live connections monitor & loopback API security:**
  - Controlled by `settings.enable_live_monitor` (default `true`, toggled in **Settings & Exclusions**).
  - `SingBoxRunner::allocate_live_api()` binds an ephemeral port on `127.0.0.1:0` and generates a random hex bearer secret per run, passing `LiveApiConfig` to `generate_singbox_config_with_api()` only when starting `sing-box run` (omitted in `check_config`). Never expose `clash_api` on non-loopback interfaces or without a secret.
  - `app.rs` polls `GET /connections` every `1s` on a background thread (`connections.rs`, `2s` global timeout) only while `Tab::Connections` is active, unpaused, and TUN is running.
  - Quick rule creation (`+ Rule` via `open_quick_rule_from_connection`) pre-fills `applications`, `target_hosts`, `target_ports`, and `protocol` from the clicked connection and toggles `action` (`Proxy` ↔ `Direct`).
- **Import / export hygiene:**
  - `export_settings_json(settings, include_credentials)` strips `proxy_username` and `proxy_password` (from both the primary proxy and all `extra_proxies`) by default (`export_include_credentials: false`).
  - `export_rules_only_json(settings)` exports `traffic_rules`, `rules`, and `rule_sets` (importing legacy rules-only payloads without `rule_sets` preserves existing rule sets).
  - `parse_import_json(raw)` auto-detects full settings vs rules-only JSON payloads and runs `migrate_legacy_names` on full settings imports.
- **No third-party branding in app source:** Do not reference `Proxifier` in `src/` UI strings or comments.
- **Always validate before starting TUN:** `SingBoxRunner::start` must run `sing-box check -c config/singbox-runtime.json` and abort cleanly on failure before spawning `sing-box run`.
- **Safe child teardown & Wintun cleanup:**
  - On **Windows**, assign every spawned `sing-box.exe` to `ChildJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), spawn with `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` (`0x0800_0000 | 0x0000_0200`), `NO_COLOR=1`, and **explicit `stdin(Stdio::null())`** (prevents `ERROR_INVALID_HANDLE` / `os error 6` after `AttachConsole` + `FreeConsole` invalidates inherited stdin), and stop gracefully via `AttachConsole` + `CTRL_BREAK_EVENT` (wait up to `3s`, fallback to `kill()`). Before spawning, remove any **disconnected** ghost `SWD\Wintun\{GUID}` adapter whose registry `Connection\Name` matches `tun_interface_name` via `pnputil /remove-device`.
  - On **Linux/macOS**, send `SIGTERM`, wait up to `2s`, then fall back to `SIGKILL`.
  - When restarting an active `sing-box` instance, sleep `350ms` after a graceful stop (or `1200ms` after a force-kill) so Windows Wintun finishes releasing `HelmXTun`.
- **Loop prevention (critical):** Always keep `sing-box[.exe]`, current executable (`HelmX[.exe]`), and any user-configured upstream proxy/VPN executables routed to `direct-out` *before* traffic and process rules. Keep `ip_is_private: true` → `direct-out` enabled by default.
- **Never run two TUN adapters together:** Users must disable TUN and System Proxy inside their upstream VPN/proxy client.
- **Release UAC manifest & icon:** `build.rs` uses `winresource` (under `#[cfg(windows)]`) to embed `assets/helmx.ico`, dynamic version info from `CARGO_PKG_VERSION`, and `requireAdministrator` for `release` builds (`asInvoker` for `debug`).
- **System tray & startup visibility:** Main window **must** open visibly first. Obtain the Win32 `HWND` directly via `raw_window_handle::HasWindowHandle` on `CreationContext`/`Frame` (never call `EnumWindows` + `GetWindowTextW` across threads, which deadlocks against the tray thread). On close (`X`), check `settings.close_behavior` (`Ask` / `MinimizeToTray` / `Exit`); `Ask` shows a modal dialog with `Remember my choice`.
  - **Windows:** `tray.rs` runs a dedicated Win32 thread with non-blocking `WM_UPDATE_TIP` tooltip updates and handles `TaskbarCreated`. Context menu provides `Open HelmX`, `Start TUN` / `Stop TUN`, checked `Mode: Whitelist` / `Mode: Blacklist`, and `Exit` via `TrayAction` + `drain_actions()`.
  - **Linux / macOS:** Uses `tray-icon` (`0.29.0`, `ksni` D-Bus backend on Linux to avoid GTK event-loop conflicts with `winit`; native `NSStatusItem` on macOS), with `MenuEvent::set_event_handler(Some(Arc::new(...)))` (`muda 0.22`) and `TrayIconEvent::set_event_handler`, polled via `tray.poll_events(ctx)` / `drain_actions()`, updated via `set_status(running, whitelist)` (`MenuItem::set_text`), and hidden via `tray.hide_main_window_ctx(ctx)` (`ViewportCommand::Visible`/`Minimized`/`Focus`). Other Unix targets use a clean stub (`is_supported() == false`).
- **Delayed startup update check:** Do **not** run `detect_sing_box_version` or spawn update checks in `HelmXApp::new`. Render frame 1 first, then after ~`300ms` trigger background `sing-box` auto-download (if missing) or update check (if `auto_check_updates` is enabled). Render update banners, progress bar (with percentage and byte counts), and errors at the **very top** of `header_panel`.
- **Logs hygiene:** Always set `NO_COLOR=1` and run `strip_ansi()` on `sing-box` output. Parse into structured `LogEntry` (`timestamp`, `level`, `message`, `clean_line`) with buffer cap `2000`, level filters (`ERROR` / `WARN` / `INFO` / `DEBUG`) with counters, search filter, clipboard copy, and `.log`/`.txt` export.

## 4. `sing-box` v1.12–1.14+ Config Conventions
- Keep `route.rules` ordering deterministic:
  1. `{ "action": "sniff" }`
  2. `{ "protocol": "dns", "action": "hijack-dns" }`
  3. `ip_is_private: true` → `direct-out` (when enabled)
  4. Loop-prevention exclusions (`process_name`) → `direct-out`
  5. Prioritized `traffic_rules` (Applications, Target Hosts, Target Ports, Protocol → `Proxy` / `Direct` / `Block`), evaluated top-to-bottom (all specified fields in a rule are ANDed together)
  6. Enabled `rule_set` rules (GeoIP / GeoSite `.srs` or `.json` → `Proxy` / `Direct` / `Block`), placed after explicit `traffic_rules` so manual overrides win
  7. Simple `ProcessRule` entries (`process_name` / `process_path`) matching `Whitelist` / `Blacklist`
  8. `route.final` (`direct-out` for `Whitelist`, `proxy-out` for `Blacklist`)
- **Rule sets (`route.rule_set`):**
  - Validate tag syntax (ASCII alphanumeric, `-`, `_`), non-empty URL/path (`http://`/`https://` for `Remote`), and uniqueness across enabled tags.
  - Auto-detect `format`: `"source"` when path/URL (before `?`/`#`) ends with `.json`, otherwise `"binary"` (`.srs`).
  - `Remote` sets emit `download_detour` (`"proxy-out"` when `use_proxy_for_download`, else `"direct-out"`) and optional `update_interval`.
  - Mirror into `dns.rules` only when `apply_to_dns == true` (default `true` for GeoSite presets, `false` for pure GeoIP sets).
- **TUN, IPv6, DNS strategy & log level:**
  - `tun_stack`: `Mixed` (`"mixed"`, default), `System` (`"system"`), `Gvisor` (`"gvisor"`).
  - `tun_mtu`: default `9000`, validated `1280..=9000`.
  - `enable_ipv6`: default `false` (`["172.19.0.1/30"]`); when `true`, adds `"fdfe:dcba:9876::1/126"` to `inbounds[0].address`.
  - `dns_strategy`: `PreferIpv4` (`"prefer_ipv4"`, default), `PreferIpv6`, `Ipv4Only`, `Ipv6Only`.
  - `log_level`: `CoreLogLevel` (`Debug`, `Info` default, `Warn`, `Error`) → `log.level`.
- **Upstream proxy, multi-proxy failover, kill switch & optional `clash_api`:**
  - `ProxyProtocol::Socks5` → `"type": "socks"` (`"version": "5"`); `ProxyProtocol::Http` → `"type": "http"`; `ProxyProtocol::Https` → `"type": "http"` with `"tls": { "enabled": true }`. Include `username`/`password` only when set (password without username fails validation).
  - **Additional proxies, `Manual Select` (`selector`) & `Auto-Failover` (`urltest`):** Validate each enabled `ProxyEndpoint` (ASCII `[a-zA-Z0-9_-]`, unique, non-reserved `direct-out`/`proxy-out`/`proxy-primary`/`block-out`, host/port/auth). When `enable_proxy_failover && !enabled_extra_proxies.is_empty()`, emit the primary proxy as `"proxy-primary"`, each enabled extra proxy as `ep.id`, and virtual `"proxy-out"` as `"type": "urltest"` (`interval: "1m"`, `tolerance: 150`, `idle_timeout: "30m"`, configurable `failover_test_url`). When failover is off and `active_proxy_id` selects an enabled extra proxy, emit `"proxy-primary"` + extras + virtual `"proxy-out"` as `"type": "selector"` (`default: active_proxy_id`). Otherwise emit the primary proxy directly as `"proxy-out"`.
  - **Per-rule `outbound_id`:** Supported on `TrafficRule`, `RuleSetConfig`, and `ProcessRule` (`Whitelist` mode, grouped by outbound via `BTreeMap`). Empty = default `"proxy-out"`; unknown/disabled targets fail validation.
  - **Optional Kill Switch (`enable_kill_switch`):** In `Whitelist` mode, appends `{ "action": "reject" }` after all rules so unmatched non-Direct traffic fails closed instead of falling back to `direct-out`. In `Blacklist` mode, `route.final` remains `"proxy-out"` and `UDP/443` (QUIC) is force-rejected on HTTP/HTTPS proxies. (Blocking while HelmX is closed requires an OS firewall: WFP / `nftables` / `pf`.)
  - Include outbound resilience defaults (`connect_timeout: "10s"`, `tcp_keep_alive: "30s"`, `tcp_keep_alive_interval: "10s"`) and DNS defaults (`timeout: "5s"`, `cache_capacity: 4096`, `optimistic: { enabled: true, timeout: "1h" }`).
  - Emit `experimental.clash_api` (`external_controller` + `secret`) **only** when `LiveApiConfig` is passed to `generate_singbox_config_with_api`.
- **Host & Port parsing (`config_gen.rs`):**
  - Split multi-item inputs on `;`, `,`, `\n`, `\r` (`Any` / `*` treated as match-all).
  - `Target Hosts`: exact domain → `domain`, `*.suffix` / `.suffix` / `*suffix` → `domain_suffix`, `*keyword*` → `domain_keyword`, IP → `ip_cidr` (`/32` or `/128`), CIDR → `ip_cidr`, IPv4 range (`a.b.c.d-e.f.g.h`) → minimal CIDRs, trailing IPv4 wildcard (`10.*.*.*`, `192.168.*.*`, `172.16.5.*`) → CIDR. Reject non-trailing IPv4 wildcards like `10.*.1.*`.
  - `Target Ports`: single ports → `port`, ranges (`start-end`) → `port_range` (`start:end`).
  - **OS-level `route_exclude_address`:** Configure explicit entries in **Settings & Exclusions** (`route_exclude_addresses`, Enter/`,`/`;`-separated IPv4/IPv6, CIDR, IPv4 ranges, trailing IPv4 wildcards; rejects domains, `/0`, and `172.19.0.0/30` overlap) and merge with `ip_cidr` entries from leading enabled `Direct` `traffic_rules` that have no `applications`, no `target_ports`, and `protocol == RuleProtocol::Any` into `inbounds[0].route_exclude_address` (auto-mirroring silently skips `/0` and `172.19.0.0/30` overlap, and stops once any enabled `Proxy` or `Block` rule is encountered so top-to-bottom priority is preserved).
- **DNS conventions (`sing-box 1.14.11`):**
  - **Proxy DNS (`proxy-dns`):** supports both **DoH** (`type: "https"`, default port `443`, default path `"/dns-query"`, `detour: "proxy-out"`) and **UDP** (`type: "udp"`, default port `53`, `detour: "proxy-out"`), with custom multi-server lists (`proxy_dns_server`, default `"1.1.1.1"`). Emits explicit `"domain_resolver": "direct-dns"` when `server` is a hostname (not an IP literal).
  - **Direct DNS (`direct-dns`):** supports custom multi-server lists (`direct_dns_server`, default `"8.8.8.8"`, optional `:port`).
  - Avoid `type: "local"` under TUN (`auto_route: true`) to prevent DNS loops.
  - Note: `sing-box 1.14.11` does **not** support DNS transport `type: "group"`. When multiple DNS servers are configured, emit sequential fallback rules using `action: "evaluate"` → `match_response: true, response_rcode: "NOERROR", action: "respond"` → final `action: "route"`.
  - Mirror domain matchers (`domain`, `domain_suffix`, `domain_keyword`) from enabled `Direct` / `Proxy` `traffic_rules` into `dns.rules`.
  - Set `route.auto_detect_interface: true`, `route.default_domain_resolver: "direct-dns"`, and `route.find_process: true`.

## 5. Crate API & UI Notes (Current Versions)
- **`eframe` / `egui 0.38.1`:** Implement `eframe::App::ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame)` (not `update`), use `egui::Panel::top(...)` / `egui::Panel::bottom(...)` (not `TopBottomPanel`), and use `egui::Id::unique(...)` (not deprecated `egui::Id::new(...)`).
- **`ureq 3.6.1`:** Even with feature `native-tls`, `TlsConfig` defaults to `Rustls`; **always** explicitly set `.tls_config(ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::NativeTls).build())` in `updater.rs`.
- **`sysinfo 0.40.5`:** `System::new()` returns `Result<System, Error>`.
- **`winresource 0.1.34`:** Embeds icon, version metadata, and UAC manifest in a single `.res` file.
- **UI input conventions:**
  - Keep `Process Rules` manual add box as a **single-line input** (`TextEdit::singleline`), supporting `,` / `;` splitting.
  - Use **bounded scrollable multi-line `textarea`** (`scrollable_multiline` / `scrollable_multiline_fill` wrapping `TextEdit::multiline` in `ScrollArea::vertical()`) for `Host & Port` rule fields (`Applications`, `Target Hosts`, `Target Ports`), `Proxy DNS servers`, `Direct DNS servers`, and `Route Exclude Addresses` so long lists never push controls off-screen.
  - **Resizable & persisted modal dialogs:** Form dialogs (`proxy_endpoint`, `process_rule`, `rule_set`, `traffic_rule`) use `modal_max_bounds`, `resolve_dialog_size`, `centered_default_pos`, and `maybe_save_dialog_size` with `.resizable(true)`, `.constrain_to(ctx.content_rect())`, a scrollable body, and a pinned `Save`/`Cancel` footer. In `Edit / New Traffic Rule`, extra vertical height is distributed across the three textareas (`Applications` 20%, `Target Hosts` 65%, `Target Ports` 15%). Sizes persist in `settings.dialog_sizes` (`BTreeMap<String, [u16; 2]>`, saved only when the pointer is released and size changes ≥ `4px`; ignored by `is_dirty()`). `Close HelmX` stays compact with `max_width`/`max_height`, wrapped prompt text, and `horizontal_wrapped` buttons.
  - Truncate long table values with `truncate_middle` + full monospace hover tooltip, and always wrap error/warning labels (`.wrap()`) so text is never clipped.
  - **Filtering & process lock conventions:**
    - `Process Rules` supports search (`rules_search`).
    - `Host & Port` supports search (`traffic_rules_search`), status/action filter (`TrafficRuleFilter`: `All`/`Proxy`/`Direct`/`Block`/`Disabled`), and `⤒`/`↑`/`↓`/`⤓` reordering (disabled while filtered so rule indices stay accurate).
    - `Connections` supports `Search`, a `Process:` dropdown (`collect_connection_process_counts`, case-insensitive grouping with active counts and keeping a locked process visible with `(0)` when idle), outbound filter (`ConnectionsFilter`: `All`/`Proxy`/`Direct`), `Lock`/`Unlock` button plus clickable process name (`connections_pinned_process: Option<String>`), a `● Locked:` summary banner with filtered connection count and transfer rates/totals, and a `Clear` button resetting search, outbound filter, and lock.
    - `Rule Sets` provides one-click presets (`+ Iran Bypass (GeoSite + GeoIP)`, `+ Block Ads`), `Save` (Remote → local cache) / `Update` (cached Local with `source_url`, amber-highlighted when outdated), `Browse...` for local files, and `Check Config`.
    - `Proxies` (first tab; auto-selected on launch when unconfigured) manages the primary proxy and all `extra_proxies` in one table with `Paste URI` (`parse_proxy_uri`), per-row `Test` and parallel `Test All`, `Edit`, `Copy`, `Del`, `Manual Select` vs `Auto-Failover (urltest)` toggle, and live `● Live` / `● Active now` status polled from `clash_api` (`/proxies/proxy-out` every `2s`). Header shows a compact active proxy summary with `Manage` and `Test`.
    - `Settings & Exclusions` **TUN & DNS** exposes `Stack`, `MTU` (inline `1280..=9000` validation), `Log level`, `DNS strategy`, `Enable IPv6 on TUN`, and `Enable Kill Switch`, plus a link (`Open Proxies Tab`) to manage proxies.
    - **Outbound selectors & table labels:** `render_outbound_selector` displays human-readable names with `host:port` (`Auto-Failover (fastest working)` only when failover is active with ≥1 enabled extra proxy, `Main Proxy (host:port)`, `<name_or_id> (host:port)` — hiding `proxy-primary` when failover is off). `Host & Port` and `Rule Sets` tables display `Proxy`, `Proxy (Auto)`, `Proxy (Main)`, or `Proxy (<name_or_id>)`. `Process Rules` keeps its table compact (read-only `Match By` and optional `Outbound` label in `Whitelist` mode when extra proxies or non-empty `outbound_id` exist, plus `Edit`/`Del`), editing `Enabled`, `Process name`, `Match by`, `Path` (`Browse...`), and `Outbound` inside the `Edit Process Rule` modal (`render_process_rule_dialog`).
  - **Glyphs:** Stick to ASCII text labels and simple symbols already supported by `egui`'s default font (`●`, `✓`, `✗`, `×`, `↑`, `↓`, `—`, `…`, `⤒`, `⤓`) rather than color emojis.
- **Cross-platform discipline:** Gate all Win32/Unix APIs with `#[cfg(windows)]` / `#[cfg(unix)]`. Never hardcode `.exe` extensions or `HelmXTun` outside `models.rs` helpers (`sing_box_binary_name()`, `default_tun_interface_name()`, `default_excluded_processes()`). On macOS, TUN interface names must match `utun[0-9]*`.
- **Windows batch scripts:** Avoid unescaped `)` inside `if/else (...)` blocks (use flat `goto` labels) and use `set /p "_=Press Enter to close..."` so scripts close only on Enter. Keep `.bat` files `CRLF` ASCII and `.sh` files `LF` UTF-8 without BOM.

## 6. Build, CI & Verification
Rust lives in `%USERPROFILE%\.cargo\bin` (add to `PATH` if missing).
```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo test
cargo build --release
```
Validate generated configs against the bundled core when modifying `config_gen.rs`:
```powershell
.\core\sing-box.exe check -c .\dist\config\singbox-runtime.json
```
Or run the OS-specific scripts (`setup-windows.bat` / `build-release-windows.bat`, `setup-linux.sh` / `build-release-linux.sh`, `setup-macos.sh` / `build-release-macos.sh`). Keep builds at **`0 warnings / 0 errors`** and all unit tests passing (currently **52 tests**).

- **GitHub Actions (`.github/workflows/release.yml`):**
  - Manual trigger only (`workflow_dispatch`) with `version`, `release_type` (`stable` / `prerelease` / `draft`), optional `changes`, optional `sing_box_version` override (defaults to `""` to auto-detect the latest `SagerNet/sing-box` release via GitHub API with `GH_TOKEN`, retries, and `jq`), `bundle_sing_box`, and `create_release`.
  - Linux runner installs `libayatana-appindicator3-dev` alongside GTK/X11/Wayland dev libraries (also in `setup-linux.sh`).
  - Always set `env: GIT_DEFAULT_HASH: sha256` because the GitHub repository uses **`object-format=sha256`**.
  - Matrix builds: `windows-x64` (`.zip` + `.exe`), `linux-x64` (`.deb` + `.tar.gz` + binary via `packaging/build-linux-deb.sh`), and a single combined `macos` job building both `macos-arm64` and `macos-x64` (`.dmg` + `.tar.gz` + binary via `packaging/build-macos-dmg.sh`, avoiding concurrent `macos-latest` ARM64 runner contention).
  - Keep bash packaging scripts compatible with macOS bash 3.2 (`set -u` safe empty-array expansion `${arr[@]+"${arr[@]}"}` and guarded `for arg in "$@"`).
  - Include retry loops for downloading `sing-box` archives on all runners.
  - Use `shell: pwsh` for cross-platform version stamping in `Cargo.toml`.

## 7. Git Hygiene
- **Never commit or push automatically without asking the user first.**
- Repository uses **`SHA-256`** object format (`--object-format=sha256`).
- Never commit `/target/`, `/dist/`, `/core/`, `/config/`, or `/logs/`.
- Never commit personal proxy credentials, server configs, or runtime logs.
