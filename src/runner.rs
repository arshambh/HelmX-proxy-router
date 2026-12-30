use crate::config_gen::{LiveApiConfig, generate_singbox_config_with_api};
use crate::job_object::{ChildJobObject, graceful_stop_child};
use crate::models::{
    AppSettings, find_sing_box_binary, runtime_config_path, sing_box_binary_name,
};
use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
    pub clean_line: String,
}

/// Strips ANSI CSI escape sequences (e.g. `\x1b[31m`, `\x1b[38;5;95m`, `\x1b[0m`).
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Parses a raw log line (from `sing-box` or HelmX's manager) into a clean `LogEntry`.
pub fn parse_log_entry(raw: &str) -> LogEntry {
    let clean = strip_ansi(raw).trim_end().to_string();

    // Format from sing-box:
    // "+0330 2026-12-27 16:25:19 ERROR [2844881999 5.0s] connection: ..."
    let parts: Vec<&str> = clean.splitn(5, ' ').collect();
    if parts.len() == 5
        && (parts[0].starts_with('+') || parts[0].starts_with('-'))
        && parts[1].contains('-')
        && parts[2].contains(':')
    {
        let level_opt = match parts[3].to_ascii_uppercase().as_str() {
            "ERROR" | "FATAL" | "PANIC" => Some(LogLevel::Error),
            "WARN" | "WARNING" => Some(LogLevel::Warn),
            "INFO" => Some(LogLevel::Info),
            "DEBUG" | "TRACE" => Some(LogLevel::Debug),
            _ => None,
        };
        if let Some(level) = level_opt {
            let timestamp = format!("{} {}", parts[1], parts[2]);
            let message = parts[4].trim().to_string();
            let clean_line = format!("{timestamp} {:<5} {message}", level.as_str());
            return LogEntry {
                timestamp,
                level,
                message,
                clean_line,
            };
        }
    }

    // Internal HelmX manager lines
    if let Some(rest) = clean.strip_prefix("[error]") {
        let message = rest.trim().to_string();
        return LogEntry {
            timestamp: String::new(),
            level: LogLevel::Error,
            clean_line: format!("ERROR {message}"),
            message,
        };
    }
    if let Some(rest) = clean.strip_prefix("[warn]") {
        let message = rest.trim().to_string();
        return LogEntry {
            timestamp: String::new(),
            level: LogLevel::Warn,
            clean_line: format!("WARN  {message}"),
            message,
        };
    }
    if let Some(rest) = clean.strip_prefix("[manager]") {
        let message = rest.trim().to_string();
        return LogEntry {
            timestamp: String::new(),
            level: LogLevel::Info,
            clean_line: format!("INFO  {message}"),
            message,
        };
    }

    // Fallback level detection
    let upper = clean.to_ascii_uppercase();
    let level = if upper.contains("ERROR") || upper.contains("FATAL") || upper.contains("PANIC") {
        LogLevel::Error
    } else if upper.contains("WARN") {
        LogLevel::Warn
    } else if upper.contains("DEBUG") || upper.contains("TRACE") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };

    LogEntry {
        timestamp: String::new(),
        level,
        message: clean.clone(),
        clean_line: clean,
    }
}

fn configure_background_command(cmd: &mut Command) {
    cmd.env("NO_COLOR", "1");
    // Prevent ERROR_INVALID_HANDLE (os error 6) when spawning from a GUI process
    // or after AttachConsole/FreeConsole invalidates inherited stdin.
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

/// On Windows, if a previous `sing-box` exited abruptly, a disconnected `SWD\Wintun\{GUID}`
/// ghost device can keep the TUN interface name reserved and trigger
/// `create adapter: Cannot create a file when that file already exists. | open existing adapter: Element not found.`
/// This removes ONLY disconnected Wintun devices whose registered Connection Name matches `tun_name`.
#[cfg(windows)]
fn cleanup_stale_wintun_adapters(tun_name: &str, logs: &Arc<Mutex<VecDeque<LogEntry>>>) {
    let target = tun_name.trim();
    if target.is_empty() {
        return;
    }

    let mut pnp = Command::new("pnputil");
    pnp.args(["/enum-devices", "/disconnected", "/class", "Net"]);
    configure_background_command(&mut pnp);
    let Ok(output) = pnp.output() else {
        return;
    };
    let text = String::from_utf8_lossy(&output.stdout);

    for instance_id in extract_disconnected_wintun_ids(&text) {
        let Some(guid) = instance_id.rsplit('\\').next() else {
            continue;
        };
        let reg_key = format!(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{guid}\Connection"
        );
        let mut reg = Command::new("reg");
        reg.args(["query", &reg_key, "/v", "Name"]);
        configure_background_command(&mut reg);
        let Ok(reg_out) = reg.output() else {
            continue;
        };
        let reg_text = String::from_utf8_lossy(&reg_out.stdout);
        let Some(name) = parse_reg_sz_value(&reg_text, "Name") else {
            continue;
        };
        if !name.eq_ignore_ascii_case(target) {
            continue;
        }

        let mut rm = Command::new("pnputil");
        rm.args(["/remove-device", &instance_id]);
        configure_background_command(&mut rm);
        if let Ok(rm_out) = rm.output() {
            if rm_out.status.success() {
                SingBoxRunner::push_log(
                    logs,
                    format!("[manager] Removed stale disconnected Wintun adapter '{name}' ({guid})."),
                );
            } else {
                SingBoxRunner::push_log(
                    logs,
                    format!("[warn] Failed to remove stale Wintun adapter '{name}' ({guid})."),
                );
            }
        }
    }
}

#[cfg(not(windows))]
fn cleanup_stale_wintun_adapters(_tun_name: &str, _logs: &Arc<Mutex<VecDeque<LogEntry>>>) {}

fn extract_disconnected_wintun_ids(pnputil_output: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in pnputil_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Instance ID:") {
            let id = rest.trim();
            if id.to_ascii_uppercase().starts_with("SWD\\WINTUN\\") {
                ids.push(id.to_string());
            }
        }
    }
    ids
}

fn parse_reg_sz_value(reg_output: &str, value_name: &str) -> Option<String> {
    for line in reg_output.lines() {
        let trimmed = line.trim();
        if let Some(after_name) = trimmed.strip_prefix(value_name) {
            let after_ws = after_name.trim_start();
            if let Some(rest) = after_ws.strip_prefix("REG_SZ") {
                let val = rest.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineState {
    Stopped,
    Running { pid: u32, core_path: PathBuf },
    Error(String),
}

pub struct SingBoxRunner {
    child: Option<Child>,
    job: Option<ChildJobObject>,
    state: EngineState,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    active_settings: Option<AppSettings>,
    active_api: Option<LiveApiConfig>,
}

impl SingBoxRunner {
    pub fn new() -> Self {
        Self {
            child: None,
            job: ChildJobObject::new().ok(),
            state: EngineState::Stopped,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            active_settings: None,
            active_api: None,
        }
    }

    pub fn active_api(&self) -> Option<&LiveApiConfig> {
        if self.is_running() {
            self.active_api.as_ref()
        } else {
            None
        }
    }

    pub fn state(&self) -> &EngineState {
        &self.state
    }

    pub fn is_running(&self) -> bool {
        matches!(self.state, EngineState::Running { .. })
    }

    pub fn is_dirty(&self, current: &AppSettings) -> bool {
        if !self.is_running() {
            return false;
        }
        let Some(active) = self.active_settings.as_ref() else {
            return false;
        };
        settings_affect_tun(active, current)
    }

    pub fn logs_snapshot(&self) -> Vec<LogEntry> {
        self.logs
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_logs(&self) {
        if let Ok(mut q) = self.logs.lock() {
            q.clear();
        }
    }

    pub fn clear_error(&mut self) {
        if matches!(self.state, EngineState::Error(_)) {
            self.state = EngineState::Stopped;
        }
    }

    fn push_log(logs: &Arc<Mutex<VecDeque<LogEntry>>>, line: String) {
        let entry = parse_log_entry(&line);
        if entry.message.is_empty() && entry.clean_line.is_empty() {
            return;
        }
        if let Ok(mut q) = logs.lock() {
            if q.len() >= MAX_LOG_LINES {
                q.pop_front();
            }
            q.push_back(entry);
        }
    }

    pub fn poll(&mut self) {
        if let Some(child) = self.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            self.child = None;
            self.active_settings = None;
            self.active_api = None;
            let msg = format!("sing-box exited with status: {status}");
            let prefix = if status.success() { "[manager]" } else { "[error]" };
            Self::push_log(&self.logs, format!("{prefix} {msg}"));
            self.state = if status.success() {
                EngineState::Stopped
            } else {
                EngineState::Error(msg)
            };
        }
    }

    pub fn check_config(&self, base_dir: &Path, settings: &AppSettings) -> Result<String, String> {
        let bin = sing_box_binary_name();
        let core_path = find_sing_box_binary(base_dir).ok_or_else(|| {
            format!("{bin} not found. Place it inside core/{bin} next to the app or on PATH.")
        })?;
        let cfg_path = Self::write_runtime_config(base_dir, settings, None)?;
        let mut cmd = Command::new(&core_path);
        cmd.args(["check", "-c"]).arg(&cfg_path);
        configure_background_command(&mut cmd);
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to run {bin} check: {e}"))?;

        if output.status.success() {
            Ok("Configuration is valid.".to_string())
        } else {
            let err = strip_ansi(&String::from_utf8_lossy(&output.stderr));
            let out = strip_ansi(&String::from_utf8_lossy(&output.stdout));
            Err(format!("Config check failed: {} {}", err.trim(), out.trim())
                .trim()
                .to_string())
        }
    }

    fn write_runtime_config(
        base_dir: &Path,
        settings: &AppSettings,
        live_api: Option<&LiveApiConfig>,
    ) -> Result<PathBuf, String> {
        let json = generate_singbox_config_with_api(settings, live_api)?;
        let cfg_path = runtime_config_path(base_dir);
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory: {e}"))?;
        }
        fs::write(&cfg_path, json)
            .map_err(|e| format!("Failed to write singbox-runtime.json: {e}"))?;
        Ok(cfg_path)
    }

    fn allocate_live_api(&self) -> Option<LiveApiConfig> {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => {
                Self::push_log(
                    &self.logs,
                    format!("[warn] Could not allocate loopback port for Live Connections: {e}"),
                );
                return None;
            }
        };
        let port = listener.local_addr().ok()?.port();
        drop(listener);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut h1 = RandomState::new().build_hasher();
        h1.write_u128(now);
        h1.write_u32(std::process::id());
        let mut h2 = RandomState::new().build_hasher();
        h2.write_u64(h1.finish());
        h2.write_u16(port);
        let secret = format!("{:016x}{:016x}", h1.finish(), h2.finish());

        Some(LiveApiConfig {
            addr: format!("127.0.0.1:{port}"),
            secret,
        })
    }

    pub fn start(&mut self, base_dir: &Path, settings: &AppSettings) -> Result<(), String> {
        let had_running = self.child.is_some();
        let stopped_gracefully = self.stop_internal();
        if had_running {
            // Give the OS (especially Windows Wintun) time to finish releasing the TUN adapter.
            let delay_ms = if stopped_gracefully { 350 } else { 1200 };
            thread::sleep(Duration::from_millis(delay_ms));
        }

        // Remove any disconnected ghost Wintun adapter holding the configured interface name.
        cleanup_stale_wintun_adapters(&settings.tun_interface_name, &self.logs);

        let bin = sing_box_binary_name();
        let core_path = find_sing_box_binary(base_dir).ok_or_else(|| {
            let msg = format!(
                "{bin} not found. Place it inside core/{bin} next to this executable or on PATH."
            );
            self.state = EngineState::Error(msg.clone());
            msg
        })?;

        let live_api = if settings.enable_live_monitor {
            self.allocate_live_api()
        } else {
            None
        };

        let cfg_path = match Self::write_runtime_config(base_dir, settings, live_api.as_ref()) {
            Ok(p) => p,
            Err(e) => {
                self.state = EngineState::Error(e.clone());
                return Err(e);
            }
        };

        // Validate before starting TUN.
        let mut check_cmd = Command::new(&core_path);
        check_cmd.args(["check", "-c"]).arg(&cfg_path);
        configure_background_command(&mut check_cmd);
        let check = check_cmd.output().map_err(|e| {
            let msg = format!("Failed to run {bin} check: {e}");
            self.state = EngineState::Error(msg.clone());
            msg
        })?;

        if !check.status.success() {
            let err_s = strip_ansi(&String::from_utf8_lossy(&check.stderr));
            let out_s = strip_ansi(&String::from_utf8_lossy(&check.stdout));
            let err = format!("sing-box config check failed: {} {}", err_s.trim(), out_s.trim())
                .trim()
                .to_string();
            Self::push_log(&self.logs, format!("[error] {err}"));
            self.state = EngineState::Error(err.clone());
            return Err(err);
        }

        Self::push_log(
            &self.logs,
            format!(
                "[manager] Starting {} with {}",
                core_path.display(),
                cfg_path.display()
            ),
        );

        let mut run_cmd = Command::new(&core_path);
        run_cmd
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_background_command(&mut run_cmd);
        let mut child = run_cmd.spawn().map_err(|e| {
            let msg = format!("Failed to start {bin}: {e}");
            self.state = EngineState::Error(msg.clone());
            msg
        })?;

        if let Some(job) = &self.job
            && let Err(e) = job.assign(&child)
        {
            Self::push_log(
                &self.logs,
                format!("[warn] Could not attach child to Job Object: {e}"),
            );
        }

        if let Some(stdout) = child.stdout.take() {
            let logs = Arc::clone(&self.logs);
            thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    Self::push_log(&logs, line);
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let logs = Arc::clone(&self.logs);
            thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    Self::push_log(&logs, line);
                }
            });
        }

        let pid = child.id();
        self.child = Some(child);
        self.active_settings = Some(settings.clone());
        self.active_api = live_api;
        self.state = EngineState::Running { pid, core_path };
        Ok(())
    }

    pub fn stop(&mut self) {
        let _ = self.stop_internal();
    }

    fn stop_internal(&mut self) -> bool {
        let mut graceful = true;
        if let Some(mut child) = self.child.take() {
            Self::push_log(&self.logs, "[manager] Stopping sing-box...".to_string());
            graceful = graceful_stop_child(&mut child);
            if graceful {
                Self::push_log(&self.logs, "[manager] sing-box stopped cleanly.".to_string());
            } else {
                Self::push_log(
                    &self.logs,
                    "[warn] sing-box did not exit gracefully and was force-stopped.".to_string(),
                );
            }
        }
        self.active_settings = None;
        self.active_api = None;
        if matches!(self.state, EngineState::Running { .. }) {
            self.state = EngineState::Stopped;
        }
        graceful
    }
}

fn settings_affect_tun(a: &AppSettings, b: &AppSettings) -> bool {
    a.proxy_host != b.proxy_host
        || a.proxy_port != b.proxy_port
        || a.proxy_protocol != b.proxy_protocol
        || a.proxy_username != b.proxy_username
        || a.proxy_password != b.proxy_password
        || a.active_proxy_id != b.active_proxy_id
        || a.extra_proxies != b.extra_proxies
        || a.enable_proxy_failover != b.enable_proxy_failover
        || a.failover_test_url != b.failover_test_url
        || a.enable_kill_switch != b.enable_kill_switch
        || a.routing_mode != b.routing_mode
        || a.dns_mode != b.dns_mode
        || a.proxy_dns_protocol != b.proxy_dns_protocol
        || a.proxy_dns_server != b.proxy_dns_server
        || a.direct_dns_server != b.direct_dns_server
        || a.bypass_private_ips != b.bypass_private_ips
        || a.route_exclude_addresses != b.route_exclude_addresses
        || a.block_quic_on_http != b.block_quic_on_http
        || a.tun_interface_name != b.tun_interface_name
        || a.tun_stack != b.tun_stack
        || a.tun_mtu != b.tun_mtu
        || a.enable_ipv6 != b.enable_ipv6
        || a.dns_strategy != b.dns_strategy
        || a.log_level != b.log_level
        || a.enable_live_monitor != b.enable_live_monitor
        || a.excluded_core_processes != b.excluded_core_processes
        || a.traffic_rules != b.traffic_rules
        || a.rules != b.rules
        || a.rule_sets != b.rule_sets
}

impl Drop for SingBoxRunner {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_sgr_and_256_color_codes() {
        let raw = "+0330 2026-12-27 16:25:19 \x1b[31mERROR\x1b[0m [\x1b[38;5;95m2844881999\x1b[0m 5.0s] connection failed";
        assert_eq!(
            strip_ansi(raw),
            "+0330 2026-12-27 16:25:19 ERROR [2844881999 5.0s] connection failed"
        );
    }

    #[test]
    fn parse_singbox_and_manager_log_entries() {
        let e1 = parse_log_entry(
            "+0330 2026-12-27 16:25:19 \x1b[31mERROR\x1b[0m [\x1b[38;5;95m2844881999\x1b[0m 5.0s] dial timeout",
        );
        assert_eq!(e1.level, LogLevel::Error);
        assert_eq!(e1.timestamp, "2026-12-27 16:25:19");
        assert_eq!(e1.message, "[2844881999 5.0s] dial timeout");

        let e2 = parse_log_entry(
            "+0330 2026-12-27 16:25:23 \x1b[36mINFO\x1b[0m [\x1b[38;5;225m838925521\x1b[0m 0ms] router: ok",
        );
        assert_eq!(e2.level, LogLevel::Info);
        assert!(!e2.clean_line.contains('\x1b'));

        let e3 = parse_log_entry("[warn] something degraded");
        assert_eq!(e3.level, LogLevel::Warn);
        assert_eq!(e3.message, "something degraded");
    }

    #[test]
    fn extract_disconnected_wintun_ids_and_reg_name() {
        let sample = "\
Instance ID:                SWD\\Wintun\\{59347B8D-8151-9F0A-F724-EE765A04BC36}\n\
Device Description:         sing-tun Tunnel\n\
Status:                     Disconnected\n\
Instance ID:                PCI\\VEN_8086&DEV_15F3\\0000\n\
";
        assert_eq!(
            extract_disconnected_wintun_ids(sample),
            vec!["SWD\\Wintun\\{59347B8D-8151-9F0A-F724-EE765A04BC36}".to_string()]
        );

        let reg = "\
HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\{59347B8D-8151-9F0A-F724-EE765A04BC36}\\Connection\n\
    Name    REG_SZ    HelmXTun\n\
";
        assert_eq!(parse_reg_sz_value(reg, "Name").as_deref(), Some("HelmXTun"));
    }

    #[test]
    fn is_dirty_ignores_ui_only_settings_and_detects_runtime_changes() {
        let mut runner = SingBoxRunner::new();
        let mut base = AppSettings::default();
        base.proxy_host = "127.0.0.1".into();
        base.proxy_port = 1080;
        runner.active_settings = Some(base.clone());
        runner.state = EngineState::Running {
            pid: 1234,
            core_path: PathBuf::from("sing-box"),
        };

        // UI-only changes must not mark TUN as pending restart.
        let mut ui_only = base.clone();
        ui_only.auto_check_updates = !base.auto_check_updates;
        ui_only.close_behavior = crate::models::CloseBehavior::MinimizeToTray;
        ui_only
            .dialog_sizes
            .insert("traffic_rule".to_string(), [720, 560]);
        assert!(!runner.is_dirty(&ui_only));

        // Credential, protocol, and rule changes must mark TUN as pending restart.
        let mut auth_changed = base.clone();
        auth_changed.proxy_password = "new".into();
        assert!(runner.is_dirty(&auth_changed));

        let mut proto_changed = base.clone();
        proto_changed.proxy_protocol = crate::models::ProxyProtocol::Https;
        assert!(runner.is_dirty(&proto_changed));

        // Stopped runner is never dirty.
        runner.state = EngineState::Stopped;
        assert!(!runner.is_dirty(&auth_changed));
    }
}
