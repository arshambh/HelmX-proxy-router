use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutingMode {
    /// Only listed enabled processes go through the proxy; all others go direct.
    Whitelist,
    /// All processes go through the proxy except listed enabled processes (which go direct).
    Blacklist,
}

impl Default for RoutingMode {
    fn default() -> Self {
        Self::Whitelist
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyProtocol {
    Socks5,
    Http,
    Https,
}

impl Default for ProxyProtocol {
    fn default() -> Self {
        Self::Socks5
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchBy {
    Name,
    FullPath,
}

impl Default for MatchBy {
    fn default() -> Self {
        Self::Name
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsMode {
    /// Route DNS through direct DNS server.
    Direct,
    /// Route DNS through upstream proxy (DoH over TCP or UDP).
    Proxy,
}

impl Default for DnsMode {
    fn default() -> Self {
        Self::Proxy
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyDnsProtocol {
    /// DNS over HTTPS (`https://1.1.1.1/dns-query` over TCP/443). Works even when UDP is unsupported.
    Doh,
    /// Plain UDP DNS (`1.1.1.1:53`). Requires UDP support on the upstream proxy.
    Udp,
}

impl Default for ProxyDnsProtocol {
    fn default() -> Self {
        Self::Doh
    }
}

pub fn default_direct_dns_server() -> String {
    "8.8.8.8".to_string()
}

pub fn default_proxy_dns_server() -> String {
    "1.1.1.1".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseBehavior {
    Ask,
    MinimizeToTray,
    Exit,
}

impl Default for CloseBehavior {
    fn default() -> Self {
        Self::Ask
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

impl Default for RuleAction {
    fn default() -> Self {
        Self::Proxy
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleProtocol {
    Any,
    Tcp,
    Udp,
}

impl Default for RuleProtocol {
    fn default() -> Self {
        Self::Any
    }
}

/// Traffic rule matching applications, target hosts, ports, and protocol.
/// Empty matcher strings match "Any". Evaluated top-to-bottom (first match wins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficRule {
    pub enabled: bool,
    pub name: String,
    /// Semicolon/comma-separated executable names or full paths; empty = Any.
    pub applications: String,
    /// Semicolon/comma-separated domains, *.suffix, *keyword*, IPs, or CIDRs; empty = Any.
    pub target_hosts: String,
    /// Semicolon/comma-separated single ports or ranges (e.g. "80; 443; 8000-9000"); empty = Any.
    pub target_ports: String,
    pub protocol: RuleProtocol,
    pub action: RuleAction,
    /// Optional outbound endpoint ID for `RuleAction::Proxy`. Empty uses default `proxy-out`.
    #[serde(default)]
    pub outbound_id: String,
}

impl Default for TrafficRule {
    fn default() -> Self {
        Self {
            enabled: true,
            name: String::new(),
            applications: String::new(),
            target_hosts: String::new(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Proxy,
            outbound_id: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRule {
    pub enabled: bool,
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub match_by: MatchBy,
    /// Optional outbound endpoint ID used in `Whitelist` mode. Empty uses default `proxy-out`.
    #[serde(default)]
    pub outbound_id: String,
}

impl ProcessRule {
    pub fn display_key(&self) -> String {
        match self.match_by {
            MatchBy::FullPath => self
                .path
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&self.name)
                .to_lowercase(),
            MatchBy::Name => self.name.to_lowercase(),
        }
    }
}

pub fn default_enable_live_monitor() -> bool {
    true
}

pub fn default_failover_test_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}

/// Additional upstream proxy endpoint usable for per-rule routing or `urltest` failover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyEndpoint {
    pub enabled: bool,
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
    pub username: String,
    pub password: String,
}

impl Default for ProxyEndpoint {
    fn default() -> Self {
        Self {
            enabled: true,
            id: String::new(),
            name: String::new(),
            host: String::new(),
            port: 0,
            protocol: ProxyProtocol::Socks5,
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CoreLogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl Default for CoreLogLevel {
    fn default() -> Self {
        Self::Info
    }
}

impl CoreLogLevel {
    pub fn as_singbox_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Debug => "Debug",
            Self::Info => "Info",
            Self::Warn => "Warn",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunStack {
    Mixed,
    System,
    Gvisor,
}

impl Default for TunStack {
    fn default() -> Self {
        Self::Mixed
    }
}

impl TunStack {
    pub fn as_singbox_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::System => "system",
            Self::Gvisor => "gvisor",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Mixed => "Mixed (default)",
            Self::System => "System",
            Self::Gvisor => "gVisor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsStrategy {
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl Default for DnsStrategy {
    fn default() -> Self {
        Self::PreferIpv4
    }
}

impl DnsStrategy {
    pub fn as_singbox_str(self) -> &'static str {
        match self {
            Self::PreferIpv4 => "prefer_ipv4",
            Self::PreferIpv6 => "prefer_ipv6",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::PreferIpv4 => "Prefer IPv4",
            Self::PreferIpv6 => "Prefer IPv6",
            Self::Ipv4Only => "IPv4 Only",
            Self::Ipv6Only => "IPv6 Only",
        }
    }
}

pub fn default_tun_mtu() -> u16 {
    9000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleSetSourceType {
    Remote,
    Local,
}

impl Default for RuleSetSourceType {
    fn default() -> Self {
        Self::Remote
    }
}

pub fn default_rule_set_update_interval() -> String {
    "1d".to_string()
}

/// sing-box `route.rule_set` entry (`.srs` binary or `.json` source GeoIP/GeoSite rules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSetConfig {
    pub enabled: bool,
    pub tag: String,
    pub name: String,
    pub source_type: RuleSetSourceType,
    pub path_or_url: String,
    pub action: RuleAction,
    pub use_proxy_for_download: bool,
    pub apply_to_dns: bool,
    #[serde(default = "default_rule_set_update_interval")]
    pub update_interval: String,
    /// Original remote URL preserved when a rule set is downloaded locally.
    #[serde(default)]
    pub source_url: String,
    /// HTTP ETag captured when downloaded locally (for update checks).
    #[serde(default)]
    pub remote_etag: String,
    /// HTTP Last-Modified header captured when downloaded locally.
    #[serde(default)]
    pub remote_last_modified: String,
    /// Optional outbound endpoint ID for `RuleAction::Proxy`. Empty uses default `proxy-out`.
    #[serde(default)]
    pub outbound_id: String,
}

impl Default for RuleSetConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tag: String::new(),
            name: String::new(),
            source_type: RuleSetSourceType::Remote,
            path_or_url: String::new(),
            action: RuleAction::Direct,
            use_proxy_for_download: true,
            apply_to_dns: true,
            update_interval: default_rule_set_update_interval(),
            source_url: String::new(),
            remote_etag: String::new(),
            remote_last_modified: String::new(),
            outbound_id: String::new(),
        }
    }
}

pub fn preset_iran_geosite() -> RuleSetConfig {
    RuleSetConfig {
        enabled: true,
        tag: "geosite-ir".to_string(),
        name: "Iran Domains (GeoSite)".to_string(),
        source_type: RuleSetSourceType::Remote,
        path_or_url: "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs".to_string(),
        action: RuleAction::Direct,
        use_proxy_for_download: true,
        apply_to_dns: true,
        update_interval: "1d".to_string(),
        ..Default::default()
    }
}

pub fn preset_iran_geoip() -> RuleSetConfig {
    RuleSetConfig {
        enabled: true,
        tag: "geoip-ir".to_string(),
        name: "Iran IPs (GeoIP)".to_string(),
        source_type: RuleSetSourceType::Remote,
        path_or_url: "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs".to_string(),
        action: RuleAction::Direct,
        use_proxy_for_download: true,
        apply_to_dns: false,
        update_interval: "1d".to_string(),
        ..Default::default()
    }
}

pub fn preset_block_ads() -> RuleSetConfig {
    RuleSetConfig {
        enabled: true,
        tag: "geosite-ads".to_string(),
        name: "Block Ads (GeoSite)".to_string(),
        source_type: RuleSetSourceType::Remote,
        path_or_url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs".to_string(),
        action: RuleAction::Block,
        use_proxy_for_download: true,
        apply_to_dns: true,
        update_interval: "7d".to_string(),
        ..Default::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesOnlyExport {
    #[serde(default)]
    pub traffic_rules: Vec<TrafficRule>,
    #[serde(default)]
    pub rules: Vec<ProcessRule>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSetConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedData {
    Full(Box<AppSettings>),
    RulesOnly(RulesOnlyExport),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyUri {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

fn percent_decode_userinfo(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses a proxy URI like `socks5://user:pass@127.0.0.1:10808`, `http://host:8080`,
/// or `https://[2001:db8::1]:8443` into structured fields.
pub fn parse_proxy_uri(raw: &str) -> Result<ParsedProxyUri, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Proxy URI cannot be empty.".to_string());
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "Proxy URI must start with socks5://, http://, or https://.".to_string())?;
    let protocol = match scheme.to_ascii_lowercase().as_str() {
        "socks5" | "socks5h" | "socks" => ProxyProtocol::Socks5,
        "http" => ProxyProtocol::Http,
        "https" => ProxyProtocol::Https,
        other => {
            return Err(format!(
                "Unsupported proxy protocol '{other}'. Use socks5://, http://, or https://."
            ));
        }
    };

    let without_path = rest.split(['/', '?', '#']).next().unwrap_or(rest).trim();
    if without_path.is_empty() {
        return Err("Proxy URI is missing host and port.".to_string());
    }

    let (username, password, hostport) = match without_path.rsplit_once('@') {
        Some((auth, hp)) => match auth.split_once(':') {
            Some((u, p)) => (
                percent_decode_userinfo(u),
                percent_decode_userinfo(p),
                hp.trim(),
            ),
            None => (percent_decode_userinfo(auth), String::new(), hp.trim()),
        },
        None => (String::new(), String::new(), without_path),
    };

    if !password.is_empty() && username.trim().is_empty() {
        return Err("Proxy username is required when password is set.".to_string());
    }

    let (host, port_str) = if let Some(after_open) = hostport.strip_prefix('[') {
        let (h, after_close) = after_open
            .split_once(']')
            .ok_or_else(|| "Invalid IPv6 address in proxy URI.".to_string())?;
        let p = after_close
            .strip_prefix(':')
            .ok_or_else(|| "Proxy URI must include a port (e.g. :10808).".to_string())?;
        (h.trim().to_string(), p.trim())
    } else {
        let (h, p) = hostport
            .rsplit_once(':')
            .ok_or_else(|| "Proxy URI must include a port (e.g. :10808).".to_string())?;
        (h.trim().to_string(), p.trim())
    };

    if host.is_empty() {
        return Err("Proxy host cannot be empty.".to_string());
    }
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("Invalid proxy port '{port_str}' (expected 1-65535)."))?;

    Ok(ParsedProxyUri {
        protocol,
        host,
        port,
        username,
        password,
    })
}

pub fn export_settings_json(
    settings: &AppSettings,
    include_credentials: bool,
) -> Result<String, String> {
    let mut snapshot = settings.clone();
    if !include_credentials {
        snapshot.proxy_username.clear();
        snapshot.proxy_password.clear();
        for ep in &mut snapshot.extra_proxies {
            ep.username.clear();
            ep.password.clear();
        }
    }
    serde_json::to_string_pretty(&snapshot)
        .map_err(|e| format!("Failed to serialize settings: {e}"))
}

pub fn export_rules_only_json(settings: &AppSettings) -> Result<String, String> {
    let payload = RulesOnlyExport {
        traffic_rules: settings.traffic_rules.clone(),
        rules: settings.rules.clone(),
        rule_sets: settings.rule_sets.clone(),
    };
    serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("Failed to serialize rules: {e}"))
}

pub fn parse_import_json(raw: &str) -> Result<ImportedData, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid JSON file: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "Import file must contain a JSON object.".to_string())?;

    if obj.contains_key("proxy_host")
        || obj.contains_key("routing_mode")
        || obj.contains_key("tun_interface_name")
        || obj.contains_key("dns_mode")
    {
        let mut settings: AppSettings = serde_json::from_value(value)
            .map_err(|e| format!("Invalid HelmX settings JSON: {e}"))?;
        migrate_legacy_names(&mut settings);
        return Ok(ImportedData::Full(Box::new(settings)));
    }

    if obj.contains_key("rules") || obj.contains_key("traffic_rules") || obj.contains_key("rule_sets") {
        let rules_only: RulesOnlyExport = serde_json::from_value(value)
            .map_err(|e| format!("Invalid HelmX rules JSON: {e}"))?;
        return Ok(ImportedData::RulesOnly(rules_only));
    }

    Err("JSON file does not contain HelmX settings or rules.".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub proxy_host: String,
    pub proxy_port: u16,
    pub proxy_protocol: ProxyProtocol,
    pub proxy_username: String,
    pub proxy_password: String,
    /// Active default proxy ID in Manual Select mode (`""` or `"proxy-primary"` = Main proxy).
    #[serde(default)]
    pub active_proxy_id: String,
    #[serde(default)]
    pub extra_proxies: Vec<ProxyEndpoint>,
    #[serde(default)]
    pub enable_proxy_failover: bool,
    #[serde(default = "default_failover_test_url")]
    pub failover_test_url: String,
    #[serde(default)]
    pub enable_kill_switch: bool,
    #[serde(default)]
    pub start_on_login: bool,
    #[serde(default)]
    pub auto_start_tun: bool,
    pub routing_mode: RoutingMode,
    pub dns_mode: DnsMode,
    pub proxy_dns_protocol: ProxyDnsProtocol,
    #[serde(default = "default_proxy_dns_server")]
    pub proxy_dns_server: String,
    #[serde(default = "default_direct_dns_server")]
    pub direct_dns_server: String,
    pub bypass_private_ips: bool,
    pub route_exclude_addresses: String,
    pub block_quic_on_http: bool,
    pub tun_interface_name: String,
    #[serde(default)]
    pub tun_stack: TunStack,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
    #[serde(default)]
    pub enable_ipv6: bool,
    #[serde(default)]
    pub dns_strategy: DnsStrategy,
    #[serde(default)]
    pub log_level: CoreLogLevel,
    #[serde(default = "default_enable_live_monitor")]
    pub enable_live_monitor: bool,
    pub close_behavior: CloseBehavior,
    pub auto_check_updates: bool,
    pub excluded_core_processes: Vec<String>,
    pub traffic_rules: Vec<TrafficRule>,
    pub rules: Vec<ProcessRule>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSetConfig>,
    /// Saved modal dialog sizes (`[width, height]` in logical pixels, UI-only).
    #[serde(default)]
    pub dialog_sizes: BTreeMap<String, [u16; 2]>,
}

impl AppSettings {
    pub fn has_proxy_auth(&self) -> bool {
        !self.proxy_username.trim().is_empty() || !self.proxy_password.is_empty()
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            proxy_host: String::new(),
            proxy_port: 0,
            proxy_protocol: ProxyProtocol::Socks5,
            proxy_username: String::new(),
            proxy_password: String::new(),
            active_proxy_id: String::new(),
            extra_proxies: Vec::new(),
            enable_proxy_failover: false,
            failover_test_url: default_failover_test_url(),
            enable_kill_switch: false,
            start_on_login: false,
            auto_start_tun: false,
            routing_mode: RoutingMode::Whitelist,
            dns_mode: DnsMode::Proxy,
            proxy_dns_protocol: ProxyDnsProtocol::Doh,
            proxy_dns_server: default_proxy_dns_server(),
            direct_dns_server: default_direct_dns_server(),
            bypass_private_ips: true,
            route_exclude_addresses: String::new(),
            block_quic_on_http: true,
            tun_interface_name: default_tun_interface_name().to_string(),
            tun_stack: TunStack::default(),
            tun_mtu: default_tun_mtu(),
            enable_ipv6: false,
            dns_strategy: DnsStrategy::default(),
            log_level: CoreLogLevel::default(),
            enable_live_monitor: default_enable_live_monitor(),
            close_behavior: CloseBehavior::Ask,
            auto_check_updates: true,
            excluded_core_processes: default_excluded_processes(),
            traffic_rules: Vec::new(),
            rules: Vec::new(),
            rule_sets: Vec::new(),
            dialog_sizes: BTreeMap::new(),
        }
    }
}

pub fn sing_box_binary_name() -> &'static str {
    if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    }
}

pub fn default_tun_interface_name() -> &'static str {
    if cfg!(target_os = "macos") {
        // macOS requires TUN interface names matching `utun[0-9]*`.
        "utun9"
    } else if cfg!(target_os = "linux") {
        // Linux interface names are limited to 15 bytes.
        "helmx0"
    } else {
        "HelmXTun"
    }
}

pub fn default_excluded_processes() -> Vec<String> {
    let mut list = vec![sing_box_binary_name().to_string()];
    if let Ok(exe) = std::env::current_exe()
        && let Some(file_name) = exe.file_name().and_then(|s| s.to_str())
    {
        let current = file_name.to_string();
        if !list.iter().any(|p| p.eq_ignore_ascii_case(&current)) {
            list.push(current);
        }
    }
    list
}

#[cfg(any(target_os = "macos", test))]
fn macos_app_contents_dir(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    let ext = app_dir.extension()?.to_str()?;
    if !ext.eq_ignore_ascii_case("app") {
        return None;
    }
    Some(contents_dir.to_path_buf())
}

#[cfg(any(target_os = "macos", test))]
fn macos_user_data_dir(
    env_data_dir: Option<&str>,
    sudo_user: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    if let Some(dir) = env_data_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(user) = sudo_user
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "root")
    {
        return Some(
            PathBuf::from("/Users")
                .join(user)
                .join("Library")
                .join("Application Support")
                .join("HelmX"),
        );
    }
    let home_dir = home.map(str::trim).filter(|s| !s.is_empty())?;
    Some(
        PathBuf::from(home_dir)
            .join("Library")
            .join("Application Support")
            .join("HelmX"),
    )
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_system_install(exe_path: &Path) -> bool {
    exe_path.starts_with("/opt/helmx")
        || exe_path.starts_with("/usr/lib/helmx")
        || exe_path.starts_with("/usr/local/lib/helmx")
}

#[cfg(any(target_os = "linux", test))]
fn linux_user_data_dir(
    env_data_dir: Option<&str>,
    sudo_user: Option<&str>,
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    if let Some(dir) = env_data_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(user) = sudo_user
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "root")
    {
        return Some(
            PathBuf::from("/home")
                .join(user)
                .join(".local")
                .join("share")
                .join("helmx"),
        );
    }
    if let Some(xdg) = xdg_data_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg).join("helmx"));
    }
    let home_dir = home.map(str::trim).filter(|s| !s.is_empty())?;
    Some(
        PathBuf::from(home_dir)
            .join(".local")
            .join("share")
            .join("helmx"),
    )
}

pub fn app_base_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(exe) = std::env::current_exe()
            && macos_app_contents_dir(&exe).is_some()
        {
            let env_data = std::env::var("HELMX_DATA_DIR").ok();
            let sudo_user = std::env::var("SUDO_USER").ok();
            let home = std::env::var("HOME").ok();
            if let Some(data_dir) = macos_user_data_dir(
                env_data.as_deref(),
                sudo_user.as_deref(),
                home.as_deref(),
            ) {
                return data_dir;
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let env_data = std::env::var("HELMX_DATA_DIR").ok();
        let is_installed = std::env::current_exe()
            .ok()
            .is_some_and(|exe| is_linux_system_install(&exe));
        if is_installed || env_data.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            let sudo_user = std::env::var("SUDO_USER").ok();
            let xdg = std::env::var("XDG_DATA_HOME").ok();
            let home = std::env::var("HOME").ok();
            if let Some(data_dir) = linux_user_data_dir(
                env_data.as_deref(),
                sudo_user.as_deref(),
                xdg.as_deref(),
                home.as_deref(),
            ) {
                return data_dir;
            }
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn settings_path(base_dir: &Path) -> PathBuf {
    base_dir.join("config").join("rules.json")
}

pub fn runtime_config_path(base_dir: &Path) -> PathBuf {
    base_dir.join("config").join("singbox-runtime.json")
}

pub fn rule_sets_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("config").join("rule-sets")
}

pub fn find_sing_box_binary(base_dir: &Path) -> Option<PathBuf> {
    let bin = sing_box_binary_name();
    let mut candidates = vec![
        base_dir.join("core").join(bin),
        base_dir.join(bin),
        PathBuf::from("core").join(bin),
        PathBuf::from(bin),
    ];
    #[cfg(target_os = "macos")]
    if let Ok(exe) = std::env::current_exe()
        && let Some(contents_dir) = macos_app_contents_dir(&exe)
    {
        candidates.push(contents_dir.join("Resources").join("core").join(bin));
    }
    #[cfg(target_os = "linux")]
    {
        candidates.push(PathBuf::from("/opt/helmx/core").join(bin));
    }
    // Helpful when running `cargo run` from target/debug or target/release
    candidates.push(base_dir.join("..").join("..").join("core").join(bin));
    if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
        return Some(found);
    }

    // Fall back to searching PATH (useful on Linux/macOS package installs).
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn migrate_legacy_names(settings: &mut AppSettings) {
    let mut updated = Vec::with_capacity(settings.excluded_core_processes.len());
    for name in settings.excluded_core_processes.drain(..) {
        let normalized = match name.as_str() {
            "helmx.exe" => "HelmX.exe".to_string(),
            "helmx" => "HelmX".to_string(),
            _ => name,
        };
        if !updated.iter().any(|existing: &String| existing == &normalized) {
            updated.push(normalized);
        }
    }
    settings.excluded_core_processes = updated;
}

pub fn load_settings(base_dir: &Path) -> AppSettings {
    let path = settings_path(base_dir);
    if !path.is_file() {
        return AppSettings::default();
    }
    match fs::read_to_string(&path) {
        Ok(text) => {
            let mut settings = serde_json::from_str::<AppSettings>(&text).unwrap_or_default();
            migrate_legacy_names(&mut settings);
            settings
        }
        Err(_) => AppSettings::default(),
    }
}

pub fn save_settings(base_dir: &Path, settings: &AppSettings) -> Result<PathBuf, String> {
    let path = settings_path(base_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create config directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Failed to write temp settings: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Failed to save settings: {e}"))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_legacy_helmx_exclusion_names_and_deduplicate() {
        let mut settings = AppSettings {
            excluded_core_processes: vec![
                "sing-box.exe".to_string(),
                "helmx.exe".to_string(),
                "HelmX.exe".to_string(),
                "helmx".to_string(),
            ],
            ..Default::default()
        };
        migrate_legacy_names(&mut settings);
        assert_eq!(
            settings.excluded_core_processes,
            vec!["sing-box.exe", "HelmX.exe", "HelmX"]
        );
    }

    #[test]
    fn detects_macos_app_bundle_contents_dir() {
        let bundled = Path::new("/Applications/HelmX.app/Contents/MacOS/HelmX-bin");
        assert_eq!(
            macos_app_contents_dir(bundled),
            Some(PathBuf::from("/Applications/HelmX.app/Contents"))
        );

        let standalone = Path::new("/usr/local/bin/HelmX");
        assert_eq!(macos_app_contents_dir(standalone), None);
    }

    #[test]
    fn resolves_macos_user_data_dir_priority() {
        assert_eq!(
            macos_user_data_dir(
                Some("/custom/HelmX"),
                Some("alice"),
                Some("/var/root")
            ),
            Some(PathBuf::from("/custom/HelmX"))
        );
        assert_eq!(
            macos_user_data_dir(None, Some("alice"), Some("/var/root")),
            Some(PathBuf::from("/Users/alice/Library/Application Support/HelmX"))
        );
        assert_eq!(
            macos_user_data_dir(None, Some("root"), Some("/var/root")),
            Some(PathBuf::from("/var/root/Library/Application Support/HelmX"))
        );
    }

    #[test]
    fn detects_linux_system_install_and_user_data_dir() {
        assert!(is_linux_system_install(Path::new("/opt/helmx/HelmX")));
        assert!(!is_linux_system_install(Path::new("/home/alice/dist/HelmX")));

        assert_eq!(
            linux_user_data_dir(
                Some("/custom/helmx"),
                Some("alice"),
                Some("/root/.local/share"),
                Some("/root")
            ),
            Some(PathBuf::from("/custom/helmx"))
        );
        assert_eq!(
            linux_user_data_dir(
                None,
                Some("alice"),
                Some("/root/.local/share"),
                Some("/root")
            ),
            Some(PathBuf::from("/home/alice/.local/share/helmx"))
        );
        assert_eq!(
            linux_user_data_dir(None, None, Some("/home/bob/data"), Some("/home/bob")),
            Some(PathBuf::from("/home/bob/data/helmx"))
        );
        assert_eq!(
            linux_user_data_dir(None, Some("root"), None, Some("/root")),
            Some(PathBuf::from("/root/.local/share/helmx"))
        );
    }

    #[test]
    fn export_and_import_strip_credentials_by_default_and_detect_format() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 1080;
        settings.proxy_username = "alice".into();
        settings.proxy_password = "secret".into();
        settings.rules.push(ProcessRule {
            enabled: true,
            name: "Code.exe".into(),
            path: None,
            match_by: MatchBy::Name,
            outbound_id: String::new(),
        });

        let redacted = export_settings_json(&settings, false).unwrap();
        match parse_import_json(&redacted).unwrap() {
            ImportedData::Full(s) => {
                assert_eq!(s.proxy_username, "");
                assert_eq!(s.proxy_password, "");
                assert_eq!(s.rules.len(), 1);
            }
            _ => panic!("expected full settings"),
        }

        let with_creds = export_settings_json(&settings, true).unwrap();
        match parse_import_json(&with_creds).unwrap() {
            ImportedData::Full(s) => assert_eq!(s.proxy_password, "secret"),
            _ => panic!("expected full settings"),
        }

        let rules_json = export_rules_only_json(&settings).unwrap();
        match parse_import_json(&rules_json).unwrap() {
            ImportedData::RulesOnly(r) => assert_eq!(r.rules.len(), 1),
            _ => panic!("expected rules-only payload"),
        }

        assert!(parse_import_json(r#"{"foo":"bar"}"#).is_err());
    }

    #[test]
    fn old_settings_json_defaults_new_tun_and_rule_set_fields() {
        let legacy = r#"{
            "proxy_host": "127.0.0.1",
            "proxy_port": 10808,
            "routing_mode": "Whitelist",
            "rules": []
        }"#;
        let parsed: AppSettings = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.tun_stack, TunStack::Mixed);
        assert_eq!(parsed.tun_mtu, 9000);
        assert!(!parsed.enable_ipv6);
        assert_eq!(parsed.dns_strategy, DnsStrategy::PreferIpv4);
        assert_eq!(parsed.log_level, CoreLogLevel::Info);
        assert!(parsed.rule_sets.is_empty());
    }

    #[test]
    fn parse_proxy_uri_handles_schemes_auth_ipv6_and_validation() {
        let s5 = parse_proxy_uri("socks5h://alice:p%40ss%3A1@127.0.0.1:10808/").unwrap();
        assert_eq!(s5.protocol, ProxyProtocol::Socks5);
        assert_eq!(s5.host, "127.0.0.1");
        assert_eq!(s5.port, 10808);
        assert_eq!(s5.username, "alice");
        assert_eq!(s5.password, "p@ss:1");

        let https = parse_proxy_uri("https://[2001:db8::1]:8443").unwrap();
        assert_eq!(https.protocol, ProxyProtocol::Https);
        assert_eq!(https.host, "2001:db8::1");
        assert_eq!(https.port, 8443);
        assert!(https.username.is_empty());

        let http = parse_proxy_uri("http://proxy.example.com:8080").unwrap();
        assert_eq!(http.protocol, ProxyProtocol::Http);
        assert_eq!(http.host, "proxy.example.com");
        assert_eq!(http.port, 8080);

        assert!(parse_proxy_uri("ftp://1.2.3.4:21").is_err());
        assert!(parse_proxy_uri("127.0.0.1:1080").is_err());
        assert!(parse_proxy_uri("socks5://127.0.0.1").is_err());
        assert!(parse_proxy_uri("socks5://:secret@127.0.0.1:1080").is_err());
    }
}
