use crate::autostart;
use crate::config_gen::{validate_proxy_endpoint, validate_rule_set, validate_traffic_rule};
use crate::connections::{
    ConnectionsSnapshot, LiveConnection, format_rate, spawn_active_proxy_fetch,
    spawn_close_connection, spawn_connections_fetch,
};
use crate::job_object::is_elevated;
use crate::models::{
    AppSettings, CloseBehavior, CoreLogLevel, DnsMode, DnsStrategy, ImportedData, MatchBy,
    ProcessRule, ProxyDnsProtocol, ProxyEndpoint, ProxyProtocol, RoutingMode, RuleAction,
    RuleProtocol, RuleSetConfig, RuleSetSourceType, TrafficRule, TunStack, app_base_dir,
    default_excluded_processes, export_rules_only_json, export_settings_json, find_sing_box_binary,
    load_settings, parse_import_json, parse_proxy_uri, preset_block_ads, preset_iran_geoip,
    preset_iran_geosite, save_settings, sing_box_binary_name,
};
use crate::process_list::{RunningProcess, list_running_processes};
use crate::runner::{EngineState, LogEntry, LogLevel, SingBoxRunner};
use crate::tray::{TrayAction, TrayController};
use crate::updater::{
    APP_VERSION, LocalRuleSetCheck, ProxyConfig, ProxyTestResult, RuleSetDownloadResult,
    UpdateCheckResult, UpdateEvent, UpdateTarget, is_newer_version, spawn_helmx_update,
    spawn_proxy_test, spawn_rule_set_download, spawn_sing_box_install, spawn_update_check,
};
use eframe::egui;
#[cfg(windows)]
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Proxies,
    Rules,
    TrafficRules,
    RuleSets,
    Processes,
    Connections,
    Settings,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficRuleFilter {
    All,
    Proxy,
    Direct,
    Block,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionsFilter {
    All,
    Proxy,
    Direct,
}

fn truncate_middle(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars || max_chars < 6 {
        return text.to_string();
    }
    let head = max_chars / 2 - 1;
    let tail = max_chars - head - 1;
    let mut out = String::with_capacity(max_chars + 4);
    for ch in &chars[..head] {
        out.push(*ch);
    }
    out.push('…');
    for ch in &chars[chars.len() - tail..] {
        out.push(*ch);
    }
    out
}

fn is_process_in_rules(rules: &[ProcessRule], name: &str, path: Option<&str>) -> bool {
    let proc_name_lower = name.trim().to_lowercase();
    let proc_path_lower = path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);

    rules.iter().any(|rule| match rule.match_by {
        MatchBy::Name => rule.name.trim().to_lowercase() == proc_name_lower,
        MatchBy::FullPath => {
            if let Some(rule_path) = rule
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                proc_path_lower
                    .as_deref()
                    .is_some_and(|p| p == rule_path.to_lowercase())
            } else {
                rule.name.trim().to_lowercase() == proc_name_lower
            }
        }
    })
}

fn modal_max_bounds(ctx: &egui::Context) -> (f32, f32) {
    let rect = ctx.content_rect();
    let max_w = (rect.width() - 32.0).max(360.0);
    let max_h = (rect.height() - 40.0).max(260.0);
    (max_w, max_h)
}

fn resolve_dialog_size(
    saved: Option<[u16; 2]>,
    default_size: egui::Vec2,
    min_size: egui::Vec2,
    max_w: f32,
    max_h: f32,
) -> egui::Vec2 {
    let raw = match saved {
        Some([w, h]) if w > 0 && h > 0 => egui::vec2(w as f32, h as f32),
        _ => default_size,
    };
    egui::vec2(
        raw.x.clamp(min_size.x.min(max_w), max_w),
        raw.y.clamp(min_size.y.min(max_h), max_h),
    )
}

fn centered_default_pos(ctx: &egui::Context, size: egui::Vec2) -> egui::Pos2 {
    let center = ctx.content_rect().center();
    egui::pos2(
        (center.x - size.x * 0.5).max(8.0),
        (center.y - size.y * 0.5).max(8.0),
    )
}

fn maybe_save_dialog_size(
    settings: &mut AppSettings,
    ctx: &egui::Context,
    key: &str,
    measured: egui::Vec2,
    min_size: egui::Vec2,
) -> bool {
    if ctx.input(|i| i.pointer.any_down()) {
        return false;
    }
    if measured.x < min_size.x * 0.9 || measured.y < min_size.y * 0.9 {
        return false;
    }
    let next = [
        measured.x.round().clamp(200.0, u16::MAX as f32) as u16,
        measured.y.round().clamp(150.0, u16::MAX as f32) as u16,
    ];
    let changed = match settings.dialog_sizes.get(key) {
        Some(&[pw, ph]) => next[0].abs_diff(pw) >= 4 || next[1].abs_diff(ph) >= 4,
        None => true,
    };
    if changed {
        settings.dialog_sizes.insert(key.to_string(), next);
        true
    } else {
        false
    }
}

fn scrollable_multiline(
    ui: &mut egui::Ui,
    id_salt: &str,
    text: &mut String,
    hint: &str,
    desired_rows: usize,
    width: f32,
    max_height: f32,
) -> egui::Response {
    let mut resp = None;
    egui::ScrollArea::vertical()
        .id_salt(id_salt)
        .max_width(width)
        .max_height(max_height)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            resp = Some(
                ui.add(
                    egui::TextEdit::multiline(text)
                        .hint_text(hint)
                        .desired_rows(desired_rows)
                        .desired_width((width - 14.0).max(120.0)),
                ),
            );
        });
    resp.expect("ScrollArea closure always executes")
}

fn scrollable_multiline_fill(
    ui: &mut egui::Ui,
    id_salt: &str,
    text: &mut String,
    hint: &str,
    width: f32,
    height: f32,
) -> egui::Response {
    let h = height.max(48.0);
    let inner_w = (width - 14.0).max(120.0);
    let mut resp = None;
    egui::ScrollArea::vertical()
        .id_salt(id_salt)
        .max_width(width)
        .min_scrolled_height(h)
        .max_height(h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            resp = Some(
                ui.add(
                    egui::TextEdit::multiline(text)
                        .hint_text(hint)
                        .desired_width(inner_w)
                        .min_size(egui::vec2(inner_w, h)),
                ),
            );
        });
    resp.expect("ScrollArea closure always executes")
}

fn show_path_cell(ui: &mut egui::Ui, path: Option<&str>, max_chars: usize) {
    match path {
        Some(full) if !full.is_empty() => {
            let is_truncated = full.chars().count() > max_chars;
            let display = truncate_middle(full, max_chars);
            let resp = ui.add(egui::Label::new(display).sense(egui::Sense::hover()));
            if is_truncated {
                resp.on_hover_ui(|ui| {
                    ui.set_max_width(600.0);
                    ui.monospace(full);
                });
            }
        }
        _ => {
            ui.label("—");
        }
    }
}

#[derive(Debug, Clone)]
struct ActiveDownload {
    downloaded: u64,
    total: Option<u64>,
    status: String,
}

fn format_bytes(bytes: u64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    if bytes as f64 >= MB {
        format!("{:.1} MB", bytes as f64 / MB)
    } else if bytes as f64 >= KB {
        format!("{:.0} KB", bytes as f64 / KB)
    } else {
        format!("{bytes} B")
    }
}

pub struct HelmXApp {
    base_dir: PathBuf,
    settings: AppSettings,
    runner: SingBoxRunner,
    tray: TrayController,
    last_tray_tip: String,
    show_close_dialog: bool,
    remember_close_choice: bool,
    force_exit: bool,
    elevated: bool,
    active_tab: Tab,
    status_message: Option<(String, bool)>,
    tun_mtu_text: String,
    proxy_test_rx: Option<Receiver<Result<ProxyTestResult, String>>>,
    testing_proxy: bool,
    proxy_test_result: Option<Result<ProxyTestResult, String>>,
    // Unified Proxies tab live test & active outbound polling
    proxy_test_states: BTreeMap<String, Result<ProxyTestResult, String>>,
    proxy_test_inflight: Vec<(String, Receiver<Result<ProxyTestResult, String>>)>,
    live_active_proxy: Option<String>,
    active_proxy_rx: Option<Receiver<Result<Option<String>, String>>>,
    active_proxy_last_poll: Option<Instant>,
    manual_rule_text: String,
    rules_search: String,
    traffic_rules_search: String,
    traffic_rules_filter: TrafficRuleFilter,
    export_include_credentials: bool,
    excluded_input: String,
    process_search: String,
    running_processes: Vec<RunningProcess>,
    last_refresh: Instant,
    follow_logs: bool,
    log_search: String,
    log_show_error: bool,
    log_show_warn: bool,
    log_show_info: bool,
    log_show_debug: bool,
    // Live connections monitor state
    connections_rx: Option<Receiver<Result<ConnectionsSnapshot, String>>>,
    conn_action_rx: Option<Receiver<Result<(), String>>>,
    connections_snapshot: ConnectionsSnapshot,
    connections_error: Option<String>,
    connections_last_poll: Option<Instant>,
    connections_paused: bool,
    connections_search: String,
    connections_filter: ConnectionsFilter,
    connections_pinned_process: Option<String>,
    // Update state
    first_frame_at: Option<Instant>,
    startup_checks_done: bool,
    sing_box_version: Option<String>,
    update_rx: Option<Receiver<UpdateEvent>>,
    checking_updates: bool,
    last_check: Option<UpdateCheckResult>,
    active_download: Option<ActiveDownload>,
    update_error: Option<(UpdateTarget, String)>,
    dismissed_helmx_banner: bool,
    dismissed_sing_box_banner: bool,
    dismissed_rule_sets_banner: bool,
    restart_tun_after_sb_update: bool,
    // Host/Port rule editor dialog
    editing_rule_idx: Option<Option<usize>>,
    draft_rule: TrafficRule,
    draft_rule_error: Option<String>,
    // Rule-set (.srs / GeoIP / GeoSite) editor & download state
    editing_rule_set_idx: Option<Option<usize>>,
    draft_rule_set: RuleSetConfig,
    draft_rule_set_error: Option<String>,
    rule_set_dl_rx: Option<Receiver<Result<RuleSetDownloadResult, String>>>,
    rule_set_dl_queue: Vec<(String, String, bool)>,
    rule_set_downloading_tag: Option<String>,
    // Additional proxy endpoint editor dialog
    editing_proxy_idx: Option<Option<usize>>,
    editing_primary_proxy: bool,
    draft_proxy: ProxyEndpoint,
    draft_proxy_port_text: String,
    draft_proxy_uri: String,
    draft_proxy_show_pass: bool,
    draft_proxy_error: Option<String>,
    // Process rule editor dialog
    editing_proc_rule_idx: Option<usize>,
    draft_proc_rule: ProcessRule,
    draft_proc_path_text: String,
    draft_proc_rule_error: Option<String>,
}

#[cfg(windows)]
fn extract_win32_hwnd(handle: &impl HasWindowHandle) -> isize {
    match handle.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(win32)) => win32.hwnd.get(),
        _ => 0,
    }
}

#[cfg(not(windows))]
fn extract_win32_hwnd<T>(_handle: &T) -> isize {
    0
}

impl HelmXApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let base_dir = app_base_dir();
        let settings = load_settings(&base_dir);
        let tun_mtu_text = settings.tun_mtu.to_string();
        let initial_tab = if settings.proxy_host.trim().is_empty() || settings.proxy_port == 0 {
            Tab::Proxies
        } else {
            Tab::Rules
        };
        let running_processes = list_running_processes();
        let main_hwnd = extract_win32_hwnd(cc);
        let tray = TrayController::start(cc.egui_ctx.clone(), main_hwnd);

        Self {
            base_dir,
            settings,
            runner: SingBoxRunner::new(),
            tray,
            last_tray_tip: String::new(),
            show_close_dialog: false,
            remember_close_choice: false,
            force_exit: false,
            elevated: is_elevated(),
            active_tab: initial_tab,
            status_message: None,
            tun_mtu_text,
            proxy_test_rx: None,
            testing_proxy: false,
            proxy_test_result: None,
            proxy_test_states: BTreeMap::new(),
            proxy_test_inflight: Vec::new(),
            live_active_proxy: None,
            active_proxy_rx: None,
            active_proxy_last_poll: None,
            manual_rule_text: String::new(),
            rules_search: String::new(),
            traffic_rules_search: String::new(),
            traffic_rules_filter: TrafficRuleFilter::All,
            export_include_credentials: false,
            excluded_input: String::new(),
            process_search: String::new(),
            running_processes,
            last_refresh: Instant::now(),
            follow_logs: true,
            log_search: String::new(),
            log_show_error: true,
            log_show_warn: true,
            log_show_info: true,
            log_show_debug: false,
            connections_rx: None,
            conn_action_rx: None,
            connections_snapshot: ConnectionsSnapshot::default(),
            connections_error: None,
            connections_last_poll: None,
            connections_paused: false,
            connections_search: String::new(),
            connections_filter: ConnectionsFilter::All,
            connections_pinned_process: None,
            first_frame_at: None,
            startup_checks_done: false,
            sing_box_version: None,
            update_rx: None,
            checking_updates: false,
            last_check: None,
            active_download: None,
            update_error: None,
            dismissed_helmx_banner: false,
            dismissed_sing_box_banner: false,
            dismissed_rule_sets_banner: false,
            restart_tun_after_sb_update: false,
            editing_rule_idx: None,
            draft_rule: TrafficRule::default(),
            draft_rule_error: None,
            editing_rule_set_idx: None,
            draft_rule_set: RuleSetConfig::default(),
            draft_rule_set_error: None,
            rule_set_dl_rx: None,
            rule_set_dl_queue: Vec::new(),
            rule_set_downloading_tag: None,
            editing_proxy_idx: None,
            editing_primary_proxy: false,
            draft_proxy: ProxyEndpoint::default(),
            draft_proxy_port_text: String::new(),
            draft_proxy_uri: String::new(),
            draft_proxy_show_pass: false,
            draft_proxy_error: None,
            editing_proc_rule_idx: None,
            draft_proc_rule: ProcessRule {
                enabled: true,
                name: String::new(),
                path: None,
                match_by: MatchBy::Name,
                outbound_id: String::new(),
            },
            draft_proc_path_text: String::new(),
            draft_proc_rule_error: None,
        }
    }

    fn proxy_config(&self) -> ProxyConfig {
        ProxyConfig {
            host: self.settings.proxy_host.clone(),
            port: self.settings.proxy_port,
            protocol: self.settings.proxy_protocol,
            username: self.settings.proxy_username.clone(),
            password: self.settings.proxy_password.clone(),
        }
    }

    fn poll_proxy_test(&mut self) {
        let Some(rx) = self.proxy_test_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.testing_proxy = false;
                self.proxy_test_rx = None;
                match &result {
                    Ok(res) => {
                        let ip_part = res
                            .exit_ip
                            .as_deref()
                            .map(|ip| format!(" · Exit IP: {ip}"))
                            .unwrap_or_default();
                        self.status_message = Some((
                            format!("Proxy OK · {} ms{ip_part}", res.latency_ms),
                            false,
                        ));
                    }
                    Err(err) => {
                        self.status_message =
                            Some((format!("Proxy test failed: {err}"), true));
                    }
                }
                self.proxy_test_result = Some(result);
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.testing_proxy = false;
                self.proxy_test_rx = None;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    fn clear_proxy_test(&mut self) {
        self.proxy_test_result = None;
    }

    fn proxy_config_for_id(&self, id: &str) -> Option<ProxyConfig> {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed == "proxy-primary" {
            return Some(self.proxy_config());
        }
        self.settings
            .extra_proxies
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(trimmed))
            .map(|ep| ProxyConfig {
                host: ep.host.clone(),
                port: ep.port,
                protocol: ep.protocol,
                username: ep.username.clone(),
                password: ep.password.clone(),
            })
    }

    fn start_single_proxy_test(&mut self, id: String, cfg: ProxyConfig, ctx: egui::Context) {
        if self.proxy_test_inflight.iter().any(|(k, _)| k == &id) {
            return;
        }
        self.proxy_test_states.remove(&id);
        let rx = spawn_proxy_test(cfg, ctx);
        self.proxy_test_inflight.push((id, rx));
    }

    fn start_all_proxy_tests(&mut self, ctx: egui::Context) {
        if !self.settings.proxy_host.trim().is_empty() && self.settings.proxy_port > 0 {
            let cfg = self.proxy_config();
            self.start_single_proxy_test("proxy-primary".to_string(), cfg, ctx.clone());
        }
        let extras: Vec<(String, ProxyConfig)> = self
            .settings
            .extra_proxies
            .iter()
            .filter(|ep| ep.enabled && !ep.host.trim().is_empty() && ep.port > 0)
            .map(|ep| {
                (
                    ep.id.trim().to_string(),
                    ProxyConfig {
                        host: ep.host.clone(),
                        port: ep.port,
                        protocol: ep.protocol,
                        username: ep.username.clone(),
                        password: ep.password.clone(),
                    },
                )
            })
            .collect();
        for (id, cfg) in extras {
            self.start_single_proxy_test(id, cfg, ctx.clone());
        }
    }

    fn poll_proxy_tests_batch(&mut self) {
        let mut remaining = Vec::with_capacity(self.proxy_test_inflight.len());
        let inflight = std::mem::take(&mut self.proxy_test_inflight);
        for (id, rx) in inflight {
            match rx.try_recv() {
                Ok(res) => {
                    self.proxy_test_states.insert(id, res);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {}
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    remaining.push((id, rx));
                }
            }
        }
        self.proxy_test_inflight = remaining;
    }

    fn poll_live_active_proxy(&mut self, ctx: &egui::Context) {
        if let Some(rx) = self.active_proxy_rx.as_ref() {
            match rx.try_recv() {
                Ok(Ok(now)) => {
                    self.active_proxy_rx = None;
                    self.live_active_proxy = now;
                }
                Ok(Err(_)) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.active_proxy_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if !self.runner.is_running() {
            self.live_active_proxy = None;
            self.active_proxy_last_poll = None;
            return;
        }
        let Some(api) = self.runner.active_api().cloned() else {
            return;
        };
        if self.active_proxy_rx.is_some() {
            return;
        }
        let should_poll = self
            .active_proxy_last_poll
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
        if should_poll {
            self.active_proxy_last_poll = Some(Instant::now());
            self.active_proxy_rx = Some(spawn_active_proxy_fetch(api, ctx.clone()));
        }
    }

    fn active_proxy_display(&self) -> String {
        let failover_active = self.settings.enable_proxy_failover
            && self.settings.extra_proxies.iter().any(|p| p.enabled);
        let fmt_ep = |ep: &ProxyEndpoint| -> String {
            let title = if ep.name.trim().is_empty() {
                ep.id.trim()
            } else {
                ep.name.trim()
            };
            format!("{title} ({}:{})", ep.host.trim(), ep.port)
        };
        let main_str = if self.settings.proxy_host.trim().is_empty() || self.settings.proxy_port == 0
        {
            "Not configured".to_string()
        } else {
            format!(
                "Main ({}:{})",
                self.settings.proxy_host.trim(),
                self.settings.proxy_port
            )
        };

        if failover_active {
            if let Some(live) = self.live_active_proxy.as_deref() {
                let target = if live == "proxy-primary" {
                    main_str
                } else {
                    self.settings
                        .extra_proxies
                        .iter()
                        .find(|p| p.id.eq_ignore_ascii_case(live))
                        .map(fmt_ep)
                        .unwrap_or_else(|| live.to_string())
                };
                return format!("Auto -> {target}");
            }
            return "Auto-Failover (urltest)".to_string();
        }
        let active_id = self.settings.active_proxy_id.trim();
        if !active_id.is_empty() && active_id != "proxy-primary" {
            if let Some(ep) = self
                .settings
                .extra_proxies
                .iter()
                .find(|p| p.id.eq_ignore_ascii_case(active_id))
            {
                return fmt_ep(ep);
            }
            return format!("{active_id} (missing)");
        }
        main_str
    }

    fn local_rule_set_checks(&self) -> Vec<LocalRuleSetCheck> {
        self.settings
            .rule_sets
            .iter()
            .filter(|r| {
                r.source_type == RuleSetSourceType::Local && !r.source_url.trim().is_empty()
            })
            .map(|r| LocalRuleSetCheck {
                tag: r.tag.trim().to_string(),
                source_url: r.source_url.trim().to_string(),
                local_path: PathBuf::from(r.path_or_url.trim()),
                use_proxy: r.use_proxy_for_download,
                etag: r.remote_etag.trim().to_string(),
                last_modified: r.remote_last_modified.trim().to_string(),
            })
            .collect()
    }

    fn start_rule_set_updates(&mut self, ctx: egui::Context) {
        if self.rule_set_dl_rx.is_some() {
            return;
        }
        let Some(check) = self.last_check.as_ref() else {
            return;
        };
        let queue: Vec<(String, String, bool)> = check
            .rule_set_updates
            .iter()
            .map(|u| (u.tag.clone(), u.source_url.clone(), u.use_proxy))
            .collect();
        if queue.is_empty() {
            return;
        }
        self.rule_set_dl_queue = queue;
        self.start_next_queued_rule_set_download(ctx);
    }

    fn start_next_queued_rule_set_download(&mut self, ctx: egui::Context) {
        if self.rule_set_dl_rx.is_some() || self.rule_set_dl_queue.is_empty() {
            return;
        }
        let (tag, url, use_proxy) = self.rule_set_dl_queue.remove(0);
        self.rule_set_downloading_tag = Some(tag.clone());
        self.rule_set_dl_rx = Some(spawn_rule_set_download(
            self.base_dir.clone(),
            tag,
            url,
            use_proxy,
            self.proxy_config(),
            ctx,
        ));
    }

    fn poll_rule_set_download(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.rule_set_dl_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(Ok(res)) => {
                self.rule_set_dl_rx = None;
                self.rule_set_downloading_tag = None;
                let path_str = res.path.to_string_lossy().to_string();
                if self.editing_rule_set_idx.is_some()
                    && self.draft_rule_set.tag.trim().eq_ignore_ascii_case(&res.tag)
                {
                    self.draft_rule_set.source_type = RuleSetSourceType::Local;
                    self.draft_rule_set.path_or_url = path_str;
                    self.draft_rule_set.source_url = res.source_url.clone();
                    self.draft_rule_set.remote_etag = res.etag.clone();
                    self.draft_rule_set.remote_last_modified = res.last_modified.clone();
                    self.draft_rule_set_error = None;
                } else if let Some(rs) = self
                    .settings
                    .rule_sets
                    .iter_mut()
                    .find(|r| r.tag.trim().eq_ignore_ascii_case(&res.tag))
                {
                    rs.source_type = RuleSetSourceType::Local;
                    rs.path_or_url = path_str;
                    rs.source_url = res.source_url.clone();
                    rs.remote_etag = res.etag.clone();
                    rs.remote_last_modified = res.last_modified.clone();
                    self.persist();
                }
                if let Some(check) = &mut self.last_check {
                    check
                        .rule_set_updates
                        .retain(|u| !u.tag.eq_ignore_ascii_case(&res.tag));
                }
                let has_more = !self.rule_set_dl_queue.is_empty();
                if has_more {
                    self.status_message = Some((
                        format!(
                            "Updated rule set '{}' ({}). Downloading next...",
                            res.tag,
                            format_bytes(res.bytes)
                        ),
                        false,
                    ));
                    self.start_next_queued_rule_set_download(ctx.clone());
                } else {
                    let restart_hint = if self.runner.is_running() {
                        " Click Apply & Restart to reload."
                    } else {
                        ""
                    };
                    self.status_message = Some((
                        format!(
                            "Saved rule set '{}' ({}) to local cache.{restart_hint}",
                            res.tag,
                            format_bytes(res.bytes)
                        ),
                        false,
                    ));
                }
            }
            Ok(Err(err)) => {
                self.rule_set_dl_rx = None;
                self.rule_set_downloading_tag = None;
                self.rule_set_dl_queue.clear();
                if self.editing_rule_set_idx.is_some() {
                    self.draft_rule_set_error = Some(err.clone());
                }
                self.status_message = Some((err, true));
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.rule_set_dl_rx = None;
                self.rule_set_downloading_tag = None;
                self.rule_set_dl_queue.clear();
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
    }

    fn open_new_proxy_endpoint(&mut self) {
        let mut next_num = self.settings.extra_proxies.len() + 2;
        let mut id = format!("proxy-{next_num}");
        while self
            .settings
            .extra_proxies
            .iter()
            .any(|p| p.id.eq_ignore_ascii_case(&id))
        {
            next_num += 1;
            id = format!("proxy-{next_num}");
        }
        self.draft_proxy = ProxyEndpoint {
            id,
            ..Default::default()
        };
        self.editing_primary_proxy = false;
        self.draft_proxy_port_text = String::new();
        self.draft_proxy_uri = String::new();
        self.draft_proxy_show_pass = false;
        self.draft_proxy_error = None;
        self.editing_proxy_idx = Some(None);
    }

    fn open_edit_primary_proxy(&mut self) {
        self.draft_proxy = ProxyEndpoint {
            enabled: true,
            id: "proxy-primary".to_string(),
            name: "Main Proxy".to_string(),
            host: self.settings.proxy_host.clone(),
            port: self.settings.proxy_port,
            protocol: self.settings.proxy_protocol,
            username: self.settings.proxy_username.clone(),
            password: self.settings.proxy_password.clone(),
        };
        self.draft_proxy_port_text = if self.settings.proxy_port > 0 {
            self.settings.proxy_port.to_string()
        } else {
            String::new()
        };
        self.draft_proxy_uri = String::new();
        self.draft_proxy_show_pass = false;
        self.draft_proxy_error = None;
        self.editing_primary_proxy = true;
        self.editing_proxy_idx = Some(None);
    }

    fn duplicate_proxy_endpoint(&mut self, source: ProxyEndpoint) {
        let mut next_num = self.settings.extra_proxies.len() + 2;
        let mut id = format!("proxy-{next_num}");
        while self
            .settings
            .extra_proxies
            .iter()
            .any(|p| p.id.eq_ignore_ascii_case(&id))
        {
            next_num += 1;
            id = format!("proxy-{next_num}");
        }
        let mut copy = source;
        copy.id = id;
        if !copy.name.trim().is_empty() {
            copy.name = format!("{} Copy", copy.name.trim());
        }
        self.settings.extra_proxies.push(copy);
        self.persist();
        self.status_message = Some(("Proxy duplicated.".to_string(), false));
    }

    fn open_edit_proxy_endpoint(&mut self, idx: usize) {
        if let Some(ep) = self.settings.extra_proxies.get(idx).cloned() {
            self.draft_proxy_port_text = if ep.port > 0 {
                ep.port.to_string()
            } else {
                String::new()
            };
            self.draft_proxy = ep;
            self.draft_proxy_uri = String::new();
            self.draft_proxy_show_pass = false;
            self.draft_proxy_error = None;
            self.editing_primary_proxy = false;
            self.editing_proxy_idx = Some(Some(idx));
        }
    }

    fn render_outbound_selector(
        ui: &mut egui::Ui,
        id_salt: &str,
        primary_host: &str,
        primary_port: u16,
        extra_proxies: &[ProxyEndpoint],
        enable_failover: bool,
        selected: &mut String,
    ) {
        let failover_active = enable_failover && extra_proxies.iter().any(|p| p.enabled);
        let main_addr = if primary_host.trim().is_empty() || primary_port == 0 {
            "not set".to_string()
        } else {
            format!("{}:{}", primary_host.trim(), primary_port)
        };
        let main_label = format!("Main Proxy ({main_addr})");
        let default_label = if failover_active {
            "Auto-Failover (fastest working)".to_string()
        } else {
            main_label.clone()
        };
        let format_ep = |ep: &ProxyEndpoint| -> String {
            let title = if ep.name.trim().is_empty() {
                ep.id.trim()
            } else {
                ep.name.trim()
            };
            format!("{title} ({}:{})", ep.host.trim(), ep.port)
        };

        let cur_label = if selected.trim().is_empty() {
            default_label.clone()
        } else if selected == "proxy-primary" {
            if failover_active {
                main_label.clone()
            } else {
                format!("{main_label} — enable Auto-Failover")
            }
        } else {
            extra_proxies
                .iter()
                .find(|p| p.id.eq_ignore_ascii_case(selected.trim()))
                .map(format_ep)
                .unwrap_or_else(|| format!("{} (missing)", selected.trim()))
        };
        egui::ComboBox::from_id_salt(id_salt)
            .selected_text(cur_label)
            .width(270.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(selected, String::new(), default_label);
                if failover_active {
                    ui.selectable_value(selected, "proxy-primary".to_string(), main_label);
                }
                for ep in extra_proxies.iter().filter(|p| p.enabled) {
                    ui.selectable_value(selected, ep.id.clone(), format_ep(ep));
                }
            });
    }

    fn render_proxy_endpoint_dialog(&mut self, ctx: &egui::Context) {
        let Some(target_idx) = self.editing_proxy_idx else {
            return;
        };
        let is_primary = self.editing_primary_proxy;
        let title = if is_primary {
            "Edit Main Proxy"
        } else if target_idx.is_some() {
            "Edit Proxy Endpoint"
        } else {
            "Add Proxy Endpoint"
        };
        let mut close_dialog = false;
        let mut save_ep = false;

        let (max_w, max_h) = modal_max_bounds(ctx);
        let min_size = egui::vec2(400.0, 260.0);
        let initial_size = resolve_dialog_size(
            self.settings.dialog_sizes.get("proxy_endpoint").copied(),
            egui::vec2(480.0, 340.0),
            min_size,
            max_w,
            max_h,
        );
        let mut measured_size = None;

        egui::Window::new(title)
            .id(egui::Id::unique("proxy_endpoint_dialog"))
            .collapsible(false)
            .resizable(true)
            .default_size(initial_size)
            .default_pos(centered_default_pos(ctx, initial_size))
            .min_size(min_size)
            .max_size(egui::vec2(max_w, max_h))
            .constrain_to(ctx.content_rect())
            .show(ctx, |ui| {
                let avail = ui.available_size();
                measured_size = Some(avail);
                let body_max_h = (avail.y - 44.0).max(100.0);
                let field_w = (avail.x - 130.0).max(160.0);

                egui::ScrollArea::vertical()
                    .id_salt("proxy_dialog_scroll")
                    .max_height(body_max_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Paste URI:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft_proxy_uri)
                                    .hint_text("socks5://user:pass@host:port")
                                    .desired_width((avail.x - 150.0).max(140.0)),
                            );
                            if ui.small_button("Parse").clicked() {
                                match parse_proxy_uri(&self.draft_proxy_uri) {
                                    Ok(parsed) => {
                                        self.draft_proxy.protocol = parsed.protocol;
                                        self.draft_proxy.host = parsed.host;
                                        self.draft_proxy.port = parsed.port;
                                        self.draft_proxy_port_text = parsed.port.to_string();
                                        self.draft_proxy.username = parsed.username;
                                        self.draft_proxy.password = parsed.password;
                                        self.draft_proxy_error = None;
                                    }
                                    Err(err) => {
                                        self.draft_proxy_error = Some(err);
                                    }
                                }
                            }
                        });
                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(4.0);

                        egui::Grid::new("proxy_endpoint_form")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                if !is_primary {
                                    ui.label("Enabled:");
                                    ui.checkbox(&mut self.draft_proxy.enabled, "");
                                    ui.end_row();

                                    ui.label("ID (tag):");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.draft_proxy.id)
                                            .hint_text("e.g. proxy-2")
                                            .desired_width(field_w),
                                    );
                                    ui.end_row();

                                    ui.label("Name:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.draft_proxy.name)
                                            .hint_text("Optional label (e.g. Germany)")
                                            .desired_width(field_w),
                                    );
                                    ui.end_row();
                                }

                                ui.label("Protocol:");
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(
                                        &mut self.draft_proxy.protocol,
                                        ProxyProtocol::Socks5,
                                        "SOCKS5",
                                    );
                                    ui.radio_value(
                                        &mut self.draft_proxy.protocol,
                                        ProxyProtocol::Http,
                                        "HTTP",
                                    );
                                    ui.radio_value(
                                        &mut self.draft_proxy.protocol,
                                        ProxyProtocol::Https,
                                        "HTTPS",
                                    );
                                });
                                ui.end_row();

                                ui.label("Host / IP:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_proxy.host)
                                        .hint_text("e.g. 127.0.0.1")
                                        .desired_width(field_w),
                                );
                                ui.end_row();

                                ui.label("Port:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_proxy_port_text)
                                        .hint_text("1-65535")
                                        .desired_width(100.0),
                                );
                                ui.end_row();

                                ui.label("Username:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_proxy.username)
                                        .hint_text("Optional")
                                        .desired_width(field_w),
                                );
                                ui.end_row();

                                ui.label("Password:");
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.draft_proxy.password)
                                            .password(!self.draft_proxy_show_pass)
                                            .hint_text("Optional")
                                            .desired_width((field_w - 50.0).max(110.0)),
                                    );
                                    let lbl = if self.draft_proxy_show_pass {
                                        "Hide"
                                    } else {
                                        "Show"
                                    };
                                    if ui.small_button(lbl).clicked() {
                                        self.draft_proxy_show_pass = !self.draft_proxy_show_pass;
                                    }
                                });
                                ui.end_row();
                            });

                        if let Some(err) = &self.draft_proxy_error {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(err)
                                        .color(egui::Color32::from_rgb(240, 98, 98))
                                        .small(),
                                )
                                .wrap(),
                            );
                        }
                    });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save Proxy").clicked() {
                        save_ep = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close_dialog = true;
                    }
                });
            });

        if let Some(size) = measured_size
            && maybe_save_dialog_size(&mut self.settings, ctx, "proxy_endpoint", size, min_size)
        {
            self.persist();
        }

        if save_ep {
            match self.draft_proxy_port_text.trim().parse::<u16>() {
                Ok(p) if p > 0 => {
                    self.draft_proxy.port = p;
                    if is_primary {
                        if self.draft_proxy.host.trim().is_empty() {
                            self.draft_proxy_error =
                                Some("Please enter both proxy IP/host and port (1-65535).".to_string());
                        } else if !self.draft_proxy.password.is_empty()
                            && self.draft_proxy.username.trim().is_empty()
                        {
                            self.draft_proxy_error = Some(
                                "Proxy username is required when password is set.".to_string(),
                            );
                        } else {
                            self.settings.proxy_protocol = self.draft_proxy.protocol;
                            self.settings.proxy_host = self.draft_proxy.host.trim().to_string();
                            self.settings.proxy_port = p;
                            self.settings.proxy_username = self.draft_proxy.username.clone();
                            self.settings.proxy_password = self.draft_proxy.password.clone();
                            self.clear_proxy_test();
                            self.proxy_test_states.remove("proxy-primary");
                            self.persist();
                            self.status_message = Some(("Main proxy saved.".to_string(), false));
                            close_dialog = true;
                        }
                    } else {
                        match validate_proxy_endpoint(&self.draft_proxy) {
                            Ok(()) => {
                                let clean_id = self.draft_proxy.id.trim().to_string();
                                let dup = self
                                    .settings
                                    .extra_proxies
                                    .iter()
                                    .enumerate()
                                    .any(|(i, existing)| {
                                        target_idx != Some(i)
                                            && existing.id.trim().eq_ignore_ascii_case(&clean_id)
                                    });
                                if dup {
                                    self.draft_proxy_error = Some(format!(
                                        "A proxy endpoint with ID '{clean_id}' already exists."
                                    ));
                                } else {
                                    let mut ep = self.draft_proxy.clone();
                                    ep.id = clean_id.clone();
                                    ep.host = ep.host.trim().to_string();
                                    match target_idx {
                                        Some(idx) if idx < self.settings.extra_proxies.len() => {
                                            let old_id = self.settings.extra_proxies[idx].id.clone();
                                            self.settings.extra_proxies[idx] = ep;
                                            if self.settings.active_proxy_id == old_id {
                                                self.settings.active_proxy_id = clean_id.clone();
                                            }
                                            self.proxy_test_states.remove(&old_id);
                                        }
                                        _ => {
                                            self.settings.extra_proxies.push(ep);
                                        }
                                    }
                                    self.proxy_test_states.remove(&clean_id);
                                    self.persist();
                                    self.status_message =
                                        Some(("Proxy endpoint saved.".to_string(), false));
                                    close_dialog = true;
                                }
                            }
                            Err(err) => {
                                self.draft_proxy_error = Some(err);
                            }
                        }
                    }
                }
                _ => {
                    self.draft_proxy_error =
                        Some("Port must be a number between 1 and 65535.".to_string());
                }
            }
        }
        if close_dialog {
            self.editing_proxy_idx = None;
            self.editing_primary_proxy = false;
            self.draft_proxy_error = None;
        }
    }

    fn render_proxies_tab(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let failover_active = self.settings.enable_proxy_failover
            && self.settings.extra_proxies.iter().any(|p| p.enabled);

        ui.horizontal_wrapped(|ui| {
            if ui.button("+ Add Proxy").clicked() {
                self.open_new_proxy_endpoint();
            }
            let any_testing = !self.proxy_test_inflight.is_empty();
            let test_all_label = if any_testing {
                format!("Testing ({})...", self.proxy_test_inflight.len())
            } else {
                "Test All".to_string()
            };
            if ui
                .add_enabled(!any_testing, egui::Button::new(test_all_label))
                .on_hover_text("Test all enabled proxies in parallel")
                .clicked()
            {
                self.start_all_proxy_tests(ui.ctx().clone());
            }
            ui.separator();
            ui.label("Selection mode:");
            if ui
                .radio_value(
                    &mut self.settings.enable_proxy_failover,
                    false,
                    "Manual Select",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .radio_value(
                    &mut self.settings.enable_proxy_failover,
                    true,
                    "Auto-Failover (urltest)",
                )
                .changed()
            {
                changed = true;
            }
        });

        if self.settings.enable_proxy_failover {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Failover test URL:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.settings.failover_test_url)
                            .hint_text("https://www.gstatic.com/generate_204")
                            .desired_width(280.0),
                    )
                    .changed()
                {
                    changed = true;
                }
                if let Some(live) = self.live_active_proxy.as_deref() {
                    ui.colored_label(
                        egui::Color32::from_rgb(76, 209, 128),
                        format!("● Active now: {live}"),
                    );
                }
            });
        }

        ui.add_space(8.0);
        ui.separator();

        let mut test_id: Option<String> = None;
        let mut edit_primary = false;
        let mut dup_primary = false;
        let mut edit_idx: Option<usize> = None;
        let mut dup_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut select_active_id: Option<String> = None;

        let active_id = self.settings.active_proxy_id.trim().to_string();
        let live_now = self.live_active_proxy.clone();

        let proto_name = |p: ProxyProtocol| match p {
            ProxyProtocol::Socks5 => "SOCKS5",
            ProxyProtocol::Http => "HTTP",
            ProxyProtocol::Https => "HTTPS",
        };

        let render_test_cell = |ui: &mut egui::Ui,
                                id: &str,
                                inflight: &[(String, Receiver<Result<ProxyTestResult, String>>)],
                                states: &BTreeMap<String, Result<ProxyTestResult, String>>| {
            if inflight.iter().any(|(k, _)| k == id) {
                ui.colored_label(egui::Color32::from_rgb(56, 189, 248), "Testing...");
            } else if let Some(res) = states.get(id) {
                match res {
                    Ok(ok) => {
                        let ip = ok
                            .exit_ip
                            .as_deref()
                            .map(|ip| format!(" · {ip}"))
                            .unwrap_or_default();
                        ui.colored_label(
                            egui::Color32::from_rgb(76, 209, 128),
                            format!("✓ {} ms{ip}", ok.latency_ms),
                        )
                        .on_hover_text(format!("Via {}", ok.endpoint));
                    }
                    Err(err) => {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("✗ {}", truncate_middle(err, 26)))
                                    .color(egui::Color32::from_rgb(240, 98, 98))
                                    .small(),
                            )
                            .sense(egui::Sense::hover()),
                        )
                        .on_hover_text(err);
                    }
                }
            } else {
                ui.colored_label(egui::Color32::GRAY, "—");
            }
        };

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("proxies_grid")
                .num_columns(8)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Active");
                    ui.strong("On");
                    ui.strong("Name / ID");
                    ui.strong("Proto");
                    ui.strong("Address");
                    ui.strong("Auth");
                    ui.strong("Live Test");
                    ui.strong("Actions");
                    ui.end_row();

                    // Row 0: Main Proxy
                    let main_is_selected =
                        active_id.is_empty() || active_id == "proxy-primary";
                    let main_is_live = live_now.as_deref() == Some("proxy-primary")
                        || (!failover_active && main_is_selected && self.runner.is_running());
                    if failover_active {
                        if main_is_live {
                            ui.colored_label(egui::Color32::from_rgb(76, 209, 128), "● Live");
                        } else {
                            ui.colored_label(egui::Color32::GRAY, "Auto");
                        }
                    } else if ui.radio(main_is_selected, "").clicked() {
                        select_active_id = Some(String::new());
                    }
                    let mut always_on = true;
                    ui.add_enabled(false, egui::Checkbox::new(&mut always_on, ""));
                    ui.strong("Main Proxy");
                    ui.label(proto_name(self.settings.proxy_protocol));
                    let main_addr = if self.settings.proxy_host.trim().is_empty()
                        || self.settings.proxy_port == 0
                    {
                        "Not set".to_string()
                    } else {
                        format!(
                            "{}:{}",
                            self.settings.proxy_host.trim(),
                            self.settings.proxy_port
                        )
                    };
                    show_path_cell(ui, Some(main_addr.as_str()), 26);
                    ui.label(if self.settings.has_proxy_auth() {
                        "✓"
                    } else {
                        "—"
                    });
                    render_test_cell(
                        ui,
                        "proxy-primary",
                        &self.proxy_test_inflight,
                        &self.proxy_test_states,
                    );
                    ui.horizontal(|ui| {
                        let busy = self
                            .proxy_test_inflight
                            .iter()
                            .any(|(k, _)| k == "proxy-primary");
                        let can_test = !busy
                            && !self.settings.proxy_host.trim().is_empty()
                            && self.settings.proxy_port > 0;
                        if ui
                            .add_enabled(can_test, egui::Button::new("Test").small())
                            .clicked()
                        {
                            test_id = Some("proxy-primary".to_string());
                        }
                        if ui.small_button("Edit").clicked() {
                            edit_primary = true;
                        }
                        if ui
                            .add_enabled(
                                !self.settings.proxy_host.trim().is_empty()
                                    && self.settings.proxy_port > 0,
                                egui::Button::new("Copy").small(),
                            )
                            .clicked()
                        {
                            dup_primary = true;
                        }
                    });
                    ui.end_row();

                    // Extra Proxy rows
                    for (idx, ep) in self.settings.extra_proxies.iter_mut().enumerate() {
                        let ep_id = ep.id.trim().to_string();
                        let ep_selected = !ep_id.is_empty() && active_id == ep_id;
                        let ep_live = live_now
                            .as_deref()
                            .is_some_and(|l| l.eq_ignore_ascii_case(&ep_id));
                        if failover_active {
                            if !ep.enabled {
                                ui.colored_label(egui::Color32::GRAY, "—");
                            } else if ep_live {
                                ui.colored_label(egui::Color32::from_rgb(76, 209, 128), "● Live");
                            } else {
                                ui.colored_label(egui::Color32::GRAY, "Auto");
                            }
                        } else if ui
                            .add_enabled(ep.enabled, egui::RadioButton::new(ep_selected, ""))
                            .clicked()
                        {
                            select_active_id = Some(ep_id.clone());
                        }

                        if ui.checkbox(&mut ep.enabled, "").changed() {
                            changed = true;
                        }
                        let title = if ep.name.trim().is_empty() {
                            ep.id.trim().to_string()
                        } else {
                            format!("{} ({})", ep.name.trim(), ep.id.trim())
                        };
                        show_path_cell(ui, Some(title.as_str()), 24);
                        ui.label(proto_name(ep.protocol));
                        let addr = format!("{}:{}", ep.host.trim(), ep.port);
                        show_path_cell(ui, Some(addr.as_str()), 26);
                        ui.label(
                            if !ep.username.trim().is_empty() || !ep.password.is_empty() {
                                "✓"
                            } else {
                                "—"
                            },
                        );
                        render_test_cell(
                            ui,
                            &ep_id,
                            &self.proxy_test_inflight,
                            &self.proxy_test_states,
                        );
                        ui.horizontal(|ui| {
                            let busy = self.proxy_test_inflight.iter().any(|(k, _)| k == &ep_id);
                            let can_test = !busy && !ep.host.trim().is_empty() && ep.port > 0;
                            if ui
                                .add_enabled(can_test, egui::Button::new("Test").small())
                                .clicked()
                            {
                                test_id = Some(ep_id);
                            }
                            if ui.small_button("Edit").clicked() {
                                edit_idx = Some(idx);
                            }
                            if ui.small_button("Copy").clicked() {
                                dup_idx = Some(idx);
                            }
                            if ui.small_button("Del").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some(id) = select_active_id {
            self.settings.active_proxy_id = id;
            changed = true;
        }
        if let Some(id) = test_id
            && let Some(cfg) = self.proxy_config_for_id(&id)
        {
            self.start_single_proxy_test(id, cfg, ui.ctx().clone());
        }
        if edit_primary {
            self.open_edit_primary_proxy();
        }
        if dup_primary {
            let copy = ProxyEndpoint {
                enabled: true,
                id: String::new(),
                name: "Main".to_string(),
                host: self.settings.proxy_host.clone(),
                port: self.settings.proxy_port,
                protocol: self.settings.proxy_protocol,
                username: self.settings.proxy_username.clone(),
                password: self.settings.proxy_password.clone(),
            };
            self.duplicate_proxy_endpoint(copy);
        }
        if let Some(idx) = edit_idx {
            self.open_edit_proxy_endpoint(idx);
        }
        if let Some(idx) = dup_idx
            && let Some(ep) = self.settings.extra_proxies.get(idx).cloned()
        {
            self.duplicate_proxy_endpoint(ep);
        }
        if let Some(idx) = remove_idx {
            let removed = self.settings.extra_proxies.remove(idx);
            self.proxy_test_states.remove(removed.id.trim());
            if self
                .settings
                .active_proxy_id
                .eq_ignore_ascii_case(removed.id.trim())
            {
                self.settings.active_proxy_id.clear();
            }
            changed = true;
        }
        if changed {
            self.persist();
        }
    }

    fn open_new_rule_set(&mut self) {
        self.draft_rule_set = RuleSetConfig::default();
        self.draft_rule_set_error = None;
        self.editing_rule_set_idx = Some(None);
    }

    fn open_edit_rule_set(&mut self, idx: usize) {
        if let Some(rs) = self.settings.rule_sets.get(idx).cloned() {
            self.draft_rule_set = rs;
            self.draft_rule_set_error = None;
            self.editing_rule_set_idx = Some(Some(idx));
        }
    }

    fn add_preset_rule_set(&mut self, preset: RuleSetConfig) -> bool {
        if self
            .settings
            .rule_sets
            .iter()
            .any(|r| r.tag.trim().eq_ignore_ascii_case(preset.tag.trim()))
        {
            return false;
        }
        self.settings.rule_sets.push(preset);
        true
    }

    fn poll_connections(&mut self, ctx: &egui::Context) {
        // Consume close-connection action outcome first.
        if let Some(rx) = self.conn_action_rx.as_ref() {
            match rx.try_recv() {
                Ok(Ok(())) => {
                    self.conn_action_rx = None;
                    self.connections_last_poll = None;
                }
                Ok(Err(err)) => {
                    self.conn_action_rx = None;
                    self.status_message = Some((err, true));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.conn_action_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }

        if let Some(rx) = self.connections_rx.as_ref() {
            match rx.try_recv() {
                Ok(Ok(snap)) => {
                    self.connections_rx = None;
                    self.connections_snapshot = snap;
                    self.connections_error = None;
                }
                Ok(Err(err)) => {
                    self.connections_rx = None;
                    self.connections_error = Some(err);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.connections_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }

        let Some(api) = self.runner.active_api().cloned() else {
            if !self.connections_snapshot.connections.is_empty() || self.connections_error.is_some()
            {
                self.connections_snapshot = ConnectionsSnapshot::default();
                self.connections_error = None;
                self.connections_last_poll = None;
            }
            return;
        };

        if self.active_tab != Tab::Connections
            || self.connections_paused
            || self.connections_rx.is_some()
        {
            return;
        }

        let elapsed = self
            .connections_last_poll
            .map(|t| t.elapsed())
            .unwrap_or(Duration::from_secs(2));
        if self.connections_last_poll.is_none() || elapsed >= Duration::from_secs(1) {
            let elapsed_secs = elapsed.as_secs_f64();
            self.connections_last_poll = Some(Instant::now());
            let prev_global = (
                self.connections_snapshot.upload_total,
                self.connections_snapshot.download_total,
            );
            self.connections_rx = Some(spawn_connections_fetch(
                api,
                self.connections_snapshot.totals_map.clone(),
                prev_global,
                elapsed_secs,
                ctx.clone(),
            ));
        }
    }

    fn open_quick_rule_from_connection(&mut self, conn: &LiveConnection) {
        let proto = match conn.network.as_str() {
            "TCP" => RuleProtocol::Tcp,
            "UDP" => RuleProtocol::Udp,
            _ => RuleProtocol::Any,
        };
        let is_proxied = conn.outbound.to_ascii_lowercase().contains("proxy");
        let action = if is_proxied {
            RuleAction::Direct
        } else {
            RuleAction::Proxy
        };
        let name = match (conn.process_name.is_empty(), conn.host.is_empty()) {
            (false, false) => format!("{} -> {}", conn.process_name, conn.host),
            (false, true) => conn.process_name.clone(),
            (true, false) => conn.host.clone(),
            (true, true) => "Quick rule".to_string(),
        };
        self.draft_rule = TrafficRule {
            enabled: true,
            name,
            applications: conn.process_name.clone(),
            target_hosts: conn.host.clone(),
            target_ports: conn.port.clone(),
            protocol: proto,
            action,
            outbound_id: String::new(),
        };
        self.draft_rule_error = None;
        self.editing_rule_idx = Some(None);
    }

    fn start_update_check(&mut self, ctx: egui::Context) {
        if self.checking_updates || self.active_download.is_some() {
            return;
        }
        self.checking_updates = true;
        self.update_error = None;
        self.dismissed_helmx_banner = false;
        self.dismissed_sing_box_banner = false;
        self.dismissed_rule_sets_banner = false;
        let local_rs = self.local_rule_set_checks();
        self.update_rx = Some(spawn_update_check(
            self.base_dir.clone(),
            self.proxy_config(),
            local_rs,
            ctx,
        ));
    }

    fn start_sing_box_download(
        &mut self,
        ctx: egui::Context,
        known_version: Option<String>,
        known_url: Option<String>,
    ) {
        if self.active_download.is_some() {
            return;
        }
        self.restart_tun_after_sb_update = self.runner.is_running();
        if self.restart_tun_after_sb_update {
            self.runner.stop();
        }
        self.update_error = None;
        self.checking_updates = false;
        self.active_download = Some(ActiveDownload {
            downloaded: 0,
            total: None,
            status: "Preparing sing-box download...".to_string(),
        });
        self.update_rx = Some(spawn_sing_box_install(
            self.base_dir.clone(),
            self.proxy_config(),
            known_version,
            known_url,
            ctx,
        ));
    }

    fn start_helmx_update(
        &mut self,
        ctx: egui::Context,
        version: String,
        url: String,
        asset_name: String,
    ) {
        if self.active_download.is_some() {
            return;
        }
        self.update_error = None;
        self.checking_updates = false;
        self.active_download = Some(ActiveDownload {
            downloaded: 0,
            total: None,
            status: format!("Preparing HelmX v{version} download..."),
        });
        self.update_rx = Some(spawn_helmx_update(
            version,
            url,
            asset_name,
            self.proxy_config(),
            ctx,
        ));
    }

    fn poll_updates(&mut self, ctx: &egui::Context) {
        let mut drained = Vec::new();
        if let Some(rx) = &self.update_rx {
            while let Ok(ev) = rx.try_recv() {
                drained.push(ev);
            }
        }
        for ev in drained {
            match ev {
                UpdateEvent::CheckFinished(result) => {
                    self.checking_updates = false;
                    self.sing_box_version = result.sing_box_installed.clone();
                    self.last_check = Some(result);
                    self.update_rx = None;
                }
                UpdateEvent::Progress {
                    downloaded,
                    total,
                    status,
                } => {
                    self.active_download = Some(ActiveDownload {
                        downloaded,
                        total,
                        status,
                    });
                }
                UpdateEvent::SingBoxInstalled { version, path } => {
                    self.active_download = None;
                    self.update_rx = None;
                    self.sing_box_version = Some(version.clone());
                    self.dismissed_sing_box_banner = true;
                    if let Some(check) = &mut self.last_check {
                        check.sing_box_installed = Some(version.clone());
                    }
                    let msg = format!("sing-box v{version} installed ({})", path.display());
                    self.status_message = Some((msg, false));
                    if self.restart_tun_after_sb_update {
                        self.restart_tun_after_sb_update = false;
                        if let Err(e) = self.runner.start(&self.base_dir, &self.settings) {
                            self.status_message = Some((e, true));
                        }
                    }
                }
                UpdateEvent::HelmXReadyToRestart { version } => {
                    self.active_download = None;
                    self.update_rx = None;
                    self.status_message = Some((
                        format!("HelmX v{version} downloaded. Restarting..."),
                        false,
                    ));
                    self.force_exit = true;
                    self.runner.stop();
                    self.tray.shutdown();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                UpdateEvent::Failed { target, error } => {
                    self.active_download = None;
                    self.checking_updates = false;
                    self.update_rx = None;
                    self.update_error = Some((target, error.clone()));
                    self.status_message = Some((format!("Update failed: {error}"), true));
                    if target == UpdateTarget::SingBox && self.restart_tun_after_sb_update {
                        self.restart_tun_after_sb_update = false;
                        let _ = self.runner.start(&self.base_dir, &self.settings);
                    }
                }
            }
        }
    }

    fn helmx_update_available(&self) -> Option<(String, String, String)> {
        let check = self.last_check.as_ref()?;
        let latest = check.helmx_latest.as_ref()?;
        if !is_newer_version(latest, APP_VERSION) {
            return None;
        }
        let url = check.helmx_asset_url.clone()?;
        let name = check.helmx_asset_name.clone()?;
        Some((latest.clone(), url, name))
    }

    fn sing_box_update_available(&self) -> Option<(String, String)> {
        let check = self.last_check.as_ref()?;
        let latest = check.sing_box_latest.as_ref()?;
        let url = check.sing_box_asset_url.clone()?;
        let current = self.sing_box_version.as_deref()?;
        if is_newer_version(latest, current) {
            Some((latest.clone(), url))
        } else {
            None
        }
    }

    fn validate_proxy_input(&mut self) -> Result<(), String> {
        let host = self.settings.proxy_host.trim();
        if host.is_empty() || self.settings.proxy_port == 0 {
            let msg = "Please configure proxy IP/host and port (1-65535) in the Proxies tab."
                .to_string();
            self.status_message = Some((msg.clone(), true));
            return Err(msg);
        }
        self.settings.proxy_host = host.to_string();
        if !self.settings.proxy_password.is_empty() && self.settings.proxy_username.trim().is_empty()
        {
            let msg = "Proxy username is required when proxy password is set.".to_string();
            self.status_message = Some((msg.clone(), true));
            return Err(msg);
        }
        Ok(())
    }

    fn persist(&mut self) {
        if let Err(e) = save_settings(&self.base_dir, &self.settings) {
            self.status_message = Some((e, true));
        }
    }

    fn add_rule(&mut self, name: String, path: Option<String>, match_by: MatchBy) {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        let new_rule = ProcessRule {
            enabled: true,
            name: trimmed,
            path: path.filter(|s| !s.trim().is_empty()),
            match_by,
            outbound_id: String::new(),
        };
        let key = new_rule.display_key();
        if self.settings.rules.iter().any(|r| r.display_key() == key) {
            self.status_message = Some(("Rule already exists in the list.".to_string(), false));
            return;
        }
        self.settings.rules.push(new_rule);
        self.persist();
        self.status_message = Some(("Rule added.".to_string(), false));
    }

    fn refresh_processes(&mut self) {
        self.running_processes = list_running_processes();
        self.last_refresh = Instant::now();
    }

    fn render_update_banner(&mut self, ui: &mut egui::Ui) {
        if let Some(dl) = self.active_download.clone() {
            let (frac, text) = match dl.total {
                Some(total) if total > 0 => {
                    let f = (dl.downloaded as f32 / total as f32).clamp(0.0, 1.0);
                    let pct = f * 100.0;
                    (
                        f,
                        format!(
                            "{} {:.1}% ({} / {})",
                            dl.status,
                            pct,
                            format_bytes(dl.downloaded),
                            format_bytes(total)
                        ),
                    )
                }
                _ => (
                    0.0,
                    format!("{} ({})", dl.status, format_bytes(dl.downloaded)),
                ),
            };
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(20, 38, 48))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(56, 189, 248)))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .corner_radius(egui::CornerRadius::same(4))
                .show(ui, |ui| {
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .text(text)
                            .animate(dl.total.is_none())
                            .desired_width(ui.available_width()),
                    );
                });
            ui.add_space(6.0);
            return;
        }

        if let Some((target, err)) = self.update_error.clone() {
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(48, 22, 22))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(240, 98, 98)))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .corner_radius(egui::CornerRadius::same(4))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let target_name = match target {
                            UpdateTarget::HelmX => "HelmX",
                            UpdateTarget::SingBox => "sing-box",
                        };
                        ui.colored_label(
                            egui::Color32::from_rgb(240, 98, 98),
                            format!("{target_name} update failed: {err}"),
                        );
                        if ui.small_button("Retry").clicked() {
                            match target {
                                UpdateTarget::SingBox => {
                                    self.start_sing_box_download(ui.ctx().clone(), None, None);
                                }
                                UpdateTarget::HelmX => {
                                    if let Some((v, u, n)) = self.helmx_update_available() {
                                        self.start_helmx_update(ui.ctx().clone(), v, u, n);
                                    } else {
                                        self.start_update_check(ui.ctx().clone());
                                    }
                                }
                            }
                        }
                        if ui.small_button("Dismiss").clicked() {
                            self.update_error = None;
                        }
                    });
                });
            ui.add_space(6.0);
            return;
        }

        if !self.dismissed_helmx_banner
            && let Some((ver, url, name)) = self.helmx_update_available()
        {
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(18, 36, 52))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(56, 189, 248)))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .corner_radius(egui::CornerRadius::same(4))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            egui::Color32::from_rgb(56, 189, 248),
                            format!("Update available: HelmX v{APP_VERSION} -> v{ver}"),
                        );
                        if ui.small_button("Download & Install").clicked() {
                            self.start_helmx_update(ui.ctx().clone(), ver, url, name);
                        }
                        if ui.small_button("Later").clicked() {
                            self.dismissed_helmx_banner = true;
                        }
                    });
                });
            ui.add_space(6.0);
        }

        if !self.dismissed_sing_box_banner
            && let Some((ver, url)) = self.sing_box_update_available()
        {
            let cur = self.sing_box_version.clone().unwrap_or_default();
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(18, 42, 30))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(76, 209, 128)))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .corner_radius(egui::CornerRadius::same(4))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            egui::Color32::from_rgb(76, 209, 128),
                            format!("Update available: sing-box v{cur} -> v{ver}"),
                        );
                        if ui.small_button("Update sing-box").clicked() {
                            self.start_sing_box_download(
                                ui.ctx().clone(),
                                Some(ver),
                                Some(url),
                            );
                        }
                        if ui.small_button("Later").clicked() {
                            self.dismissed_sing_box_banner = true;
                        }
                    });
                });
            ui.add_space(6.0);
        }

        if !self.dismissed_rule_sets_banner
            && let Some(tags) = self.last_check.as_ref().and_then(|c| {
                if c.rule_set_updates.is_empty() {
                    None
                } else {
                    Some(
                        c.rule_set_updates
                            .iter()
                            .map(|u| u.tag.clone())
                            .collect::<Vec<_>>(),
                    )
                }
            })
        {
            let label = if tags.len() == 1 {
                format!("Rule set update available: {}", tags[0])
            } else {
                format!("Rule set updates available ({}): {}", tags.len(), tags.join(", "))
            };
            let downloading = self.rule_set_dl_rx.is_some();
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(42, 34, 18))
                .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(245, 190, 75)))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .corner_radius(egui::CornerRadius::same(4))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(egui::Color32::from_rgb(252, 211, 77), label);
                        let btn_text = if downloading {
                            "Updating..."
                        } else if tags.len() == 1 {
                            "Update Rule Set"
                        } else {
                            "Update Rule Sets"
                        };
                        if ui
                            .add_enabled(!downloading, egui::Button::new(btn_text).small())
                            .clicked()
                        {
                            self.start_rule_set_updates(ui.ctx().clone());
                        }
                        if ui.small_button("Later").clicked() {
                            self.dismissed_rule_sets_banner = true;
                        }
                    });
                });
            ui.add_space(6.0);
        }
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("header_panel").show(ui, |ui| {
            ui.add_space(6.0);
            self.render_update_banner(ui);
            let mut engine_error: Option<String> = None;
            ui.horizontal(|ui| {
                ui.heading("HelmX");
                ui.label(
                    egui::RichText::new(format!("v{APP_VERSION}"))
                        .color(egui::Color32::GRAY)
                        .small(),
                );
                ui.add_space(12.0);

                match self.runner.state() {
                    EngineState::Running { pid, .. } => {
                        ui.colored_label(
                            egui::Color32::from_rgb(76, 209, 128),
                            format!("● Running (PID {pid})"),
                        );
                        if self.runner.is_dirty(&self.settings) {
                            ui.add_space(6.0);
                            egui::Frame::new()
                                .fill(egui::Color32::from_rgb(66, 48, 12))
                                .stroke(egui::Stroke::new(
                                    1.0,
                                    egui::Color32::from_rgb(245, 190, 75),
                                ))
                                .inner_margin(egui::Margin::symmetric(6, 2))
                                .corner_radius(egui::CornerRadius::same(4))
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new("● Pending Changes")
                                                .color(egui::Color32::from_rgb(252, 211, 77))
                                                .small(),
                                        )
                                        .sense(egui::Sense::hover()),
                                    )
                                    .on_hover_text(
                                        "Settings or rules changed since TUN started. Click Apply & Restart to activate them.",
                                    );
                                });
                        }
                    }
                    EngineState::Stopped => {
                        ui.colored_label(egui::Color32::GRAY, "● Stopped");
                    }
                    EngineState::Error(err) => {
                        engine_error = Some(err.clone());
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new("● Error")
                                    .color(egui::Color32::from_rgb(240, 98, 98)),
                            )
                            .sense(egui::Sense::hover()),
                        )
                        .on_hover_text(err);
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.runner.is_running() {
                        if ui.button("Stop TUN").clicked() {
                            self.runner.stop();
                            self.status_message = Some(("TUN stopped.".to_string(), false));
                        }
                        if self.runner.is_dirty(&self.settings)
                            && ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Apply & Restart")
                                            .color(egui::Color32::from_rgb(20, 16, 4))
                                            .strong(),
                                    )
                                    .fill(egui::Color32::from_rgb(245, 190, 75)),
                                )
                                .on_hover_text("Apply pending changes and restart sing-box TUN")
                                .clicked()
                            && self.validate_proxy_input().is_ok()
                        {
                            self.persist();
                            match self.runner.start(&self.base_dir, &self.settings) {
                                Ok(()) => {
                                    self.status_message =
                                        Some(("Config applied and restarted.".to_string(), false));
                                }
                                Err(_) => {
                                    self.status_message = Some((
                                        "Failed to apply config. See error details above."
                                            .to_string(),
                                        true,
                                    ));
                                }
                            }
                        }
                    } else if ui.button("Start TUN").clicked()
                        && self.validate_proxy_input().is_ok()
                    {
                        self.persist();
                        match self.runner.start(&self.base_dir, &self.settings) {
                            Ok(()) => {
                                self.status_message =
                                    Some(("TUN started successfully.".to_string(), false));
                            }
                            Err(_) => {
                                self.status_message = Some((
                                    "Failed to start TUN. See error details above.".to_string(),
                                    true,
                                ));
                            }
                        }
                    }
                });
            });

            if let Some(err) = engine_error {
                ui.add_space(4.0);
                let mut dismiss = false;
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(46, 20, 22))
                    .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(240, 98, 98)))
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .corner_radius(egui::CornerRadius::same(4))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(err.as_str())
                                    .color(egui::Color32::from_rgb(252, 165, 165))
                                    .small(),
                            )
                            .wrap(),
                        );
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.small_button("Copy Error").clicked() {
                                ui.ctx().copy_text(err.clone());
                                self.status_message =
                                    Some(("Error copied to clipboard.".to_string(), false));
                            }
                            if ui.small_button("Dismiss").clicked() {
                                dismiss = true;
                            }
                        });
                    });
                if dismiss {
                    self.runner.clear_error();
                }
            }

            if !self.elevated {
                ui.add_space(4.0);
                let priv_msg = if cfg!(windows) {
                    "Warning: Not running as Administrator. TUN mode requires elevation."
                } else {
                    "Warning: Not running as root (sudo). TUN mode requires elevated privileges."
                };
                ui.colored_label(egui::Color32::from_rgb(245, 190, 75), priv_msg);
            }
            if self.startup_checks_done
                && find_sing_box_binary(&self.base_dir).is_none()
                && self.active_download.is_none()
            {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    let bin = sing_box_binary_name();
                    ui.colored_label(
                        egui::Color32::from_rgb(240, 98, 98),
                        format!("Missing core/{bin}."),
                    );
                    if ui.small_button("Download sing-box").clicked() {
                        self.start_sing_box_download(ui.ctx().clone(), None, None);
                    }
                });
            }

            ui.add_space(6.0);
            ui.separator();

            // Quick upstream & mode bar
            ui.horizontal(|ui| {
                ui.label("Proxy:");
                ui.strong(self.active_proxy_display());
                if ui.small_button("Manage").clicked() {
                    self.active_tab = Tab::Proxies;
                }
                let test_label = if self.testing_proxy {
                    "Testing..."
                } else {
                    "Test"
                };
                if ui
                    .add_enabled(!self.testing_proxy, egui::Button::new(test_label).small())
                    .on_hover_text("Check active proxy connectivity, latency, and exit IP")
                    .clicked()
                {
                    let target_id = if self.settings.enable_proxy_failover {
                        self.live_active_proxy
                            .clone()
                            .unwrap_or_else(|| "proxy-primary".to_string())
                    } else {
                        let sel = self.settings.active_proxy_id.trim();
                        if sel.is_empty() {
                            "proxy-primary".to_string()
                        } else {
                            sel.to_string()
                        }
                    };
                    if let Some(cfg) = self.proxy_config_for_id(&target_id) {
                        self.testing_proxy = true;
                        self.proxy_test_result = None;
                        self.proxy_test_rx = Some(spawn_proxy_test(cfg, ui.ctx().clone()));
                    }
                }

                ui.separator();
                ui.label("Mode:");
                if ui
                    .radio_value(
                        &mut self.settings.routing_mode,
                        RoutingMode::Whitelist,
                        "Whitelist (only listed -> proxy)",
                    )
                    .changed()
                {
                    self.persist();
                }
                if ui
                    .radio_value(
                        &mut self.settings.routing_mode,
                        RoutingMode::Blacklist,
                        "Blacklist (all -> proxy except listed)",
                    )
                    .changed()
                {
                    self.persist();
                }
            });

            if let Some(result) = self.proxy_test_result.clone() {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    match result {
                        Ok(res) => {
                            let ip_part = res
                                .exit_ip
                                .as_deref()
                                .map(|ip| format!(" · Exit IP: {ip}"))
                                .unwrap_or_default();
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!(
                                        "✓ Proxy OK · {} ms{ip_part}",
                                        res.latency_ms
                                    ))
                                    .color(egui::Color32::from_rgb(76, 209, 128))
                                    .small(),
                                )
                                .wrap(),
                            )
                            .on_hover_text(format!("Tested via {}", res.endpoint));
                        }
                        Err(err) => {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!("✗ Proxy test failed: {err}"))
                                        .color(egui::Color32::from_rgb(240, 98, 98))
                                        .small(),
                                )
                                .wrap(),
                            );
                        }
                    }
                    if ui.small_button("Dismiss").clicked() {
                        self.clear_proxy_test();
                    }
                });
            }

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let proxy_count = if self.settings.proxy_host.trim().is_empty()
                    && self.settings.extra_proxies.is_empty()
                {
                    "Proxies".to_string()
                } else {
                    format!("Proxies ({})", 1 + self.settings.extra_proxies.len())
                };
                ui.selectable_value(&mut self.active_tab, Tab::Proxies, proxy_count);
                ui.selectable_value(&mut self.active_tab, Tab::Rules, "Process Rules");
                ui.selectable_value(
                    &mut self.active_tab,
                    Tab::TrafficRules,
                    format!("Host & Port ({})", self.settings.traffic_rules.len()),
                );
                let rs_label = if self.settings.rule_sets.is_empty() {
                    "Rule Sets".to_string()
                } else {
                    format!("Rule Sets ({})", self.settings.rule_sets.len())
                };
                ui.selectable_value(&mut self.active_tab, Tab::RuleSets, rs_label);
                ui.selectable_value(&mut self.active_tab, Tab::Processes, "Running Processes");
                let conn_label = if self.runner.active_api().is_some()
                    && !self.connections_snapshot.connections.is_empty()
                {
                    format!("Connections ({})", self.connections_snapshot.connections.len())
                } else {
                    "Connections".to_string()
                };
                ui.selectable_value(&mut self.active_tab, Tab::Connections, conn_label);
                ui.selectable_value(&mut self.active_tab, Tab::Settings, "Settings & Exclusions");
                ui.selectable_value(&mut self.active_tab, Tab::Logs, "Logs");
            });
            ui.add_space(4.0);
        });
    }

    fn render_footer(&self, ui: &mut egui::Ui) {
        egui::Panel::bottom("footer_panel").show(ui, |ui| {
            let tip = if let Some((msg, is_err)) = &self.status_message {
                (
                    msg.as_str(),
                    if *is_err {
                        egui::Color32::from_rgb(240, 98, 98)
                    } else {
                        egui::Color32::from_rgb(130, 210, 150)
                    },
                )
            } else {
                let msg = if TrayController::is_supported() {
                    "Tip: Clicking X asks whether to minimize to System Tray or exit (configurable in Settings)."
                } else {
                    "Tip: Add rules by process name or full path, then click Start TUN."
                };
                (msg, egui::Color32::GRAY)
            };
            ui.add(egui::Label::new(egui::RichText::new(tip.0).color(tip.1)).wrap());
        });
    }

    fn render_rules_tab(&mut self, ui: &mut egui::Ui) {
        let mode_desc = match self.settings.routing_mode {
            RoutingMode::Whitelist => {
                "Enabled processes below are routed through the upstream proxy. Everything else goes direct."
            }
            RoutingMode::Blacklist => {
                "Enabled processes below bypass the proxy (direct). Everything else is routed through the proxy."
            }
        };
        ui.label(egui::RichText::new(mode_desc).color(egui::Color32::LIGHT_GRAY));
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            let rule_hint = if cfg!(windows) {
                "Add process name (e.g. chrome.exe) or comma/semicolon list..."
            } else {
                "Add process name (e.g. firefox) or comma/semicolon list..."
            };
            ui.add(
                egui::TextEdit::singleline(&mut self.manual_rule_text)
                    .hint_text(rule_hint)
                    .desired_width(360.0),
            );
            if ui.button("Add").clicked() {
                let tokens: Vec<String> = self
                    .manual_rule_text
                    .split([';', ',', '\n', '\r'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if !tokens.is_empty() {
                    for raw in tokens {
                        if raw.contains('\\') || raw.contains('/') {
                            let name = PathBuf::from(&raw)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or(&raw)
                                .to_string();
                            self.add_rule(name, Some(raw), MatchBy::FullPath);
                        } else {
                            self.add_rule(raw, None, MatchBy::Name);
                        }
                    }
                    self.manual_rule_text.clear();
                }
            }
            let browse_label = if cfg!(windows) {
                "Browse .exe..."
            } else {
                "Browse binary..."
            };
            if ui.button(browse_label).clicked() {
                let mut dialog = rfd::FileDialog::new();
                if cfg!(windows) {
                    dialog = dialog.add_filter("Executable", &["exe"]);
                }
                if let Some(file) = dialog.pick_file() {
                    let path = file.to_string_lossy().to_string();
                    let name = file
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("app")
                        .to_string();
                    self.add_rule(name, Some(path), MatchBy::FullPath);
                }
            }
            if ui.button("Check Config").clicked()
                && self.validate_proxy_input().is_ok()
            {
                self.persist();
                match self.runner.check_config(&self.base_dir, &self.settings) {
                    Ok(msg) => self.status_message = Some((msg, false)),
                    Err(e) => self.status_message = Some((e, true)),
                }
            }
        });

        ui.add_space(8.0);
        ui.separator();

        if self.settings.rules.is_empty() {
            ui.add_space(16.0);
            ui.label("No process rules yet. Use the 'Running Processes' tab, browse an .exe, or type a name above.");
            return;
        }

        let query = self.rules_search.trim().to_lowercase();
        let matched_indices: Vec<usize> = self
            .settings
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                if query.is_empty() {
                    return true;
                }
                rule.name.to_lowercase().contains(&query)
                    || rule
                        .path
                        .as_deref()
                        .is_some_and(|p| p.to_lowercase().contains(&query))
            })
            .map(|(idx, _)| idx)
            .collect();

        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.rules_search)
                    .hint_text("Filter by process or path...")
                    .desired_width(240.0),
            );
            if !self.rules_search.is_empty() && ui.small_button("Clear").clicked() {
                self.rules_search.clear();
            }
            ui.colored_label(
                egui::Color32::GRAY,
                format!("Showing {}/{}", matched_indices.len(), self.settings.rules.len()),
            );
        });
        ui.add_space(4.0);

        let mut edit_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut changed = false;
        let show_outbound_col = self.settings.routing_mode == RoutingMode::Whitelist
            && (!self.settings.extra_proxies.is_empty()
                || self
                    .settings
                    .rules
                    .iter()
                    .any(|r| !r.outbound_id.trim().is_empty()));
        let extra_proxies_snapshot = self.settings.extra_proxies.clone();
        let enable_failover = self.settings.enable_proxy_failover;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("rules_grid")
                .num_columns(if show_outbound_col { 6 } else { 5 })
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("On");
                    ui.strong("Process");
                    ui.strong("Match By");
                    ui.strong("Path");
                    if show_outbound_col {
                        ui.strong("Outbound");
                    }
                    ui.strong("Actions");
                    ui.end_row();

                    for idx in matched_indices {
                        let rule = &mut self.settings.rules[idx];
                        if ui.checkbox(&mut rule.enabled, "").changed() {
                            changed = true;
                        }
                        ui.label(&rule.name);
                        let match_label = match rule.match_by {
                            MatchBy::Name => "Name",
                            MatchBy::FullPath => "Full Path",
                        };
                        ui.label(egui::RichText::new(match_label).color(egui::Color32::LIGHT_GRAY));
                        show_path_cell(ui, rule.path.as_deref(), 40);
                        if show_outbound_col {
                            let label = format_proxy_action_label(
                                &rule.outbound_id,
                                &extra_proxies_snapshot,
                                enable_failover,
                            );
                            ui.colored_label(egui::Color32::from_rgb(56, 189, 248), label);
                        }
                        ui.horizontal(|ui| {
                            if ui.small_button("Edit").clicked() {
                                edit_idx = Some(idx);
                            }
                            if ui.small_button("Del").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some(idx) = edit_idx {
            self.open_edit_proc_rule(idx);
        }
        if let Some(idx) = remove_idx {
            self.settings.rules.remove(idx);
            changed = true;
        }
        if changed {
            self.persist();
        }
    }

    fn open_edit_proc_rule(&mut self, idx: usize) {
        if let Some(rule) = self.settings.rules.get(idx).cloned() {
            self.draft_proc_path_text = rule.path.clone().unwrap_or_default();
            self.draft_proc_rule = rule;
            self.draft_proc_rule_error = None;
            self.editing_proc_rule_idx = Some(idx);
        }
    }

    fn render_process_rule_dialog(&mut self, ctx: &egui::Context) {
        let Some(target_idx) = self.editing_proc_rule_idx else {
            return;
        };
        let mut close_dialog = false;
        let mut save_rule = false;

        let (max_w, max_h) = modal_max_bounds(ctx);
        let min_size = egui::vec2(380.0, 220.0);
        let initial_size = resolve_dialog_size(
            self.settings.dialog_sizes.get("process_rule").copied(),
            egui::vec2(460.0, 250.0),
            min_size,
            max_w,
            max_h,
        );
        let mut measured_size = None;

        egui::Window::new("Edit Process Rule")
            .id(egui::Id::unique("process_rule_dialog"))
            .collapsible(false)
            .resizable(true)
            .default_size(initial_size)
            .default_pos(centered_default_pos(ctx, initial_size))
            .min_size(min_size)
            .max_size(egui::vec2(max_w, max_h))
            .constrain_to(ctx.content_rect())
            .show(ctx, |ui| {
                let avail = ui.available_size();
                measured_size = Some(avail);
                let body_max_h = (avail.y - 44.0).max(100.0);
                let field_w = (avail.x - 130.0).max(160.0);

                egui::ScrollArea::vertical()
                    .id_salt("process_rule_dialog_scroll")
                    .max_height(body_max_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("process_rule_form")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Enabled:");
                                ui.checkbox(&mut self.draft_proc_rule.enabled, "");
                                ui.end_row();

                                ui.label("Process name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_proc_rule.name)
                                        .hint_text("e.g. firefox.exe")
                                        .desired_width(field_w),
                                );
                                ui.end_row();

                                ui.label("Match by:");
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(
                                        &mut self.draft_proc_rule.match_by,
                                        MatchBy::Name,
                                        "Name",
                                    );
                                    ui.radio_value(
                                        &mut self.draft_proc_rule.match_by,
                                        MatchBy::FullPath,
                                        "Full Path",
                                    );
                                });
                                ui.end_row();

                                ui.label("Path:");
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.draft_proc_path_text)
                                            .hint_text("Optional (required for Full Path)")
                                            .desired_width((field_w - 76.0).max(110.0)),
                                    );
                                    if ui.button("Browse...").clicked() {
                                        let mut dialog = rfd::FileDialog::new();
                                        if cfg!(windows) {
                                            dialog = dialog.add_filter("Executable", &["exe"]);
                                        }
                                        if let Some(path) = dialog.pick_file() {
                                            self.draft_proc_path_text =
                                                path.to_string_lossy().to_string();
                                            if self.draft_proc_rule.name.trim().is_empty()
                                                && let Some(file_name) =
                                                    path.file_name().and_then(|s| s.to_str())
                                            {
                                                self.draft_proc_rule.name = file_name.to_string();
                                            }
                                        }
                                    }
                                });
                                ui.end_row();

                                if self.settings.routing_mode == RoutingMode::Whitelist
                                    && (!self.settings.extra_proxies.is_empty()
                                        || !self.draft_proc_rule.outbound_id.trim().is_empty())
                                {
                                    ui.label("Outbound:");
                                    Self::render_outbound_selector(
                                        ui,
                                        "proc_dialog_outbound_combo",
                                        &self.settings.proxy_host,
                                        self.settings.proxy_port,
                                        &self.settings.extra_proxies,
                                        self.settings.enable_proxy_failover,
                                        &mut self.draft_proc_rule.outbound_id,
                                    );
                                    ui.end_row();
                                }
                            });

                        if let Some(err) = &self.draft_proc_rule_error {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(err)
                                        .color(egui::Color32::from_rgb(240, 98, 98))
                                        .small(),
                                )
                                .wrap(),
                            );
                        }
                    });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save Rule").clicked() {
                        save_rule = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close_dialog = true;
                    }
                });
            });

        if let Some(size) = measured_size
            && maybe_save_dialog_size(&mut self.settings, ctx, "process_rule", size, min_size)
        {
            self.persist();
        }

        if save_rule {
            let clean_name = self.draft_proc_rule.name.trim().to_string();
            let clean_path = self.draft_proc_path_text.trim().to_string();
            if clean_name.is_empty() {
                self.draft_proc_rule_error = Some("Process name cannot be empty.".to_string());
            } else if self.draft_proc_rule.match_by == MatchBy::FullPath && clean_path.is_empty() {
                self.draft_proc_rule_error =
                    Some("Path is required when Match by is set to Full Path.".to_string());
            } else if target_idx < self.settings.rules.len() {
                let mut updated = self.draft_proc_rule.clone();
                updated.name = clean_name;
                updated.path = if clean_path.is_empty() {
                    None
                } else {
                    Some(clean_path)
                };
                self.settings.rules[target_idx] = updated;
                self.persist();
                self.status_message = Some(("Process rule saved.".to_string(), false));
                close_dialog = true;
            } else {
                close_dialog = true;
            }
        }
        if close_dialog {
            self.editing_proc_rule_idx = None;
            self.draft_proc_rule_error = None;
        }
    }

    fn render_processes_tab(&mut self, ui: &mut egui::Ui) {
        if self.last_refresh.elapsed() > Duration::from_secs(10) {
            self.refresh_processes();
        }

        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.process_search)
                    .hint_text("Filter by name or path...")
                    .desired_width(280.0),
            );
            if ui.button("Refresh").clicked() {
                self.refresh_processes();
            }
        });

        ui.add_space(6.0);
        ui.separator();

        let query = self.process_search.trim().to_lowercase();
        let snapshot: Vec<RunningProcess> = self
            .running_processes
            .iter()
            .filter(|p| {
                if query.is_empty() {
                    return true;
                }
                p.name.to_lowercase().contains(&query)
                    || p.path
                        .as_deref()
                        .is_some_and(|s| s.to_lowercase().contains(&query))
            })
            .cloned()
            .collect();

        let mut to_add: Option<(String, Option<String>, MatchBy)> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("proc_grid")
                .num_columns(5)
                .striped(true)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    ui.strong("Process");
                    ui.strong("Count");
                    ui.strong("Executable Path");
                    ui.strong("");
                    ui.strong("");
                    ui.end_row();

                    for proc_item in &snapshot {
                        let proc_display = truncate_middle(&proc_item.name, 32);
                        let name_resp = ui
                            .add(egui::Label::new(proc_display).sense(egui::Sense::hover()));
                        if proc_item.name.chars().count() > 32 {
                            name_resp.on_hover_text(&proc_item.name);
                        }
                        ui.label(proc_item.count.to_string());
                        show_path_cell(ui, proc_item.path.as_deref(), 52);

                        let in_rules = is_process_in_rules(
                            &self.settings.rules,
                            &proc_item.name,
                            proc_item.path.as_deref(),
                        );
                        let name_btn = ui.add_enabled(!in_rules, egui::Button::new("+ Name"));
                        if in_rules {
                            name_btn.on_disabled_hover_text("Already in Process Rules");
                        } else if name_btn.clicked() {
                            to_add = Some((
                                proc_item.name.clone(),
                                proc_item.path.clone(),
                                MatchBy::Name,
                            ));
                        }
                        let path_btn = ui.add_enabled(
                            !in_rules && proc_item.path.is_some(),
                            egui::Button::new("+ Path"),
                        );
                        if in_rules {
                            path_btn.on_disabled_hover_text("Already in Process Rules");
                        } else if path_btn.clicked() {
                            to_add = Some((
                                proc_item.name.clone(),
                                proc_item.path.clone(),
                                MatchBy::FullPath,
                            ));
                        }
                        ui.end_row();
                    }
                });
        });

        if let Some((name, path, by)) = to_add {
            self.add_rule(name, path, by);
        }
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Versions & Updates");
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("HelmX: v{APP_VERSION}"));
                if let Some(check) = &self.last_check
                    && let Some(latest) = &check.helmx_latest
                {
                    ui.colored_label(egui::Color32::GRAY, format!("(latest: v{latest})"));
                }
            });
            if let Some(check) = &self.last_check
                && check.helmx_latest.is_none()
                && let Some(err) = &check.helmx_error
            {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("  ! {err}"))
                            .color(egui::Color32::from_rgb(245, 190, 75))
                            .small(),
                    )
                    .wrap(),
                );
            }
            ui.horizontal_wrapped(|ui| {
                let cur_sb = self
                    .sing_box_version
                    .as_deref()
                    .map(|v| format!("v{v}"))
                    .unwrap_or_else(|| {
                        if !self.startup_checks_done || self.checking_updates {
                            "Checking...".to_string()
                        } else {
                            "Missing".to_string()
                        }
                    });
                ui.label(format!("sing-box: {cur_sb}"));
                if let Some(check) = &self.last_check
                    && let Some(latest) = &check.sing_box_latest
                {
                    ui.colored_label(egui::Color32::GRAY, format!("(latest: v{latest})"));
                }
            });
            if let Some(check) = &self.last_check
                && check.sing_box_latest.is_none()
                && let Some(err) = &check.sing_box_error
            {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("  ! {err}"))
                            .color(egui::Color32::from_rgb(245, 190, 75))
                            .small(),
                    )
                    .wrap(),
                );
                if let Some(check) = &self.last_check
                    && !check.rule_set_updates.is_empty()
                {
                    let rs_tags = check
                        .rule_set_updates
                        .iter()
                        .map(|u| u.tag.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!(
                                "Local rule set updates available: {rs_tags}"
                            ))
                            .color(egui::Color32::from_rgb(252, 211, 77))
                            .small(),
                        )
                        .wrap(),
                    );
                }
            }
            if ui
                .checkbox(
                    &mut self.settings.auto_check_updates,
                    "Automatically check for updates on startup",
                )
                .changed()
            {
                changed = true;
            }
            ui.horizontal(|ui| {
                let busy = self.checking_updates || self.active_download.is_some();
                let check_label = if self.checking_updates {
                    "Checking..."
                } else {
                    "Check for Updates"
                };
                if ui.add_enabled(!busy, egui::Button::new(check_label)).clicked() {
                    self.start_update_check(ui.ctx().clone());
                }
                if let Some((ver, url, name)) = self.helmx_update_available()
                    && ui
                        .add_enabled(!busy, egui::Button::new(format!("Update HelmX to v{ver}")))
                        .clicked()
                {
                    self.start_helmx_update(ui.ctx().clone(), ver, url, name);
                }
                let rs_has_updates = self
                    .last_check
                    .as_ref()
                    .is_some_and(|c| !c.rule_set_updates.is_empty());
                if rs_has_updates
                    && ui
                        .add_enabled(
                            self.rule_set_dl_rx.is_none(),
                            egui::Button::new("Update Rule Sets"),
                        )
                        .clicked()
                {
                    self.start_rule_set_updates(ui.ctx().clone());
                }
                if find_sing_box_binary(&self.base_dir).is_none() {
                    if ui
                        .add_enabled(!busy, egui::Button::new("Download sing-box"))
                        .clicked()
                    {
                        self.start_sing_box_download(ui.ctx().clone(), None, None);
                    }
                } else if let Some((ver, url)) = self.sing_box_update_available()
                    && ui
                        .add_enabled(!busy, egui::Button::new(format!("Update sing-box to v{ver}")))
                        .clicked()
                {
                    self.start_sing_box_download(ui.ctx().clone(), Some(ver), Some(url));
                }
            });

            ui.add_space(12.0);
            ui.separator();
            ui.heading("Proxies");
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("Proxy servers, authentication, live tests, and failover are managed in the Proxies tab.");
                if ui.small_button("Open Proxies Tab").clicked() {
                    self.active_tab = Tab::Proxies;
                }
            });

            ui.add_space(12.0);
            ui.separator();
            ui.heading("TUN & DNS");
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.label("TUN interface name:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.settings.tun_interface_name)
                            .desired_width(160.0),
                    )
                    .changed()
                {
                    changed = true;
                }
                ui.separator();
                ui.label("Stack:");
                egui::ComboBox::from_id_salt("tun_stack_combo")
                    .selected_text(self.settings.tun_stack.label())
                    .width(130.0)
                    .show_ui(ui, |ui| {
                        for st in [TunStack::Mixed, TunStack::System, TunStack::Gvisor] {
                            if ui
                                .selectable_value(&mut self.settings.tun_stack, st, st.label())
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
                ui.separator();
                ui.label("MTU:");
                if ui
                    .add(egui::TextEdit::singleline(&mut self.tun_mtu_text).desired_width(64.0))
                    .changed()
                {
                    if let Ok(mtu) = self.tun_mtu_text.trim().parse::<u16>()
                        && (1280..=9000).contains(&mtu)
                    {
                        self.settings.tun_mtu = mtu;
                        changed = true;
                    }
                }
            });
            let mtu_invalid = self
                .tun_mtu_text
                .trim()
                .parse::<u16>()
                .ok()
                .is_none_or(|m| !(1280..=9000).contains(&m));
            if mtu_invalid {
                ui.colored_label(
                    egui::Color32::from_rgb(240, 98, 98),
                    "TUN MTU must be a number between 1280 and 9000.",
                );
            }

            ui.horizontal_wrapped(|ui| {
                ui.label("Log level:");
                egui::ComboBox::from_id_salt("core_log_level_combo")
                    .selected_text(self.settings.log_level.label())
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        for lvl in [
                            CoreLogLevel::Debug,
                            CoreLogLevel::Info,
                            CoreLogLevel::Warn,
                            CoreLogLevel::Error,
                        ] {
                            if ui
                                .selectable_value(&mut self.settings.log_level, lvl, lvl.label())
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
                ui.separator();
                ui.label("DNS strategy:");
                egui::ComboBox::from_id_salt("dns_strategy_combo")
                    .selected_text(self.settings.dns_strategy.label())
                    .width(120.0)
                    .show_ui(ui, |ui| {
                        for strat in [
                            DnsStrategy::PreferIpv4,
                            DnsStrategy::PreferIpv6,
                            DnsStrategy::Ipv4Only,
                            DnsStrategy::Ipv6Only,
                        ] {
                            if ui
                                .selectable_value(
                                    &mut self.settings.dns_strategy,
                                    strat,
                                    strat.label(),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
            });

            if ui
                .checkbox(
                    &mut self.settings.enable_ipv6,
                    "Enable IPv6 on TUN (adds fdfe:dcba:9876::1/126)",
                )
                .changed()
            {
                changed = true;
            }

            ui.horizontal(|ui| {
                ui.label("DNS mode:");
                if ui
                    .radio_value(
                        &mut self.settings.dns_mode,
                        DnsMode::Proxy,
                        "Proxy DNS (via upstream proxy)",
                    )
                    .changed()
                {
                    changed = true;
                }
                if ui
                    .radio_value(
                        &mut self.settings.dns_mode,
                        DnsMode::Direct,
                        "Direct DNS only",
                    )
                    .changed()
                {
                    changed = true;
                }
            });

            if self.settings.dns_mode == DnsMode::Proxy {
                ui.horizontal(|ui| {
                    ui.label("Proxy DNS protocol:");
                    if ui
                        .radio_value(
                            &mut self.settings.proxy_dns_protocol,
                            ProxyDnsProtocol::Doh,
                            "DoH (HTTPS over TCP)",
                        )
                        .changed()
                    {
                        changed = true;
                    }
                    if ui
                        .radio_value(
                            &mut self.settings.proxy_dns_protocol,
                            ProxyDnsProtocol::Udp,
                            "UDP",
                        )
                        .changed()
                    {
                        changed = true;
                    }
                });

                ui.label("Proxy DNS servers (separate by Enter, ',' or ';'):");
                let proxy_dns_hint = match self.settings.proxy_dns_protocol {
                    ProxyDnsProtocol::Doh => "e.g. https://1.1.1.1/dns-query\nhttps://dns.google/dns-query",
                    ProxyDnsProtocol::Udp => "e.g. 1.1.1.1\n8.8.8.8:53",
                };
                if scrollable_multiline(
                    ui,
                    "settings_proxy_dns_scroll",
                    &mut self.settings.proxy_dns_server,
                    proxy_dns_hint,
                    2,
                    340.0,
                    110.0,
                )
                .changed()
                {
                    changed = true;
                }
                ui.label(
                    egui::RichText::new(
                        "Queried sequentially through the upstream proxy. Supports full DoH URLs, IPs, hostnames, and optional :port.",
                    )
                    .color(egui::Color32::GRAY)
                    .small(),
                );
            }

            ui.add_space(4.0);
            ui.label("Direct DNS servers (separate by Enter, ',' or ';'):");
            if scrollable_multiline(
                ui,
                "settings_direct_dns_scroll",
                &mut self.settings.direct_dns_server,
                "e.g. 10.10.0.5\n192.168.1.1:5353; 8.8.8.8",
                3,
                340.0,
                120.0,
            )
            .changed()
            {
                changed = true;
            }
            ui.label(
                egui::RichText::new(
                    "Queried sequentially in order (fallback on error/NXDOMAIN) for Direct rules and Direct DNS mode. Optional :port supported.",
                )
                .color(egui::Color32::GRAY)
                .small(),
            );

            if ui
                .checkbox(
                    &mut self.settings.bypass_private_ips,
                    "Always bypass LAN / private IP ranges (recommended)",
                )
                .changed()
            {
                changed = true;
            }
            ui.add_space(4.0);
            ui.label("Route Exclude Addresses (separate by Enter, ',' or ';'):");
            if scrollable_multiline(
                ui,
                "settings_route_exclude_scroll",
                &mut self.settings.route_exclude_addresses,
                "e.g. 10.*.*.*\n192.168.0.0/16; 164.215.57.47\n10.0.0.0-10.255.255.255",
                3,
                340.0,
                140.0,
            )
            .changed()
            {
                changed = true;
            }
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "OS-level TUN bypass (merged with leading pure IP-level Direct Host & Port rules). Supports IPv4/IPv6, CIDR, IPv4 ranges, and trailing IPv4 wildcards (10.*.*.*). Domain names/wildcards are NOT supported here — add them in Host & Port (Direct).",
                    )
                    .color(egui::Color32::GRAY)
                    .small(),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            if ui
                .checkbox(
                    &mut self.settings.block_quic_on_http,
                    "Reject UDP/443 (QUIC) for proxied traffic when using HTTP/HTTPS proxy",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.settings.enable_live_monitor,
                    "Enable Live Connections monitor (local loopback clash_api)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.settings.enable_kill_switch,
                    "Enable Kill Switch (sing-box level — block unmatched non-Direct traffic)",
                )
                .changed()
            {
                changed = true;
            }
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "In Whitelist mode, traffic not matching Direct/exclusions or Proxy rules is rejected instead of falling back to direct. In Blacklist mode, unmatched traffic fails closed on the proxy (and UDP/443 QUIC is rejected on HTTP/HTTPS proxies). Full blocking while HelmX is closed requires an OS firewall (WFP / nftables / pf).",
                    )
                    .color(egui::Color32::GRAY)
                    .small(),
                )
                .wrap(),
            );

            ui.add_space(12.0);
            ui.separator();
            ui.heading("Startup");
            ui.add_space(4.0);
            if autostart::is_supported() {
                if ui
                    .checkbox(
                        &mut self.settings.start_on_login,
                        "Start HelmX on OS login (app only)",
                    )
                    .changed()
                {
                    let target = self.settings.start_on_login;
                    match autostart::set_enabled(target) {
                        Ok(()) => {
                            changed = true;
                            self.status_message = Some((
                                if target {
                                    "Enabled start on OS login.".to_string()
                                } else {
                                    "Disabled start on OS login.".to_string()
                                },
                                false,
                            ));
                        }
                        Err(err) => {
                            self.settings.start_on_login = !target;
                            self.status_message = Some((err, true));
                        }
                    }
                }
            }
            if ui
                .checkbox(
                    &mut self.settings.auto_start_tun,
                    "Auto-start TUN on launch (when proxy IP & port are configured)",
                )
                .changed()
            {
                changed = true;
            }

            ui.add_space(12.0);
            ui.separator();
            ui.heading("Backup & Import / Export");
            ui.add_space(4.0);
            ui.checkbox(
                &mut self.export_include_credentials,
                "Include proxy username & password when exporting all settings",
            );
            ui.horizontal(|ui| {
                if ui.button("Export Rules Only...").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("helmx-rules.json")
                        .add_filter("JSON", &["json"])
                        .save_file()
                    {
                        match export_rules_only_json(&self.settings)
                            .and_then(|json| {
                                std::fs::write(&path, json)
                                    .map_err(|e| format!("Failed to write file: {e}"))
                            }) {
                            Ok(()) => {
                                self.status_message = Some((
                                    format!("Exported rules to {}", path.display()),
                                    false,
                                ));
                            }
                            Err(err) => {
                                self.status_message = Some((err, true));
                            }
                        }
                    }
                }
                if ui.button("Export All Settings...").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("helmx-settings.json")
                        .add_filter("JSON", &["json"])
                        .save_file()
                    {
                        match export_settings_json(&self.settings, self.export_include_credentials)
                            .and_then(|json| {
                                std::fs::write(&path, json)
                                    .map_err(|e| format!("Failed to write file: {e}"))
                            }) {
                            Ok(()) => {
                                let note = if self.export_include_credentials {
                                    " (with credentials)"
                                } else {
                                    " (credentials omitted)"
                                };
                                self.status_message = Some((
                                    format!("Exported settings{note} to {}", path.display()),
                                    false,
                                ));
                            }
                            Err(err) => {
                                self.status_message = Some((err, true));
                            }
                        }
                    }
                }
                if ui.button("Import JSON...").clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("JSON", &["json"])
                        .pick_file()
                {
                    match std::fs::read_to_string(&path)
                        .map_err(|e| format!("Failed to read file: {e}"))
                        .and_then(|raw| parse_import_json(&raw))
                    {
                        Ok(imported) => {
                            let validation = match &imported {
                                ImportedData::Full(s) => s
                                    .traffic_rules
                                    .iter()
                                    .try_for_each(validate_traffic_rule)
                                    .and_then(|()| {
                                        s.rule_sets.iter().try_for_each(validate_rule_set)
                                    })
                                    .and_then(|()| {
                                        s.extra_proxies
                                            .iter()
                                            .try_for_each(validate_proxy_endpoint)
                                    }),
                                ImportedData::RulesOnly(r) => r
                                    .traffic_rules
                                    .iter()
                                    .try_for_each(validate_traffic_rule)
                                    .and_then(|()| {
                                        r.rule_sets.iter().try_for_each(validate_rule_set)
                                    }),
                            };
                            match validation {
                                Ok(()) => match imported {
                                    ImportedData::Full(s) => {
                                        self.settings = *s;
                                        self.tun_mtu_text = self.settings.tun_mtu.to_string();
                                        self.proxy_test_states.clear();
                                        self.clear_proxy_test();
                                        changed = true;
                                        self.status_message = Some((
                                            format!("Imported settings from {}", path.display()),
                                            false,
                                        ));
                                    }
                                    ImportedData::RulesOnly(r) => {
                                        self.settings.traffic_rules = r.traffic_rules;
                                        self.settings.rules = r.rules;
                                        if !r.rule_sets.is_empty() {
                                            self.settings.rule_sets = r.rule_sets;
                                        }
                                        changed = true;
                                        self.status_message = Some((
                                            format!("Imported rules from {}", path.display()),
                                            false,
                                        ));
                                    }
                                },
                                Err(err) => {
                                    self.status_message =
                                        Some((format!("Import rejected: {err}"), true));
                                }
                            }
                        }
                        Err(err) => {
                            self.status_message = Some((err, true));
                        }
                    }
                }
            });
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "Import auto-detects rules-only or full settings backups and validates all Host & Port rules before applying.",
                    )
                    .color(egui::Color32::GRAY)
                    .small(),
                )
                .wrap(),
            );

            if TrayController::is_supported() {
                ui.add_space(12.0);
                ui.separator();
                ui.heading("Close Button Behavior");
                ui.label("Choose what happens when you click the window close button (X):");
                ui.add_space(4.0);
                if ui
                    .radio_value(
                        &mut self.settings.close_behavior,
                        CloseBehavior::Ask,
                        "Ask every time",
                    )
                    .changed()
                {
                    changed = true;
                }
                if ui
                    .radio_value(
                        &mut self.settings.close_behavior,
                        CloseBehavior::MinimizeToTray,
                        "Minimize to System Tray",
                    )
                    .changed()
                {
                    changed = true;
                }
                if ui
                    .radio_value(
                        &mut self.settings.close_behavior,
                        CloseBehavior::Exit,
                        "Exit completely",
                    )
                    .changed()
                {
                    changed = true;
                }
            }

            ui.add_space(12.0);
            ui.separator();
            ui.heading("Loop Prevention Exclusions (Always Direct)");
            ui.label(
                "These processes always bypass the proxy to prevent infinite routing loops.",
            );
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                let excl_hint = if cfg!(windows) {
                    "e.g. xray.exe"
                } else {
                    "e.g. xray"
                };
                ui.add(
                    egui::TextEdit::singleline(&mut self.excluded_input)
                        .hint_text(excl_hint)
                        .desired_width(220.0),
                );
                if ui.button("Add Exclusion").clicked() {
                    let item = self.excluded_input.trim().to_string();
                    if !item.is_empty()
                        && !self
                            .settings
                            .excluded_core_processes
                            .iter()
                            .any(|p| p.eq_ignore_ascii_case(&item))
                    {
                        self.settings.excluded_core_processes.push(item);
                        self.excluded_input.clear();
                        changed = true;
                    }
                }
                if ui.button("Reset Defaults").clicked() {
                    self.settings.excluded_core_processes = default_excluded_processes();
                    changed = true;
                }
            });

            ui.add_space(6.0);
            let sing_box_bin = sing_box_binary_name();
            let mut remove_idx = None;
            for (idx, name) in self.settings.excluded_core_processes.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(name);
                    if !name.eq_ignore_ascii_case(sing_box_bin) && ui.small_button("×").clicked() {
                        remove_idx = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_idx {
                self.settings.excluded_core_processes.remove(idx);
                changed = true;
            }
        });

        if changed {
            self.persist();
        }
    }

    fn render_logs_tab(&mut self, ui: &mut egui::Ui) {
        let entries = self.runner.logs_snapshot();
        let mut count_err = 0usize;
        let mut count_warn = 0usize;
        let mut count_info = 0usize;
        let mut count_debug = 0usize;
        for e in &entries {
            match e.level {
                LogLevel::Error => count_err += 1,
                LogLevel::Warn => count_warn += 1,
                LogLevel::Info => count_info += 1,
                LogLevel::Debug => count_debug += 1,
            }
        }

        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut self.log_show_error,
                egui::RichText::new(format!("ERROR ({count_err})"))
                    .color(egui::Color32::from_rgb(240, 98, 98)),
            );
            ui.checkbox(
                &mut self.log_show_warn,
                egui::RichText::new(format!("WARN ({count_warn})"))
                    .color(egui::Color32::from_rgb(245, 190, 75)),
            );
            ui.checkbox(
                &mut self.log_show_info,
                egui::RichText::new(format!("INFO ({count_info})"))
                    .color(egui::Color32::from_rgb(56, 189, 248)),
            );
            ui.checkbox(
                &mut self.log_show_debug,
                egui::RichText::new(format!("DEBUG ({count_debug})")).color(egui::Color32::GRAY),
            );
            ui.separator();
            ui.checkbox(&mut self.follow_logs, "Auto-scroll");
        });

        ui.add_space(4.0);
        let query = self.log_search.trim().to_lowercase();
        let filtered: Vec<&LogEntry> = entries
            .iter()
            .filter(|e| match e.level {
                LogLevel::Error => self.log_show_error,
                LogLevel::Warn => self.log_show_warn,
                LogLevel::Info => self.log_show_info,
                LogLevel::Debug => self.log_show_debug,
            })
            .filter(|e| {
                query.is_empty()
                    || e.clean_line.to_lowercase().contains(&query)
                    || e.message.to_lowercase().contains(&query)
            })
            .collect();

        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.add(
                egui::TextEdit::singleline(&mut self.log_search)
                    .hint_text("Search domain, IP, process, error...")
                    .desired_width(260.0),
            );
            if ui.button("Copy Visible").clicked() {
                let text = filtered
                    .iter()
                    .map(|e| e.clean_line.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.ctx().copy_text(text);
                self.status_message = Some((
                    format!("Copied {} log line(s) to clipboard.", filtered.len()),
                    false,
                ));
            }
            if ui.button("Export Logs...").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("helmx-logs.log")
                    .add_filter("Log / Text", &["log", "txt"])
                    .save_file()
            {
                let text = filtered
                    .iter()
                    .map(|e| e.clean_line.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                match std::fs::write(&path, text) {
                    Ok(()) => {
                        self.status_message = Some((
                            format!(
                                "Exported {} log line(s) to {}",
                                filtered.len(),
                                path.display()
                            ),
                            false,
                        ));
                    }
                    Err(err) => {
                        self.status_message =
                            Some((format!("Failed to export logs: {err}"), true));
                    }
                }
            }
            if ui.button("Clear").clicked() {
                self.runner.clear_logs();
            }
            ui.label(
                egui::RichText::new(format!("{}/{}", filtered.len(), entries.len()))
                    .color(egui::Color32::GRAY)
                    .small(),
            );
        });

        ui.separator();

        if filtered.is_empty() {
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new("No log entries match the current filters.")
                    .color(egui::Color32::GRAY),
            );
            return;
        }

        egui::ScrollArea::vertical()
            .stick_to_bottom(self.follow_logs)
            .show(ui, |ui| {
                for entry in &filtered {
                    let (level_color, bg_msg_color) = match entry.level {
                        LogLevel::Error => (
                            egui::Color32::from_rgb(240, 98, 98),
                            egui::Color32::from_rgb(252, 196, 196),
                        ),
                        LogLevel::Warn => (
                            egui::Color32::from_rgb(245, 190, 75),
                            egui::Color32::from_rgb(252, 232, 182),
                        ),
                        LogLevel::Info => (
                            egui::Color32::from_rgb(56, 189, 248),
                            egui::Color32::from_rgb(218, 226, 234),
                        ),
                        LogLevel::Debug => (egui::Color32::GRAY, egui::Color32::GRAY),
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if !entry.timestamp.is_empty() {
                            ui.label(
                                egui::RichText::new(&entry.timestamp)
                                    .monospace()
                                    .color(egui::Color32::from_rgb(130, 140, 152))
                                    .small(),
                            );
                        }
                        ui.label(
                            egui::RichText::new(format!("{:<5}", entry.level.as_str()))
                                .monospace()
                                .strong()
                                .color(level_color)
                                .small(),
                        );
                        ui.label(
                            egui::RichText::new(&entry.message)
                                .monospace()
                                .color(bg_msg_color)
                                .small(),
                        );
                    });
                }
            });
    }
}

impl HelmXApp {
    fn open_new_traffic_rule(&mut self) {
        self.draft_rule = TrafficRule::default();
        self.draft_rule_error = None;
        self.editing_rule_idx = Some(None);
    }

    fn open_edit_traffic_rule(&mut self, idx: usize) {
        if let Some(rule) = self.settings.traffic_rules.get(idx).cloned() {
            self.draft_rule = rule;
            self.draft_rule_error = None;
            self.editing_rule_idx = Some(Some(idx));
        }
    }

    fn render_connections_tab(&mut self, ui: &mut egui::Ui) {
        if !self.runner.is_running() {
            ui.add_space(16.0);
            ui.label("TUN is stopped. Click 'Start TUN' to inspect live connections.");
            return;
        }
        if self.runner.active_api().is_none() {
            ui.add_space(16.0);
            ui.add(
                egui::Label::new(
                    "Live Connections monitor is disabled for the current session. Enable it in Settings & Exclusions, then click Apply & Restart.",
                )
                .wrap(),
            );
            return;
        }

        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "↑ {} ({})",
                format_rate(self.connections_snapshot.upload_speed),
                format_bytes(self.connections_snapshot.upload_total)
            ));
            ui.separator();
            ui.strong(format!(
                "↓ {} ({})",
                format_rate(self.connections_snapshot.download_speed),
                format_bytes(self.connections_snapshot.download_total)
            ));
            ui.separator();
            let pause_label = if self.connections_paused {
                "Resume"
            } else {
                "Pause"
            };
            if ui.small_button(pause_label).clicked() {
                self.connections_paused = !self.connections_paused;
                if !self.connections_paused {
                    self.connections_last_poll = None;
                }
            }
            if ui
                .add_enabled(
                    !self.connections_snapshot.connections.is_empty(),
                    egui::Button::new("Close All").small(),
                )
                .clicked()
                && let Some(api) = self.runner.active_api().cloned()
            {
                self.conn_action_rx = Some(spawn_close_connection(api, None, ui.ctx().clone()));
            }
        });

        ui.add_space(4.0);
        let process_counts =
            collect_connection_process_counts(&self.connections_snapshot.connections);
        ui.horizontal_wrapped(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.connections_search)
                    .hint_text("Process, host, port, or rule...")
                    .desired_width(210.0),
            );
            ui.label("Process:");
            let proc_selected = match self.connections_pinned_process.as_deref() {
                Some(pinned) => truncate_middle(pinned, 20),
                None => "All".to_string(),
            };
            let proc_combo = egui::ComboBox::from_id_salt("connections_process_filter")
                .selected_text(proc_selected)
                .width(150.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(self.connections_pinned_process.is_none(), "All processes")
                        .clicked()
                    {
                        self.connections_pinned_process = None;
                    }
                    if let Some(pinned) = self.connections_pinned_process.clone()
                        && !process_counts
                            .iter()
                            .any(|(name, _)| name.eq_ignore_ascii_case(&pinned))
                    {
                        let _ = ui.selectable_label(true, format!("{pinned} (0)"));
                    }
                    for (name, count) in &process_counts {
                        let is_selected = self
                            .connections_pinned_process
                            .as_deref()
                            .is_some_and(|p| p.eq_ignore_ascii_case(name));
                        if ui
                            .selectable_label(is_selected, format!("{name} ({count})"))
                            .clicked()
                        {
                            self.connections_pinned_process = Some(name.clone());
                        }
                    }
                });
            if let Some(pinned) = self.connections_pinned_process.as_deref() {
                proc_combo.response.on_hover_text(pinned);
            }
            let filter_label = match self.connections_filter {
                ConnectionsFilter::All => "All",
                ConnectionsFilter::Proxy => "Proxy",
                ConnectionsFilter::Direct => "Direct",
            };
            egui::ComboBox::from_id_salt("connections_filter")
                .selected_text(filter_label)
                .width(80.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.connections_filter, ConnectionsFilter::All, "All");
                    ui.selectable_value(
                        &mut self.connections_filter,
                        ConnectionsFilter::Proxy,
                        "Proxy",
                    );
                    ui.selectable_value(
                        &mut self.connections_filter,
                        ConnectionsFilter::Direct,
                        "Direct",
                    );
                });
            if (!self.connections_search.is_empty()
                || self.connections_filter != ConnectionsFilter::All
                || self.connections_pinned_process.is_some())
                && ui.small_button("Clear").clicked()
            {
                self.connections_search.clear();
                self.connections_filter = ConnectionsFilter::All;
                self.connections_pinned_process = None;
            }
        });

        if let Some(err) = &self.connections_error {
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(err)
                        .color(egui::Color32::from_rgb(245, 190, 75))
                        .small(),
                )
                .wrap(),
            );
        }

        let query = self.connections_search.trim().to_lowercase();
        let filtered: Vec<LiveConnection> = self
            .connections_snapshot
            .connections
            .iter()
            .filter(|c| {
                matches_connection_filter(
                    c,
                    self.connections_pinned_process.as_deref(),
                    self.connections_filter,
                    &query,
                )
            })
            .cloned()
            .collect();

        let mut unlock_clicked = false;
        if let Some(pinned) = self.connections_pinned_process.as_deref() {
            let locked_up_speed: f64 = filtered.iter().map(|c| c.upload_speed).sum();
            let locked_down_speed: f64 = filtered.iter().map(|c| c.download_speed).sum();
            let locked_up_total: u64 = filtered.iter().map(|c| c.upload).sum();
            let locked_down_total: u64 = filtered.iter().map(|c| c.download).sum();
            let accent = if filtered.is_empty() {
                egui::Color32::from_rgb(245, 190, 75)
            } else {
                egui::Color32::from_rgb(56, 189, 248)
            };
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(format!("● Locked: {pinned}")).strong().color(accent));
                ui.label(format!("· {} active", filtered.len()));
                ui.monospace(format!(
                    "· ↑ {} ({})  ↓ {} ({})",
                    format_rate(locked_up_speed),
                    format_bytes(locked_up_total),
                    format_rate(locked_down_speed),
                    format_bytes(locked_down_total),
                ));
                if ui
                    .small_button("Unlock")
                    .on_hover_text("Show connections from all processes")
                    .clicked()
                {
                    unlock_clicked = true;
                }
            });
        }
        if unlock_clicked {
            self.connections_pinned_process = None;
        }

        ui.add_space(6.0);
        ui.separator();

        if filtered.is_empty() {
            ui.add_space(12.0);
            if let Some(pinned) = self.connections_pinned_process.as_deref() {
                let extra = if !query.is_empty() || self.connections_filter != ConnectionsFilter::All
                {
                    " matching the current filter"
                } else {
                    ""
                };
                let mut unlock_empty = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("No active connections for '{pinned}'{extra}."));
                    if ui.small_button("Unlock").clicked() {
                        unlock_empty = true;
                    }
                });
                if unlock_empty {
                    self.connections_pinned_process = None;
                }
            } else {
                ui.label("No active connections match the current filter.");
            }
            return;
        }

        let mut quick_rule_conn: Option<LiveConnection> = None;
        let mut close_id: Option<String> = None;
        let mut toggle_lock_process: Option<String> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("connections_grid")
                .num_columns(7)
                .striped(true)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    ui.strong("Process");
                    ui.strong("Destination");
                    ui.strong("Proto");
                    ui.strong("Outbound");
                    ui.strong("Up / Down");
                    ui.strong("Speed");
                    ui.strong("Actions");
                    ui.end_row();

                    for conn in &filtered {
                        let proc_display = if conn.process_name.is_empty() {
                            "—"
                        } else {
                            conn.process_name.as_str()
                        };
                        let is_locked_row = !conn.process_name.is_empty()
                            && self
                                .connections_pinned_process
                                .as_deref()
                                .is_some_and(|p| p.eq_ignore_ascii_case(&conn.process_name));
                        let proc_text = if is_locked_row {
                            egui::RichText::new(truncate_middle(proc_display, 22))
                                .strong()
                                .color(egui::Color32::from_rgb(56, 189, 248))
                        } else {
                            egui::RichText::new(truncate_middle(proc_display, 22))
                        };
                        let sense = if conn.process_name.is_empty() {
                            egui::Sense::hover()
                        } else {
                            egui::Sense::click()
                        };
                        let mut resp = ui.add(egui::Label::new(proc_text).sense(sense));
                        if !conn.process_name.is_empty() {
                            resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                            if resp.clicked() {
                                toggle_lock_process = Some(conn.process_name.clone());
                            }
                            let action_hint = if is_locked_row {
                                "Click to unlock"
                            } else {
                                "Click to lock on this process"
                            };
                            let path_owned = conn.process_path.clone();
                            resp.on_hover_ui(move |ui| {
                                ui.set_max_width(560.0);
                                if !path_owned.is_empty() {
                                    ui.monospace(&path_owned);
                                }
                                ui.small(action_hint);
                            });
                        } else if !conn.process_path.is_empty() {
                            resp.on_hover_ui(|ui| {
                                ui.set_max_width(560.0);
                                ui.monospace(&conn.process_path);
                            });
                        }

                        show_path_cell(ui, Some(conn.destination.as_str()), 30);
                        ui.label(&conn.network);

                        let ob_lower = conn.outbound.to_ascii_lowercase();
                        let ob_color = if ob_lower.contains("proxy") {
                            egui::Color32::from_rgb(56, 189, 248)
                        } else if ob_lower.contains("direct") {
                            egui::Color32::from_rgb(76, 209, 128)
                        } else {
                            egui::Color32::LIGHT_GRAY
                        };
                        let ob_resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(&conn.outbound).color(ob_color),
                            )
                            .sense(egui::Sense::hover()),
                        );
                        if !conn.rule.is_empty() {
                            ob_resp.on_hover_text(format!("Matched rule: {}", conn.rule));
                        }

                        ui.monospace(format!(
                            "{} / {}",
                            format_bytes(conn.upload),
                            format_bytes(conn.download)
                        ));
                        ui.monospace(format!(
                            "↑{} ↓{}",
                            format_rate(conn.upload_speed),
                            format_rate(conn.download_speed)
                        ));
                        ui.horizontal(|ui| {
                            let lock_label = if is_locked_row { "Unlock" } else { "Lock" };
                            let lock_tip = if is_locked_row {
                                "Unlock this process and show all connections"
                            } else {
                                "Lock view to only show connections from this process"
                            };
                            if ui
                                .add_enabled(
                                    !conn.process_name.is_empty(),
                                    egui::Button::new(lock_label).small(),
                                )
                                .on_hover_text(lock_tip)
                                .clicked()
                            {
                                toggle_lock_process = Some(conn.process_name.clone());
                            }
                            if ui
                                .small_button("+ Rule")
                                .on_hover_text("Create a Host & Port rule from this connection")
                                .clicked()
                            {
                                quick_rule_conn = Some(conn.clone());
                            }
                            if ui
                                .small_button("×")
                                .on_hover_text("Close this connection")
                                .clicked()
                            {
                                close_id = Some(conn.id.clone());
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some(proc_name) = toggle_lock_process {
            if self
                .connections_pinned_process
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&proc_name))
            {
                self.connections_pinned_process = None;
            } else {
                self.connections_pinned_process = Some(proc_name);
            }
        }
        if let Some(conn) = quick_rule_conn {
            self.open_quick_rule_from_connection(&conn);
        }
        if let Some(id) = close_id
            && let Some(api) = self.runner.active_api().cloned()
        {
            self.conn_action_rx = Some(spawn_close_connection(api, Some(id), ui.ctx().clone()));
        }
    }

    fn render_traffic_rules_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("+ New Rule").clicked() {
                self.open_new_traffic_rule();
            }
            if ui.button("Check Config").clicked()
                && self.validate_proxy_input().is_ok()
            {
                self.persist();
                match self.runner.check_config(&self.base_dir, &self.settings) {
                    Ok(msg) => self.status_message = Some((msg, false)),
                    Err(e) => self.status_message = Some((e, true)),
                }
            }
        });

        ui.add_space(8.0);
        ui.separator();

        if self.settings.traffic_rules.is_empty() {
            ui.add_space(16.0);
            ui.label(
                "No Host & Port rules yet. Click '+ New Rule' to route specific domains, IPs/CIDRs, ports, or protocols (Proxy / Direct / Block).",
            );
            return;
        }

        let query = self.traffic_rules_search.trim().to_lowercase();
        let is_filtered = !query.is_empty() || self.traffic_rules_filter != TrafficRuleFilter::All;
        let matched_indices: Vec<usize> = self
            .settings
            .traffic_rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                let filter_ok = match self.traffic_rules_filter {
                    TrafficRuleFilter::All => true,
                    TrafficRuleFilter::Proxy => rule.enabled && rule.action == RuleAction::Proxy,
                    TrafficRuleFilter::Direct => rule.enabled && rule.action == RuleAction::Direct,
                    TrafficRuleFilter::Block => rule.enabled && rule.action == RuleAction::Block,
                    TrafficRuleFilter::Disabled => !rule.enabled,
                };
                if !filter_ok {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                rule.name.to_lowercase().contains(&query)
                    || rule.applications.to_lowercase().contains(&query)
                    || rule.target_hosts.to_lowercase().contains(&query)
                    || rule.target_ports.to_lowercase().contains(&query)
            })
            .map(|(idx, _)| idx)
            .collect();

        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                egui::TextEdit::singleline(&mut self.traffic_rules_search)
                    .hint_text("Name, app, host, or port...")
                    .desired_width(220.0),
            );
            let filter_label = match self.traffic_rules_filter {
                TrafficRuleFilter::All => "All",
                TrafficRuleFilter::Proxy => "Proxy",
                TrafficRuleFilter::Direct => "Direct",
                TrafficRuleFilter::Block => "Block",
                TrafficRuleFilter::Disabled => "Disabled",
            };
            egui::ComboBox::from_id_salt("traffic_rule_filter")
                .selected_text(filter_label)
                .width(90.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.traffic_rules_filter,
                        TrafficRuleFilter::All,
                        "All",
                    );
                    ui.selectable_value(
                        &mut self.traffic_rules_filter,
                        TrafficRuleFilter::Proxy,
                        "Proxy",
                    );
                    ui.selectable_value(
                        &mut self.traffic_rules_filter,
                        TrafficRuleFilter::Direct,
                        "Direct",
                    );
                    ui.selectable_value(
                        &mut self.traffic_rules_filter,
                        TrafficRuleFilter::Block,
                        "Block",
                    );
                    ui.selectable_value(
                        &mut self.traffic_rules_filter,
                        TrafficRuleFilter::Disabled,
                        "Disabled",
                    );
                });
            if is_filtered && ui.small_button("Clear").clicked() {
                self.traffic_rules_search.clear();
                self.traffic_rules_filter = TrafficRuleFilter::All;
            }
            ui.colored_label(
                egui::Color32::GRAY,
                format!(
                    "Showing {}/{}",
                    matched_indices.len(),
                    self.settings.traffic_rules.len()
                ),
            );
        });
        ui.add_space(4.0);

        let len = self.settings.traffic_rules.len();
        let mut changed = false;
        let mut remove_idx: Option<usize> = None;
        let mut edit_idx: Option<usize> = None;
        let mut move_swap: Option<(usize, usize)> = None;
        let mut move_to_edge: Option<(usize, bool)> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("traffic_rules_grid")
                .num_columns(8)
                .striped(true)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("On");
                    ui.strong("Name");
                    ui.strong("Applications");
                    ui.strong("Target Hosts");
                    ui.strong("Ports");
                    ui.strong("Proto");
                    ui.strong("Action");
                    ui.strong("Actions");
                    ui.end_row();

                    for idx in matched_indices {
                        let rule = &mut self.settings.traffic_rules[idx];
                        if ui.checkbox(&mut rule.enabled, "").changed() {
                            changed = true;
                        }
                        let name_display = if rule.name.trim().is_empty() {
                            "—"
                        } else {
                            rule.name.trim()
                        };
                        show_path_cell(ui, Some(name_display), 18);

                        let apps_display = if rule.applications.trim().is_empty() {
                            "Any"
                        } else {
                            rule.applications.trim()
                        };
                        show_path_cell(ui, Some(apps_display), 20);

                        let hosts_display = if rule.target_hosts.trim().is_empty() {
                            "Any"
                        } else {
                            rule.target_hosts.trim()
                        };
                        show_path_cell(ui, Some(hosts_display), 24);

                        let ports_display = if rule.target_ports.trim().is_empty() {
                            "Any"
                        } else {
                            rule.target_ports.trim()
                        };
                        show_path_cell(ui, Some(ports_display), 14);

                        let proto = match rule.protocol {
                            RuleProtocol::Any => "Any",
                            RuleProtocol::Tcp => "TCP",
                            RuleProtocol::Udp => "UDP",
                        };
                        ui.label(proto);

                        let action_label = match rule.action {
                            RuleAction::Proxy => format_proxy_action_label(
                                &rule.outbound_id,
                                &self.settings.extra_proxies,
                                self.settings.enable_proxy_failover,
                            ),
                            RuleAction::Direct => "Direct".to_string(),
                            RuleAction::Block => "Block".to_string(),
                        };
                        let action_color = match rule.action {
                            RuleAction::Proxy => egui::Color32::from_rgb(56, 189, 248),
                            RuleAction::Direct => egui::Color32::from_rgb(76, 209, 128),
                            RuleAction::Block => egui::Color32::from_rgb(240, 98, 98),
                        };
                        ui.colored_label(action_color, action_label);

                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!is_filtered && idx > 0, egui::Button::new("⤒").small())
                                .on_hover_text("Move to top")
                                .clicked()
                            {
                                move_to_edge = Some((idx, true));
                            }
                            if ui
                                .add_enabled(!is_filtered && idx > 0, egui::Button::new("↑").small())
                                .clicked()
                            {
                                move_swap = Some((idx, idx - 1));
                            }
                            if ui
                                .add_enabled(
                                    !is_filtered && idx + 1 < len,
                                    egui::Button::new("↓").small(),
                                )
                                .clicked()
                            {
                                move_swap = Some((idx, idx + 1));
                            }
                            if ui
                                .add_enabled(
                                    !is_filtered && idx + 1 < len,
                                    egui::Button::new("⤓").small(),
                                )
                                .on_hover_text("Move to bottom")
                                .clicked()
                            {
                                move_to_edge = Some((idx, false));
                            }
                            if ui.small_button("Edit").clicked() {
                                edit_idx = Some(idx);
                            }
                            if ui.small_button("Del").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some((idx, to_top)) = move_to_edge {
            let item = self.settings.traffic_rules.remove(idx);
            if to_top {
                self.settings.traffic_rules.insert(0, item);
            } else {
                self.settings.traffic_rules.push(item);
            }
            changed = true;
        }
        if let Some((a, b)) = move_swap {
            self.settings.traffic_rules.swap(a, b);
            changed = true;
        }
        if let Some(idx) = remove_idx {
            self.settings.traffic_rules.remove(idx);
            changed = true;
        }
        if let Some(idx) = edit_idx {
            self.open_edit_traffic_rule(idx);
        }
        if changed {
            self.persist();
        }
    }

    fn render_rule_sets_tab(&mut self, ui: &mut egui::Ui) {
        ui.add(
            egui::Label::new(
                egui::RichText::new(
                    "GeoIP / GeoSite rule sets (.srs or .json), evaluated after Host & Port rules and before Process Rules.",
                )
                .color(egui::Color32::LIGHT_GRAY),
            )
            .wrap(),
        );
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            if ui.button("+ New Rule Set").clicked() {
                self.open_new_rule_set();
            }
            if ui
                .button("+ Iran Bypass (GeoSite + GeoIP)")
                .on_hover_text("Add geosite-ir.srs and geoip-ir.srs routed Direct")
                .clicked()
            {
                let a = self.add_preset_rule_set(preset_iran_geosite());
                let b = self.add_preset_rule_set(preset_iran_geoip());
                if a || b {
                    self.persist();
                    self.status_message = Some((
                        "Added Iran Bypass rule sets. Click Apply & Restart to activate."
                            .to_string(),
                        false,
                    ));
                } else {
                    self.status_message =
                        Some(("Iran Bypass rule sets are already added.".to_string(), false));
                }
            }
            if ui
                .button("+ Block Ads")
                .on_hover_text("Add geosite-category-ads-all.srs with action Block")
                .clicked()
            {
                if self.add_preset_rule_set(preset_block_ads()) {
                    self.persist();
                    self.status_message = Some((
                        "Added Block Ads rule set. Click Apply & Restart to activate."
                            .to_string(),
                        false,
                    ));
                } else {
                    self.status_message =
                        Some(("Block Ads rule set is already added.".to_string(), false));
                }
            }
            if ui.button("Check Config").clicked() && self.validate_proxy_input().is_ok() {
                self.persist();
                match self.runner.check_config(&self.base_dir, &self.settings) {
                    Ok(msg) => self.status_message = Some((msg, false)),
                    Err(e) => self.status_message = Some((e, true)),
                }
            }
            if let Some(tag) = self.rule_set_downloading_tag.as_deref() {
                ui.colored_label(
                    egui::Color32::from_rgb(56, 189, 248),
                    format!("Downloading {tag}..."),
                );
            }
        });
        ui.add_space(6.0);
        ui.separator();

        if self.settings.rule_sets.is_empty() {
            ui.add_space(12.0);
            ui.add(
                egui::Label::new(
                    "No rule sets configured yet. Use '+ Iran Bypass (GeoSite + GeoIP)', '+ Block Ads', or '+ New Rule Set'.",
                )
                .wrap(),
            );
            return;
        }

        let len = self.settings.rule_sets.len();
        let mut changed = false;
        let mut edit_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut move_swap: Option<(usize, usize)> = None;
        let mut download_idx: Option<usize> = None;
        let downloading = self.rule_set_dl_rx.is_some();
        let outdated_tags: Vec<String> = self
            .last_check
            .as_ref()
            .map(|c| c.rule_set_updates.iter().map(|u| u.tag.clone()).collect())
            .unwrap_or_default();

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("rule_sets_grid")
                .num_columns(8)
                .striped(true)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("On");
                    ui.strong("Tag");
                    ui.strong("Name");
                    ui.strong("Type");
                    ui.strong("Source");
                    ui.strong("Action");
                    ui.strong("DNS");
                    ui.strong("Actions");
                    ui.end_row();

                    for (idx, rs) in self.settings.rule_sets.iter_mut().enumerate() {
                        if ui.checkbox(&mut rs.enabled, "").changed() {
                            changed = true;
                        }
                        show_path_cell(ui, Some(rs.tag.trim()), 18);
                        let name_display = if rs.name.trim().is_empty() {
                            "—"
                        } else {
                            rs.name.trim()
                        };
                        show_path_cell(ui, Some(name_display), 22);
                        let src_type = match rs.source_type {
                            RuleSetSourceType::Remote => "Remote",
                            RuleSetSourceType::Local => "Local",
                        };
                        ui.label(src_type);
                        show_path_cell(ui, Some(rs.path_or_url.trim()), 30);

                        let action_label = match rs.action {
                            RuleAction::Proxy => format_proxy_action_label(
                                &rs.outbound_id,
                                &self.settings.extra_proxies,
                                self.settings.enable_proxy_failover,
                            ),
                            RuleAction::Direct => "Direct".to_string(),
                            RuleAction::Block => "Block".to_string(),
                        };
                        let action_color = match rs.action {
                            RuleAction::Proxy => egui::Color32::from_rgb(56, 189, 248),
                            RuleAction::Direct => egui::Color32::from_rgb(76, 209, 128),
                            RuleAction::Block => egui::Color32::from_rgb(240, 98, 98),
                        };
                        ui.colored_label(action_color, action_label);
                        ui.label(if rs.apply_to_dns { "Yes" } else { "No" });

                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(idx > 0, egui::Button::new("↑").small())
                                .clicked()
                            {
                                move_swap = Some((idx, idx - 1));
                            }
                            if ui
                                .add_enabled(idx + 1 < len, egui::Button::new("↓").small())
                                .clicked()
                            {
                                move_swap = Some((idx, idx + 1));
                            }
                            if rs.source_type == RuleSetSourceType::Remote
                                && ui
                                    .add_enabled(!downloading, egui::Button::new("Save").small())
                                    .on_hover_text(
                                        "Download this remote rule set locally into config/rule-sets/",
                                    )
                                    .clicked()
                            {
                                download_idx = Some(idx);
                            } else if rs.source_type == RuleSetSourceType::Local
                                && !rs.source_url.trim().is_empty()
                            {
                                let is_outdated = outdated_tags
                                    .iter()
                                    .any(|t| t.eq_ignore_ascii_case(rs.tag.trim()));
                                let btn = if is_outdated {
                                    egui::Button::new(
                                        egui::RichText::new("Update")
                                            .color(egui::Color32::from_rgb(20, 16, 4))
                                            .small(),
                                    )
                                    .fill(egui::Color32::from_rgb(245, 190, 75))
                                } else {
                                    egui::Button::new("Update").small()
                                };
                                let tip = if is_outdated {
                                    "A newer version is available — click to download"
                                } else {
                                    "Re-download from the saved source URL"
                                };
                                if ui.add_enabled(!downloading, btn).on_hover_text(tip).clicked() {
                                    download_idx = Some(idx);
                                }
                            }
                            if ui.small_button("Edit").clicked() {
                                edit_idx = Some(idx);
                            }
                            if ui.small_button("Del").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                        ui.end_row();
                    }
                });
        });

        if let Some((a, b)) = move_swap {
            self.settings.rule_sets.swap(a, b);
            changed = true;
        }
        if let Some(idx) = remove_idx {
            self.settings.rule_sets.remove(idx);
            changed = true;
        }
        if let Some(idx) = download_idx
            && let Some(rs) = self.settings.rule_sets.get(idx).cloned()
        {
            let dl_url = if rs.source_type == RuleSetSourceType::Remote {
                rs.path_or_url.clone()
            } else {
                rs.source_url.clone()
            };
            self.rule_set_downloading_tag = Some(rs.tag.clone());
            self.rule_set_dl_rx = Some(spawn_rule_set_download(
                self.base_dir.clone(),
                rs.tag,
                dl_url,
                rs.use_proxy_for_download,
                self.proxy_config(),
                ui.ctx().clone(),
            ));
        }
        if let Some(idx) = edit_idx {
            self.open_edit_rule_set(idx);
        }
        if changed {
            self.persist();
        }
    }

    fn render_rule_set_dialog(&mut self, ctx: &egui::Context) {
        let Some(target_idx) = self.editing_rule_set_idx else {
            return;
        };
        let title = if target_idx.is_some() {
            "Edit Rule Set"
        } else {
            "New Rule Set"
        };

        let mut close_dialog = false;
        let mut save_rs = false;
        let mut download_draft = false;
        let downloading = self.rule_set_dl_rx.is_some();

        let (max_w, max_h) = modal_max_bounds(ctx);
        let min_size = egui::vec2(420.0, 290.0);
        let initial_size = resolve_dialog_size(
            self.settings.dialog_sizes.get("rule_set").copied(),
            egui::vec2(540.0, 360.0),
            min_size,
            max_w,
            max_h,
        );
        let mut measured_size = None;

        egui::Window::new(title)
            .id(egui::Id::unique("rule_set_dialog"))
            .collapsible(false)
            .resizable(true)
            .default_size(initial_size)
            .default_pos(centered_default_pos(ctx, initial_size))
            .min_size(min_size)
            .max_size(egui::vec2(max_w, max_h))
            .constrain_to(ctx.content_rect())
            .show(ctx, |ui| {
                let avail = ui.available_size();
                measured_size = Some(avail);
                let body_max_h = (avail.y - 44.0).max(100.0);
                let field_w = (avail.x - 135.0).max(180.0);

                egui::ScrollArea::vertical()
                    .id_salt("rule_set_dialog_scroll")
                    .max_height(body_max_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("rule_set_form")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Enabled:");
                                ui.checkbox(&mut self.draft_rule_set.enabled, "");
                                ui.end_row();

                                ui.label("Tag:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_rule_set.tag)
                                        .hint_text("e.g. geosite-ir or geoip-ir")
                                        .desired_width(field_w),
                                );
                                ui.end_row();

                                ui.label("Name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_rule_set.name)
                                        .hint_text("Optional display label")
                                        .desired_width(field_w),
                                );
                                ui.end_row();

                                ui.label("Source type:");
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(
                                        &mut self.draft_rule_set.source_type,
                                        RuleSetSourceType::Remote,
                                        "Remote URL",
                                    );
                                    ui.radio_value(
                                        &mut self.draft_rule_set.source_type,
                                        RuleSetSourceType::Local,
                                        "Local file",
                                    );
                                });
                                ui.end_row();

                                let src_label = match self.draft_rule_set.source_type {
                                    RuleSetSourceType::Remote => "URL:",
                                    RuleSetSourceType::Local => "File path:",
                                };
                                ui.label(src_label);
                                ui.horizontal(|ui| {
                                    let hint = match self.draft_rule_set.source_type {
                                        RuleSetSourceType::Remote => {
                                            "https://raw.githubusercontent.com/.../geosite-ir.srs"
                                        }
                                        RuleSetSourceType::Local => "Path to .srs or .json file",
                                    };
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.draft_rule_set.path_or_url)
                                            .hint_text(hint)
                                            .desired_width((field_w - 86.0).max(120.0)),
                                    );
                                    match self.draft_rule_set.source_type {
                                        RuleSetSourceType::Local => {
                                            if ui.button("Browse...").clicked()
                                                && let Some(path) = rfd::FileDialog::new()
                                                    .add_filter("Rule Set", &["srs", "json"])
                                                    .pick_file()
                                            {
                                                self.draft_rule_set.path_or_url =
                                                    path.to_string_lossy().to_string();
                                            }
                                        }
                                        RuleSetSourceType::Remote => {
                                            if ui
                                                .add_enabled(!downloading, egui::Button::new("Save Local"))
                                                .on_hover_text(
                                                    "Download file to config/rule-sets/ and switch to Local",
                                                )
                                                .clicked()
                                            {
                                                download_draft = true;
                                            }
                                        }
                                    }
                                });
                                ui.end_row();

                                ui.label("Action:");
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(
                                        &mut self.draft_rule_set.action,
                                        RuleAction::Direct,
                                        "Direct",
                                    );
                                    ui.radio_value(
                                        &mut self.draft_rule_set.action,
                                        RuleAction::Proxy,
                                        "Proxy",
                                    );
                                    ui.radio_value(
                                        &mut self.draft_rule_set.action,
                                        RuleAction::Block,
                                        "Block",
                                    );
                                });
                                ui.end_row();

                                if self.draft_rule_set.action == RuleAction::Proxy
                                    && (!self.settings.extra_proxies.is_empty()
                                        || !self.draft_rule_set.outbound_id.trim().is_empty())
                                {
                                    ui.label("Outbound:");
                                    Self::render_outbound_selector(
                                        ui,
                                        "rule_set_outbound_combo",
                                        &self.settings.proxy_host,
                                        self.settings.proxy_port,
                                        &self.settings.extra_proxies,
                                        self.settings.enable_proxy_failover,
                                        &mut self.draft_rule_set.outbound_id,
                                    );
                                    ui.end_row();
                                }

                                ui.label("DNS rules:");
                                ui.checkbox(
                                    &mut self.draft_rule_set.apply_to_dns,
                                    "Apply in dns.rules (GeoSite)",
                                );
                                ui.end_row();

                                if self.draft_rule_set.source_type == RuleSetSourceType::Remote
                                    || !self.draft_rule_set.source_url.trim().is_empty()
                                {
                                    ui.label("Download:");
                                    ui.checkbox(
                                        &mut self.draft_rule_set.use_proxy_for_download,
                                        "Use upstream proxy (proxy-out)",
                                    );
                                    ui.end_row();
                                }

                                if self.draft_rule_set.source_type == RuleSetSourceType::Remote {
                                    ui.label("Update interval:");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.draft_rule_set.update_interval,
                                        )
                                        .hint_text("e.g. 1d, 7d")
                                        .desired_width(100.0),
                                    );
                                    ui.end_row();
                                } else if !self.draft_rule_set.source_url.trim().is_empty() {
                                    ui.label("Source URL:");
                                    ui.horizontal(|ui| {
                                        let url_text = self.draft_rule_set.source_url.clone();
                                        show_path_cell(ui, Some(url_text.as_str()), 34);
                                        if ui
                                            .add_enabled(!downloading, egui::Button::new("Update").small())
                                            .on_hover_text("Re-download from this URL into config/rule-sets/")
                                            .clicked()
                                        {
                                            download_draft = true;
                                        }
                                    });
                                    ui.end_row();
                                }
                            });

                        if let Some(err) = &self.draft_rule_set_error {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(err)
                                        .color(egui::Color32::from_rgb(240, 98, 98))
                                        .small(),
                                )
                                .wrap(),
                            );
                        }
                    });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save Rule Set").clicked() {
                        save_rs = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close_dialog = true;
                    }
                });
            });

        if let Some(size) = measured_size
            && maybe_save_dialog_size(&mut self.settings, ctx, "rule_set", size, min_size)
        {
            self.persist();
        }

        if download_draft {
            let mut check_rs = self.draft_rule_set.clone();
            let dl_url = if check_rs.source_type == RuleSetSourceType::Remote {
                check_rs.path_or_url.clone()
            } else {
                check_rs.source_type = RuleSetSourceType::Remote;
                check_rs.path_or_url = check_rs.source_url.clone();
                check_rs.source_url.clone()
            };
            match validate_rule_set(&check_rs) {
                Ok(()) => {
                    self.draft_rule_set_error = None;
                    self.rule_set_downloading_tag = Some(check_rs.tag.clone());
                    self.rule_set_dl_rx = Some(spawn_rule_set_download(
                        self.base_dir.clone(),
                        check_rs.tag,
                        dl_url,
                        check_rs.use_proxy_for_download,
                        self.proxy_config(),
                        ctx.clone(),
                    ));
                }
                Err(err) => {
                    self.draft_rule_set_error = Some(err);
                }
            }
        }
        if save_rs {
            match validate_rule_set(&self.draft_rule_set) {
                Ok(()) => {
                    let clean_tag = self.draft_rule_set.tag.trim().to_string();
                    let dup = self
                        .settings
                        .rule_sets
                        .iter()
                        .enumerate()
                        .any(|(i, existing)| {
                            target_idx != Some(i)
                                && existing.tag.trim().eq_ignore_ascii_case(&clean_tag)
                        });
                    if dup {
                        self.draft_rule_set_error =
                            Some(format!("A rule set with tag '{clean_tag}' already exists."));
                    } else {
                        let mut rs = self.draft_rule_set.clone();
                        rs.tag = clean_tag;
                        rs.path_or_url = rs.path_or_url.trim().to_string();
                        rs.update_interval = rs.update_interval.trim().to_string();
                        match target_idx {
                            Some(idx) if idx < self.settings.rule_sets.len() => {
                                self.settings.rule_sets[idx] = rs;
                            }
                            _ => {
                                self.settings.rule_sets.push(rs);
                            }
                        }
                        self.persist();
                        self.status_message = Some(("Rule set saved.".to_string(), false));
                        close_dialog = true;
                    }
                }
                Err(err) => {
                    self.draft_rule_set_error = Some(err);
                }
            }
        }
        if close_dialog {
            self.editing_rule_set_idx = None;
            self.draft_rule_set_error = None;
        }
    }

    fn render_traffic_rule_dialog(&mut self, ctx: &egui::Context) {
        let Some(target_idx) = self.editing_rule_idx else {
            return;
        };
        let title = if target_idx.is_some() {
            "Edit Traffic Rule"
        } else {
            "New Traffic Rule"
        };

        let mut close_dialog = false;
        let mut save_rule = false;

        let (max_w, max_h) = modal_max_bounds(ctx);
        let min_size = egui::vec2(440.0, 360.0);
        let initial_size = resolve_dialog_size(
            self.settings.dialog_sizes.get("traffic_rule").copied(),
            egui::vec2(580.0, 480.0),
            min_size,
            max_w,
            max_h,
        );
        let mut measured_size = None;

        egui::Window::new(title)
            .id(egui::Id::unique("traffic_rule_dialog"))
            .collapsible(false)
            .resizable(true)
            .default_size(initial_size)
            .default_pos(centered_default_pos(ctx, initial_size))
            .min_size(min_size)
            .max_size(egui::vec2(max_w, max_h))
            .constrain_to(ctx.content_rect())
            .show(ctx, |ui| {
                let avail = ui.available_size();
                measured_size = Some(avail);
                let body_max_h = (avail.y - 44.0).max(120.0);
                let field_w = (avail.x - 120.0).max(180.0);

                // Reserve space for fixed rows/labels/hint and distribute extra height across textareas.
                let fixed_overhead = if self.draft_rule.action == RuleAction::Proxy
                    && (!self.settings.extra_proxies.is_empty()
                        || !self.draft_rule.outbound_id.trim().is_empty())
                {
                    225.0
                } else {
                    195.0
                };
                let extra_h = (body_max_h - fixed_overhead - 240.0).max(0.0);
                let apps_h = (56.0 + extra_h * 0.20).clamp(52.0, 240.0);
                let hosts_h = (132.0 + extra_h * 0.65).clamp(90.0, 760.0);
                let ports_h = (52.0 + extra_h * 0.15).clamp(48.0, 180.0);

                egui::ScrollArea::vertical()
                    .id_salt("traffic_rule_dialog_scroll")
                    .max_height(body_max_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Grid::new("traffic_rule_form")
                            .num_columns(2)
                            .spacing([10.0, 8.0])
                            .show(ui, |ui| {
                                ui.label("Enabled:");
                                ui.checkbox(&mut self.draft_rule.enabled, "");
                                ui.end_row();

                                ui.label("Rule Name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_rule.name)
                                        .hint_text("Display label only (e.g. Internal Bank)")
                                        .desired_width(field_w),
                                );
                                ui.end_row();

                                ui.label("Applications:");
                                scrollable_multiline_fill(
                                    ui,
                                    "traffic_rule_apps_scroll",
                                    &mut self.draft_rule.applications,
                                    "Any (separate by Enter, ',' or ';')\ne.g. chrome.exe; curl.exe",
                                    field_w,
                                    apps_h,
                                );
                                ui.end_row();

                                ui.label("Target Hosts:");
                                scrollable_multiline_fill(
                                    ui,
                                    "traffic_rule_hosts_scroll",
                                    &mut self.draft_rule.target_hosts,
                                    "Any (separate by Enter, ',' or ';')\ne.g. *.bki.ir; *bki*; 10.0.0.0/8",
                                    field_w,
                                    hosts_h,
                                );
                                ui.end_row();

                                ui.label("Target Ports:");
                                scrollable_multiline_fill(
                                    ui,
                                    "traffic_rule_ports_scroll",
                                    &mut self.draft_rule.target_ports,
                                    "Any (separate by Enter, ',' or ';')\ne.g. 80; 443; 8000-9000",
                                    field_w,
                                    ports_h,
                                );
                                ui.end_row();

                                ui.label("Protocol:");
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(&mut self.draft_rule.protocol, RuleProtocol::Any, "Any");
                                    ui.radio_value(&mut self.draft_rule.protocol, RuleProtocol::Tcp, "TCP");
                                    ui.radio_value(&mut self.draft_rule.protocol, RuleProtocol::Udp, "UDP");
                                });
                                ui.end_row();

                                ui.label("Action:");
                                ui.horizontal_wrapped(|ui| {
                                    ui.radio_value(&mut self.draft_rule.action, RuleAction::Proxy, "Proxy");
                                    ui.radio_value(&mut self.draft_rule.action, RuleAction::Direct, "Direct");
                                    ui.radio_value(&mut self.draft_rule.action, RuleAction::Block, "Block");
                                });
                                ui.end_row();

                                if self.draft_rule.action == RuleAction::Proxy
                                    && (!self.settings.extra_proxies.is_empty()
                                        || !self.draft_rule.outbound_id.trim().is_empty())
                                {
                                    ui.label("Outbound:");
                                    Self::render_outbound_selector(
                                        ui,
                                        "traffic_rule_outbound_combo",
                                        &self.settings.proxy_host,
                                        self.settings.proxy_port,
                                        &self.settings.extra_proxies,
                                        self.settings.enable_proxy_failover,
                                        &mut self.draft_rule.outbound_id,
                                    );
                                    ui.end_row();
                                }
                            });

                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    "Separate items with Enter, ';' or ','. Rule Name is label only. Hosts: *.domain.com, *keyword*, 10.*.*.*, 10.0.0.0-10.255.255.255, or 10.0.0.0/8. Drag corner to resize.",
                                )
                                .color(egui::Color32::GRAY)
                                .small(),
                            )
                            .wrap(),
                        );

                        if let Some(err) = &self.draft_rule_error {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(err)
                                        .color(egui::Color32::from_rgb(240, 98, 98))
                                        .small(),
                                )
                                .wrap(),
                            );
                        }
                    });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save Rule").clicked() {
                        save_rule = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close_dialog = true;
                    }
                });
            });

        if let Some(size) = measured_size
            && maybe_save_dialog_size(&mut self.settings, ctx, "traffic_rule", size, min_size)
        {
            self.persist();
        }

        if save_rule {
            match validate_traffic_rule(&self.draft_rule) {
                Ok(()) => {
                    let rule = self.draft_rule.clone();
                    match target_idx {
                        Some(idx) if idx < self.settings.traffic_rules.len() => {
                            self.settings.traffic_rules[idx] = rule;
                        }
                        _ => {
                            self.settings.traffic_rules.push(rule);
                        }
                    }
                    self.persist();
                    self.status_message = Some(("Traffic rule saved.".to_string(), false));
                    close_dialog = true;
                }
                Err(err) => {
                    self.draft_rule_error = Some(err);
                }
            }
        }
        if close_dialog {
            self.editing_rule_idx = None;
            self.draft_rule_error = None;
        }
    }

    fn render_close_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_close_dialog {
            return;
        }
        let (max_w, max_h) = modal_max_bounds(ctx);
        egui::Window::new("Close HelmX")
            .collapsible(false)
            .resizable(false)
            .max_width(max_w.min(440.0))
            .max_height(max_h)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        "Do you want to minimize HelmX to the System Tray or exit completely?",
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                ui.checkbox(&mut self.remember_close_choice, "Remember my choice");
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Minimize to Tray").clicked() {
                        if self.remember_close_choice {
                            self.settings.close_behavior = CloseBehavior::MinimizeToTray;
                            self.persist();
                        }
                        self.show_close_dialog = false;
                        self.remember_close_choice = false;
                        self.tray.hide_main_window_ctx(ctx);
                    }
                    if ui.button("Exit").clicked() {
                        if self.remember_close_choice {
                            self.settings.close_behavior = CloseBehavior::Exit;
                            self.persist();
                        }
                        self.show_close_dialog = false;
                        self.force_exit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if ui.button("Cancel").clicked() {
                        self.show_close_dialog = false;
                        self.remember_close_choice = false;
                    }
                });
                ui.add_space(2.0);
            });
    }
}

impl eframe::App for HelmXApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.tray.set_main_hwnd(extract_win32_hwnd(frame));
        self.runner.poll();

        // Let the window open and render first, then start update/core checks in background.
        if !self.startup_checks_done {
            match self.first_frame_at {
                None => {
                    self.first_frame_at = Some(Instant::now());
                    ui.ctx().request_repaint_after(Duration::from_millis(350));
                }
                Some(started) if started.elapsed() >= Duration::from_millis(300) => {
                    self.startup_checks_done = true;
                    if self.settings.start_on_login {
                        match autostart::sync_if_enabled(true) {
                            Ok(true) => {
                                self.status_message = Some((
                                    "Updated login autostart path to current executable."
                                        .to_string(),
                                    false,
                                ));
                            }
                            Ok(false) => {}
                            Err(err) => {
                                if self.elevated {
                                    self.status_message = Some((err, true));
                                }
                            }
                        }
                    }
                    let core_present = find_sing_box_binary(&self.base_dir).is_some();
                    if !core_present {
                        self.start_sing_box_download(ui.ctx().clone(), None, None);
                    } else {
                        if self.settings.auto_check_updates {
                            self.start_update_check(ui.ctx().clone());
                        }
                        if self.settings.auto_start_tun
                            && !self.runner.is_running()
                            && !self.settings.proxy_host.trim().is_empty()
                            && self.settings.proxy_port > 0
                        {
                            match self.runner.start(&self.base_dir, &self.settings) {
                                Ok(()) => {
                                    self.status_message =
                                        Some(("TUN auto-started.".to_string(), false));
                                }
                                Err(_) => {
                                    self.status_message = Some((
                                        "Auto-start TUN failed. See error details above."
                                            .to_string(),
                                        true,
                                    ));
                                }
                            }
                        }
                    }
                }
                Some(_) => {
                    ui.ctx().request_repaint_after(Duration::from_millis(120));
                }
            }
        }

        self.poll_updates(ui.ctx());
        self.poll_proxy_test();
        self.poll_proxy_tests_batch();
        self.poll_live_active_proxy(ui.ctx());
        self.poll_rule_set_download(ui.ctx());
        self.poll_connections(ui.ctx());
        self.tray.poll_events(ui.ctx());
        for action in self.tray.drain_actions() {
            match action {
                TrayAction::ToggleTun => {
                    if self.runner.is_running() {
                        self.runner.stop();
                        self.status_message = Some(("TUN stopped from tray.".to_string(), false));
                    } else if self.validate_proxy_input().is_ok() {
                        self.persist();
                        match self.runner.start(&self.base_dir, &self.settings) {
                            Ok(()) => {
                                self.status_message =
                                    Some(("TUN started from tray.".to_string(), false));
                            }
                            Err(_) => {
                                self.status_message = Some((
                                    "Failed to start TUN from tray. See error details."
                                        .to_string(),
                                    true,
                                ));
                            }
                        }
                    }
                }
                TrayAction::SetWhitelist | TrayAction::SetBlacklist => {
                    let target_mode = if action == TrayAction::SetWhitelist {
                        RoutingMode::Whitelist
                    } else {
                        RoutingMode::Blacklist
                    };
                    if self.settings.routing_mode != target_mode {
                        self.settings.routing_mode = target_mode;
                        self.persist();
                        if self.runner.is_running() && self.validate_proxy_input().is_ok() {
                            match self.runner.start(&self.base_dir, &self.settings) {
                                Ok(()) => {
                                    let label = if target_mode == RoutingMode::Whitelist {
                                        "Whitelist"
                                    } else {
                                        "Blacklist"
                                    };
                                    self.status_message = Some((
                                        format!("Switched mode to {label} and restarted TUN."),
                                        false,
                                    ));
                                }
                                Err(_) => {
                                    self.status_message = Some((
                                        "Failed to restart TUN after mode switch.".to_string(),
                                        true,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        self.tray.set_status(
            self.runner.is_running(),
            self.settings.routing_mode == RoutingMode::Whitelist,
        );

        let tray_tip = match self.runner.state() {
            EngineState::Running { pid, .. } => format!("HelmX - Running (PID {pid})"),
            EngineState::Stopped => "HelmX - Stopped".to_string(),
            EngineState::Error(_) => "HelmX - Error".to_string(),
        };
        if tray_tip != self.last_tray_tip {
            self.tray.set_tooltip(&tray_tip);
            self.last_tray_tip = tray_tip;
        }

        if ui.ctx().input(|i| i.viewport().close_requested()) {
            if self.tray.is_quit_requested() || self.force_exit || !TrayController::is_supported() {
                self.runner.stop();
                self.tray.shutdown();
            } else {
                match self.settings.close_behavior {
                    CloseBehavior::Exit => {
                        self.runner.stop();
                        self.tray.shutdown();
                    }
                    CloseBehavior::MinimizeToTray => {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                        self.tray.hide_main_window_ctx(ui.ctx());
                        return;
                    }
                    CloseBehavior::Ask => {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                        self.show_close_dialog = true;
                    }
                }
            }
        }

        if self.runner.is_running()
            || self.active_download.is_some()
            || self.checking_updates
            || self.rule_set_dl_rx.is_some()
            || !self.proxy_test_inflight.is_empty()
        {
            let interval = if self.active_tab == Tab::Connections
                && self.runner.active_api().is_some()
                && !self.connections_paused
            {
                Duration::from_millis(500)
            } else {
                Duration::from_millis(120)
            };
            ui.ctx().request_repaint_after(interval);
        }

        self.render_header(ui);
        self.render_footer(ui);

        egui::CentralPanel::default().show(ui, |ui| match self.active_tab {
            Tab::Proxies => self.render_proxies_tab(ui),
            Tab::Rules => self.render_rules_tab(ui),
            Tab::TrafficRules => self.render_traffic_rules_tab(ui),
            Tab::RuleSets => self.render_rule_sets_tab(ui),
            Tab::Processes => self.render_processes_tab(ui),
            Tab::Connections => self.render_connections_tab(ui),
            Tab::Settings => self.render_settings_tab(ui),
            Tab::Logs => self.render_logs_tab(ui),
        });

        self.render_process_rule_dialog(ui.ctx());
        self.render_traffic_rule_dialog(ui.ctx());
        self.render_rule_set_dialog(ui.ctx());
        self.render_proxy_endpoint_dialog(ui.ctx());
        self.render_close_dialog(ui.ctx());
    }
}

fn format_proxy_action_label(
    outbound_id: &str,
    extra_proxies: &[ProxyEndpoint],
    enable_failover: bool,
) -> String {
    let trimmed = outbound_id.trim();
    if trimmed.is_empty() {
        if enable_failover && extra_proxies.iter().any(|p| p.enabled) {
            return "Proxy (Auto)".to_string();
        }
        return "Proxy".to_string();
    }
    if trimmed == "proxy-primary" {
        return "Proxy (Main)".to_string();
    }
    if let Some(ep) = extra_proxies
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed))
    {
        let label = if ep.name.trim().is_empty() {
            ep.id.trim()
        } else {
            ep.name.trim()
        };
        return format!("Proxy ({label})");
    }
    format!("Proxy ({trimmed}?)")
}

fn collect_connection_process_counts(connections: &[LiveConnection]) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for conn in connections {
        let name = conn.process_name.trim();
        if name.is_empty() {
            continue;
        }
        let key = name.to_ascii_lowercase();
        counts
            .entry(key)
            .and_modify(|(_, count)| *count += 1)
            .or_insert_with(|| (name.to_string(), 1));
    }
    counts.into_values().collect()
}

fn matches_connection_filter(
    conn: &LiveConnection,
    pinned_process: Option<&str>,
    outbound_filter: ConnectionsFilter,
    query_lower: &str,
) -> bool {
    if let Some(pinned) = pinned_process
        && !conn.process_name.eq_ignore_ascii_case(pinned)
    {
        return false;
    }
    let ob = conn.outbound.to_ascii_lowercase();
    let filter_ok = match outbound_filter {
        ConnectionsFilter::All => true,
        ConnectionsFilter::Proxy => ob.contains("proxy"),
        ConnectionsFilter::Direct => ob.contains("direct"),
    };
    if !filter_ok {
        return false;
    }
    if query_lower.is_empty() {
        return true;
    }
    conn.process_name.to_lowercase().contains(query_lower)
        || conn.destination.to_lowercase().contains(query_lower)
        || conn.rule.to_lowercase().contains(query_lower)
        || ob.contains(query_lower)
        || conn.network.to_lowercase().contains(query_lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conn(id: &str, process_name: &str, dest: &str, outbound: &str) -> LiveConnection {
        LiveConnection {
            id: id.into(),
            process_name: process_name.into(),
            process_path: String::new(),
            host: dest.into(),
            port: "443".into(),
            destination: format!("{dest}:443"),
            network: "TCP".into(),
            rule: String::new(),
            outbound: outbound.into(),
            upload: 0,
            download: 0,
            upload_speed: 0.0,
            download_speed: 0.0,
        }
    }

    #[test]
    fn collect_connection_process_counts_groups_case_insensitively_and_sorts() {
        let conns = vec![
            sample_conn("1", "firefox.exe", "a.com", "proxy-out"),
            sample_conn("2", "Code.exe", "b.com", "direct-out"),
            sample_conn("3", "Firefox.exe", "c.com", "direct-out"),
            sample_conn("4", "", "d.com", "direct-out"),
        ];
        assert_eq!(
            collect_connection_process_counts(&conns),
            vec![("Code.exe".to_string(), 1), ("firefox.exe".to_string(), 2)]
        );
    }

    #[test]
    fn matches_connection_filter_respects_pinned_process_outbound_and_search() {
        let ff_proxy = sample_conn("1", "firefox.exe", "example.com", "proxy-out");
        let ff_direct = sample_conn("2", "Firefox.exe", "local.test", "direct-out");
        let chrome_proxy = sample_conn("3", "chrome.exe", "example.com", "proxy-out");

        assert!(matches_connection_filter(
            &ff_proxy,
            Some("FIREFOX.EXE"),
            ConnectionsFilter::Proxy,
            "example"
        ));
        assert!(!matches_connection_filter(
            &ff_direct,
            Some("firefox.exe"),
            ConnectionsFilter::Proxy,
            ""
        ));
        assert!(!matches_connection_filter(
            &chrome_proxy,
            Some("firefox.exe"),
            ConnectionsFilter::All,
            ""
        ));
        assert!(matches_connection_filter(
            &chrome_proxy,
            None,
            ConnectionsFilter::Proxy,
            "chrome"
        ));
    }

    #[test]
    fn process_matches_name_rule_case_insensitively() {
        let rules = vec![ProcessRule {
            enabled: true,
            name: "Chrome.exe".into(),
            path: None,
            match_by: MatchBy::Name,
            outbound_id: String::new(),
        }];
        assert!(is_process_in_rules(
            &rules,
            "chrome.exe",
            Some("C:\\Program Files\\Google\\Chrome\\chrome.exe")
        ));
        assert!(!is_process_in_rules(&rules, "firefox.exe", None));
    }

    #[test]
    fn process_matches_full_path_rule_only_for_same_path() {
        let rules = vec![ProcessRule {
            enabled: false,
            name: "app.exe".into(),
            path: Some("C:\\DirA\\app.exe".into()),
            match_by: MatchBy::FullPath,
            outbound_id: String::new(),
        }];
        assert!(is_process_in_rules(
            &rules,
            "app.exe",
            Some("c:\\dira\\app.exe")
        ));
        assert!(!is_process_in_rules(
            &rules,
            "app.exe",
            Some("C:\\DirB\\app.exe")
        ));
        assert!(!is_process_in_rules(&rules, "app.exe", None));
    }

    #[test]
    fn full_path_rule_without_path_falls_back_to_name() {
        let rules = vec![ProcessRule {
            enabled: true,
            name: "tool.exe".into(),
            path: None,
            match_by: MatchBy::FullPath,
            outbound_id: String::new(),
        }];
        assert!(is_process_in_rules(
            &rules,
            "TOOL.EXE",
            Some("C:\\Tools\\tool.exe")
        ));
    }
}
