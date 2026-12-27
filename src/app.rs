use crate::job_object::is_elevated;
use crate::models::{
    AppSettings, CloseBehavior, DnsMode, MatchBy, ProcessRule, ProxyProtocol, RoutingMode,
    app_base_dir, default_excluded_processes, find_sing_box_binary, load_settings, save_settings,
};
use crate::process_list::{RunningProcess, list_running_processes};
use crate::runner::{EngineState, SingBoxRunner};
use crate::tray::TrayController;
use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Rules,
    Processes,
    Settings,
    Logs,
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

pub struct HelmxApp {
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
    port_text: String,
    manual_rule_text: String,
    excluded_input: String,
    process_search: String,
    running_processes: Vec<RunningProcess>,
    last_refresh: Instant,
    follow_logs: bool,
}

fn extract_win32_hwnd(handle: &impl HasWindowHandle) -> isize {
    match handle.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(win32)) => win32.hwnd.get(),
        _ => 0,
    }
}

impl HelmxApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let base_dir = app_base_dir();
        let settings = load_settings(&base_dir);
        let port_text = settings.proxy_port.to_string();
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
            active_tab: Tab::Rules,
            status_message: None,
            port_text,
            manual_rule_text: String::new(),
            excluded_input: String::new(),
            process_search: String::new(),
            running_processes,
            last_refresh: Instant::now(),
            follow_logs: true,
        }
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

    fn render_header(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("header_panel").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("Helmx");
                ui.add_space(12.0);

                match self.runner.state() {
                    EngineState::Running { pid, .. } => {
                        ui.colored_label(
                            egui::Color32::from_rgb(76, 209, 128),
                            format!("● Running (PID {pid})"),
                        );
                    }
                    EngineState::Stopped => {
                        ui.colored_label(egui::Color32::GRAY, "● Stopped");
                    }
                    EngineState::Error(err) => {
                        ui.colored_label(
                            egui::Color32::from_rgb(240, 98, 98),
                            format!("● Error: {err}"),
                        );
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.runner.is_running() {
                        if ui.button("Stop TUN").clicked() {
                            self.runner.stop();
                            self.status_message = Some(("TUN stopped.".to_string(), false));
                        }
                        if self.runner.is_dirty(&self.settings)
                            && ui.button("Apply & Restart").clicked()
                        {
                            self.persist();
                            match self.runner.start(&self.base_dir, &self.settings) {
                                Ok(()) => {
                                    self.status_message =
                                        Some(("Config applied and restarted.".to_string(), false));
                                }
                                Err(e) => self.status_message = Some((e, true)),
                            }
                        }
                    } else if ui.button("Start TUN").clicked() {
                        self.persist();
                        match self.runner.start(&self.base_dir, &self.settings) {
                            Ok(()) => {
                                self.status_message =
                                    Some(("TUN started successfully.".to_string(), false));
                            }
                            Err(e) => self.status_message = Some((e, true)),
                        }
                    }
                });
            });

            if !self.elevated {
                ui.add_space(4.0);
                ui.colored_label(
                    egui::Color32::from_rgb(245, 190, 75),
                    "Warning: Not running as Administrator. TUN mode requires elevation.",
                );
            }
            if find_sing_box_binary(&self.base_dir).is_none() {
                ui.add_space(2.0);
                ui.colored_label(
                    egui::Color32::from_rgb(240, 98, 98),
                    "Missing core\\sing-box.exe — place the Windows amd64 binary inside core\\.",
                );
            }

            ui.add_space(6.0);
            ui.separator();

            // Quick upstream & mode bar
            ui.horizontal(|ui| {
                ui.label("Proxy:");
                let proto_label = match self.settings.proxy_protocol {
                    ProxyProtocol::Socks5 => "SOCKS5",
                    ProxyProtocol::Http => "HTTP",
                };
                egui::ComboBox::from_id_salt("proto_combo")
                    .selected_text(proto_label)
                    .width(80.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_value(
                                &mut self.settings.proxy_protocol,
                                ProxyProtocol::Socks5,
                                "SOCKS5",
                            )
                            .changed()
                        {
                            self.persist();
                        }
                        if ui
                            .selectable_value(
                                &mut self.settings.proxy_protocol,
                                ProxyProtocol::Http,
                                "HTTP",
                            )
                            .changed()
                        {
                            self.persist();
                        }
                    });

                let host_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.settings.proxy_host).desired_width(120.0),
                );
                if host_resp.changed() {
                    self.persist();
                }
                ui.label(":");
                let port_resp =
                    ui.add(egui::TextEdit::singleline(&mut self.port_text).desired_width(64.0));
                if port_resp.changed()
                    && let Ok(port) = self.port_text.trim().parse::<u16>()
                    && port > 0
                {
                    self.settings.proxy_port = port;
                    self.persist();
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

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.active_tab, Tab::Rules, "Rules");
                ui.selectable_value(&mut self.active_tab, Tab::Processes, "Running Processes");
                ui.selectable_value(&mut self.active_tab, Tab::Settings, "Settings & Exclusions");
                ui.selectable_value(&mut self.active_tab, Tab::Logs, "Logs");
            });
            ui.add_space(4.0);
        });
    }

    fn render_footer(&self, ui: &mut egui::Ui) {
        egui::Panel::bottom("footer_panel").show(ui, |ui| {
            ui.horizontal(|ui| {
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
                    (
                        "Tip: Clicking X asks whether to minimize to System Tray or exit (configurable in Settings).",
                        egui::Color32::GRAY,
                    )
                };
                ui.colored_label(tip.1, tip.0);
            });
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
            ui.add(
                egui::TextEdit::singleline(&mut self.manual_rule_text)
                    .hint_text("Add process name (e.g. chrome.exe) or full path...")
                    .desired_width(360.0),
            );
            if ui.button("Add").clicked() {
                let raw = self.manual_rule_text.trim().to_string();
                if !raw.is_empty() {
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
                    self.manual_rule_text.clear();
                }
            }
            if ui.button("Browse .exe...").clicked()
                && let Some(file) = rfd::FileDialog::new()
                    .add_filter("Executable", &["exe"])
                    .pick_file()
            {
                let path = file.to_string_lossy().to_string();
                let name = file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("app.exe")
                    .to_string();
                self.add_rule(name, Some(path), MatchBy::FullPath);
            }
            if ui.button("Check Config").clicked() {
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

        let mut remove_idx: Option<usize> = None;
        let mut changed = false;

        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("rules_grid")
                .num_columns(5)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("On");
                    ui.strong("Process");
                    ui.strong("Match By");
                    ui.strong("Path");
                    ui.strong("");
                    ui.end_row();

                    for (idx, rule) in self.settings.rules.iter_mut().enumerate() {
                        if ui.checkbox(&mut rule.enabled, "").changed() {
                            changed = true;
                        }
                        ui.label(&rule.name);
                        let match_label = match rule.match_by {
                            MatchBy::Name => "Name",
                            MatchBy::FullPath => "Full Path",
                        };
                        egui::ComboBox::from_id_salt(format!("match_{idx}"))
                            .selected_text(match_label)
                            .width(90.0)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_value(&mut rule.match_by, MatchBy::Name, "Name")
                                    .changed()
                                {
                                    changed = true;
                                }
                                if rule.path.is_some()
                                    && ui
                                        .selectable_value(
                                            &mut rule.match_by,
                                            MatchBy::FullPath,
                                            "Full Path",
                                        )
                                        .changed()
                                {
                                    changed = true;
                                }
                            });
                        show_path_cell(ui, rule.path.as_deref(), 50);
                        if ui.button("Remove").clicked() {
                            remove_idx = Some(idx);
                        }
                        ui.end_row();
                    }
                });
        });

        if let Some(idx) = remove_idx {
            self.settings.rules.remove(idx);
            changed = true;
        }
        if changed {
            self.persist();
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
                        if ui.button("+ Name").clicked() {
                            to_add = Some((
                                proc_item.name.clone(),
                                proc_item.path.clone(),
                                MatchBy::Name,
                            ));
                        }
                        if ui
                            .add_enabled(proc_item.path.is_some(), egui::Button::new("+ Path"))
                            .clicked()
                        {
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
            ui.heading("TUN & DNS");
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label("TUN interface name:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.settings.tun_interface_name)
                            .desired_width(200.0),
                    )
                    .changed()
                {
                    changed = true;
                }
            });

            ui.horizontal(|ui| {
                ui.label("DNS mode:");
                if ui
                    .radio_value(
                        &mut self.settings.dns_mode,
                        DnsMode::Proxy,
                        "Proxy DNS (1.1.1.1 via upstream proxy)",
                    )
                    .changed()
                {
                    changed = true;
                }
                if ui
                    .radio_value(
                        &mut self.settings.dns_mode,
                        DnsMode::Direct,
                        "Direct DNS (8.8.8.8)",
                    )
                    .changed()
                {
                    changed = true;
                }
            });

            if ui
                .checkbox(
                    &mut self.settings.bypass_private_ips,
                    "Always bypass LAN / private IP ranges (recommended)",
                )
                .changed()
            {
                changed = true;
            }
            if ui
                .checkbox(
                    &mut self.settings.block_quic_on_http,
                    "Reject UDP/443 (QUIC) for proxied traffic when using HTTP proxy",
                )
                .changed()
            {
                changed = true;
            }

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
                    "Minimize to Windows System Tray",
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

            ui.add_space(12.0);
            ui.separator();
            ui.heading("Loop Prevention Exclusions (Always Direct)");
            ui.label(
                "These processes always bypass the proxy to prevent infinite routing loops (Arman VPN + sing-box).",
            );
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.excluded_input)
                        .hint_text("e.g. xray.exe")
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
            let mut remove_idx = None;
            for (idx, name) in self.settings.excluded_core_processes.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.monospace(name);
                    if !name.eq_ignore_ascii_case("sing-box.exe") && ui.small_button("×").clicked()
                    {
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
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.follow_logs, "Auto-scroll");
            if ui.button("Clear Logs").clicked() {
                self.runner.clear_logs();
            }
        });
        ui.separator();

        let lines = self.runner.logs_snapshot();
        egui::ScrollArea::vertical()
            .stick_to_bottom(self.follow_logs)
            .show(ui, |ui| {
                for line in &lines {
                    ui.monospace(line);
                }
            });
    }
}

impl HelmxApp {
    fn render_close_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_close_dialog {
            return;
        }
        egui::Window::new("Close Helmx")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.label("Do you want to minimize Helmx to the Windows System Tray or exit completely?");
                ui.add_space(8.0);
                ui.checkbox(&mut self.remember_close_choice, "Remember my choice");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Minimize to Tray").clicked() {
                        if self.remember_close_choice {
                            self.settings.close_behavior = CloseBehavior::MinimizeToTray;
                            self.persist();
                        }
                        self.show_close_dialog = false;
                        self.remember_close_choice = false;
                        self.tray.hide_main_window();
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

impl eframe::App for HelmxApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.tray.set_main_hwnd(extract_win32_hwnd(frame));
        self.runner.poll();

        let tray_tip = match self.runner.state() {
            EngineState::Running { pid, .. } => format!("Helmx - Running (PID {pid})"),
            EngineState::Stopped => "Helmx - Stopped".to_string(),
            EngineState::Error(_) => "Helmx - Error".to_string(),
        };
        if tray_tip != self.last_tray_tip {
            self.tray.set_tooltip(&tray_tip);
            self.last_tray_tip = tray_tip;
        }

        if ui.ctx().input(|i| i.viewport().close_requested()) {
            if self.tray.is_quit_requested() || self.force_exit {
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
                        self.tray.hide_main_window();
                        return;
                    }
                    CloseBehavior::Ask => {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                        self.show_close_dialog = true;
                    }
                }
            }
        }

        if self.runner.is_running() {
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }

        self.render_header(ui);
        self.render_footer(ui);

        egui::CentralPanel::default().show(ui, |ui| match self.active_tab {
            Tab::Rules => self.render_rules_tab(ui),
            Tab::Processes => self.render_processes_tab(ui),
            Tab::Settings => self.render_settings_tab(ui),
            Tab::Logs => self.render_logs_tab(ui),
        });

        self.render_close_dialog(ui.ctx());
    }
}
