#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod autostart;
mod config_gen;
mod connections;
mod job_object;
mod models;
mod process_list;
mod runner;
mod tray;
mod updater;

use app::HelmXApp;
use eframe::egui;

fn load_app_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../assets/helmx.png");
    eframe::icon_data::from_png_bytes(bytes).ok()
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("HelmX")
        .with_inner_size([960.0, 640.0])
        .with_min_inner_size([760.0, 480.0]);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "HelmX",
        options,
        Box::new(|cc| Ok(Box::new(HelmXApp::new(cc)))),
    )
}
