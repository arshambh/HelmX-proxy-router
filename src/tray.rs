#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleTun,
    SetWhitelist,
    SetBlacklist,
}

#[cfg(windows)]
mod imp {
    use super::TrayAction;
    use std::collections::VecDeque;
    use std::ffi::OsStr;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::{self, JoinHandle};

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics, HICON, IDI_APPLICATION,
        IMAGE_ICON, LR_DEFAULTCOLOR, LR_DEFAULTSIZE, LR_LOADFROMFILE, LoadIconW, LoadImageW,
        MF_CHECKED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SM_CXSMICON, SM_CYSMICON, SW_HIDE, SW_RESTORE, SW_SHOW,
        SetForegroundWindow, SetMenuDefaultItem, ShowWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_COMMAND,
        WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAYICON: u32 = WM_APP + 42;
    const WM_UPDATE_TIP: u32 = WM_APP + 43;
    const TRAY_ICON_ID: u32 = 1;
    const CMD_OPEN: usize = 1001;
    const CMD_EXIT: usize = 1002;
    const CMD_TOGGLE_TUN: usize = 1003;
    const CMD_MODE_WHITELIST: usize = 1004;
    const CMD_MODE_BLACKLIST: usize = 1005;
    const TRAY_CLASS_NAME: &str = "HelmXTrayHiddenWindow";

    struct SharedTrayState {
        main_hwnd: AtomicIsize,
        tray_hwnd: AtomicIsize,
        quit_requested: AtomicBool,
        tun_running: AtomicBool,
        is_whitelist: AtomicBool,
        pending_actions: Mutex<VecDeque<TrayAction>>,
        tooltip: Mutex<String>,
        taskbar_created_msg: u32,
    }

    static SHARED_STATE: OnceLock<Arc<SharedTrayState>> = OnceLock::new();
    static EGUI_CTX: OnceLock<eframe::egui::Context> = OnceLock::new();
    static TRAY_HICON: AtomicIsize = AtomicIsize::new(0);

    pub struct TrayController {
        state: Arc<SharedTrayState>,
        thread: Option<JoinHandle<()>>,
    }

    impl TrayController {
        pub fn is_supported() -> bool {
            true
        }

        pub fn start(ctx: eframe::egui::Context, main_hwnd: isize) -> Self {
            let taskbar_created_msg = unsafe {
                let name = to_wide("TaskbarCreated");
                RegisterWindowMessageW(name.as_ptr())
            };

            let state = Arc::new(SharedTrayState {
                main_hwnd: AtomicIsize::new(main_hwnd),
                tray_hwnd: AtomicIsize::new(0),
                quit_requested: AtomicBool::new(false),
                tun_running: AtomicBool::new(false),
                is_whitelist: AtomicBool::new(true),
                pending_actions: Mutex::new(VecDeque::new()),
                tooltip: Mutex::new("HelmX - Stopped".to_string()),
                taskbar_created_msg,
            });
            let _ = SHARED_STATE.set(Arc::clone(&state));
            let _ = EGUI_CTX.set(ctx);

            let thread_state = Arc::clone(&state);
            let thread = thread::spawn(move || {
                run_tray_loop(thread_state);
            });

            Self {
                state,
                thread: Some(thread),
            }
        }

        pub fn set_main_hwnd(&self, main_hwnd: isize) {
            if main_hwnd != 0 {
                self.state.main_hwnd.store(main_hwnd, Ordering::Relaxed);
            }
        }

        pub fn is_quit_requested(&self) -> bool {
            self.state.quit_requested.load(Ordering::SeqCst)
        }

        pub fn hide_main_window(&self) {
            let raw = self.state.main_hwnd.load(Ordering::Relaxed);
            if raw != 0 {
                unsafe {
                    ShowWindow(raw as HWND, SW_HIDE);
                }
            }
        }

        pub fn hide_main_window_ctx(&self, _ctx: &eframe::egui::Context) {
            self.hide_main_window();
        }

        pub fn poll_events(&self, _ctx: &eframe::egui::Context) {}

        pub fn set_status(&self, running: bool, whitelist: bool) {
            self.state.tun_running.store(running, Ordering::Relaxed);
            self.state.is_whitelist.store(whitelist, Ordering::Relaxed);
        }

        pub fn drain_actions(&self) -> Vec<TrayAction> {
            let Ok(mut queue) = self.state.pending_actions.lock() else {
                return Vec::new();
            };
            queue.drain(..).collect()
        }

        /// Non-blocking tooltip update: stores text and posts a message to the tray thread.
        pub fn set_tooltip(&self, text: &str) {
            if let Ok(mut guard) = self.state.tooltip.lock() {
                *guard = text.to_string();
            }
            let tray_raw = self.state.tray_hwnd.load(Ordering::Relaxed);
            if tray_raw != 0 {
                unsafe {
                    PostMessageW(tray_raw as HWND, WM_UPDATE_TIP, 0, 0);
                }
            }
        }

        pub fn shutdown(&mut self) {
            let tray_raw = self.state.tray_hwnd.swap(0, Ordering::SeqCst);
            if tray_raw != 0 {
                unsafe {
                    PostMessageW(tray_raw as HWND, WM_CLOSE, 0, 0);
                }
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for TrayController {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn to_wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(once(0)).collect()
    }

    fn write_tip(dest: &mut [u16; 128], text: &str) {
        let encoded: Vec<u16> = OsStr::new(text).encode_wide().take(127).collect();
        dest.fill(0);
        dest[..encoded.len()].copy_from_slice(&encoded);
    }

    unsafe fn base_notify_icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uCallbackMessage = WM_TRAYICON;
        nid
    }

    unsafe fn load_tray_icon() -> HICON {
        unsafe {
            let hinst = GetModuleHandleW(null_mut());
            let cx = GetSystemMetrics(SM_CXSMICON).max(16);
            let cy = GetSystemMetrics(SM_CYSMICON).max(16);

            // Resource ID 1 matches `winresource::set_icon("assets/helmx.ico")`.
            let embedded =
                LoadImageW(hinst, 1usize as *const u16, IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR);
            if !embedded.is_null() {
                return embedded as HICON;
            }

            let file = to_wide("assets\\helmx.ico");
            let from_file = LoadImageW(
                null_mut(),
                file.as_ptr(),
                IMAGE_ICON,
                cx,
                cy,
                LR_LOADFROMFILE | LR_DEFAULTSIZE,
            );
            if !from_file.is_null() {
                return from_file as HICON;
            }

            LoadIconW(null_mut(), IDI_APPLICATION)
        }
    }

    unsafe fn add_tray_icon(hwnd: HWND, hicon: HICON, tooltip: &str) {
        unsafe {
            let mut nid = base_notify_icon_data(hwnd);
            nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            nid.hIcon = hicon;
            write_tip(&mut nid.szTip, tooltip);
            Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }

    unsafe fn modify_tray_tooltip(hwnd: HWND, tooltip: &str) {
        unsafe {
            let mut nid = base_notify_icon_data(hwnd);
            nid.uFlags = NIF_TIP;
            write_tip(&mut nid.szTip, tooltip);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    unsafe fn remove_tray_icon(hwnd: HWND) {
        unsafe {
            let nid = base_notify_icon_data(hwnd);
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn restore_main_window(state: &SharedTrayState) {
        let raw = state.main_hwnd.load(Ordering::Relaxed);
        if raw != 0 {
            unsafe {
                let hwnd = raw as HWND;
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        if let Some(c) = EGUI_CTX.get() {
            c.request_repaint();
        }
    }

    fn request_exit(state: &SharedTrayState, tray_hwnd: HWND) {
        state.quit_requested.store(true, Ordering::SeqCst);
        unsafe {
            remove_tray_icon(tray_hwnd);
        }

        let raw = state.main_hwnd.load(Ordering::Relaxed);
        if raw != 0 {
            unsafe {
                PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
            }
        } else {
            std::process::exit(0);
        }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let (running, whitelist) = SHARED_STATE
                .get()
                .map(|s| {
                    (
                        s.tun_running.load(Ordering::Relaxed),
                        s.is_whitelist.load(Ordering::Relaxed),
                    )
                })
                .unwrap_or((false, true));

            let open_label = to_wide("Open HelmX");
            let tun_label = to_wide(if running { "Stop TUN" } else { "Start TUN" });
            let wl_label = to_wide("Mode: Whitelist");
            let bl_label = to_wide("Mode: Blacklist");
            let exit_label = to_wide("Exit");

            AppendMenuW(menu, MF_STRING, CMD_OPEN, open_label.as_ptr());
            SetMenuDefaultItem(menu, CMD_OPEN as u32, 0);
            AppendMenuW(menu, MF_SEPARATOR, 0, null_mut());
            AppendMenuW(menu, MF_STRING, CMD_TOGGLE_TUN, tun_label.as_ptr());
            AppendMenuW(
                menu,
                MF_STRING | if whitelist { MF_CHECKED } else { 0 },
                CMD_MODE_WHITELIST,
                wl_label.as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING | if !whitelist { MF_CHECKED } else { 0 },
                CMD_MODE_BLACKLIST,
                bl_label.as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, null_mut());
            AppendMenuW(menu, MF_STRING, CMD_EXIT, exit_label.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);

            // Required by Win32 docs so clicking outside dismisses the menu.
            SetForegroundWindow(hwnd);
            TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                hwnd,
                null_mut(),
            );
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if let Some(state) = SHARED_STATE.get() {
            if msg == state.taskbar_created_msg && state.taskbar_created_msg != 0 {
                let icon = TRAY_HICON.load(Ordering::Relaxed) as HICON;
                let tip = state
                    .tooltip
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| "HelmX".to_string());
                unsafe {
                    add_tray_icon(hwnd, icon, &tip);
                }
                return 0;
            }

            match msg {
                WM_TRAYICON => {
                    let event = (lparam as u32) & 0xFFFF;
                    match event {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                            restore_main_window(state);
                        }
                        WM_RBUTTONUP => unsafe {
                            show_context_menu(hwnd);
                        },
                        _ => {}
                    }
                    return 0;
                }
                WM_UPDATE_TIP => {
                    if let Ok(tip) = state.tooltip.lock() {
                        unsafe {
                            modify_tray_tooltip(hwnd, &tip);
                        }
                    }
                    return 0;
                }
                WM_COMMAND => {
                    let cmd = wparam & 0xFFFF;
                    match cmd {
                        CMD_OPEN => restore_main_window(state),
                        CMD_TOGGLE_TUN => {
                            if let Ok(mut queue) = state.pending_actions.lock() {
                                queue.push_back(TrayAction::ToggleTun);
                            }
                            if let Some(c) = EGUI_CTX.get() {
                                c.request_repaint();
                            }
                        }
                        CMD_MODE_WHITELIST => {
                            if let Ok(mut queue) = state.pending_actions.lock() {
                                queue.push_back(TrayAction::SetWhitelist);
                            }
                            if let Some(c) = EGUI_CTX.get() {
                                c.request_repaint();
                            }
                        }
                        CMD_MODE_BLACKLIST => {
                            if let Ok(mut queue) = state.pending_actions.lock() {
                                queue.push_back(TrayAction::SetBlacklist);
                            }
                            if let Some(c) = EGUI_CTX.get() {
                                c.request_repaint();
                            }
                        }
                        CMD_EXIT => request_exit(state, hwnd),
                        _ => {}
                    }
                    return 0;
                }
                WM_CLOSE => unsafe {
                    remove_tray_icon(hwnd);
                    DestroyWindow(hwnd);
                    return 0;
                },
                WM_DESTROY => unsafe {
                    remove_tray_icon(hwnd);
                    PostQuitMessage(0);
                    return 0;
                },
                _ => {}
            }
        }

        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn run_tray_loop(state: Arc<SharedTrayState>) {
        unsafe {
            let hinst = GetModuleHandleW(null_mut());
            let class_name = to_wide(TRAY_CLASS_NAME);
            let window_name = to_wide("HelmX Tray");

            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null_mut(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                window_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null_mut(),
            );
            if hwnd.is_null() {
                return;
            }

            state.tray_hwnd.store(hwnd as isize, Ordering::SeqCst);
            let hicon = load_tray_icon();
            TRAY_HICON.store(hicon as isize, Ordering::Relaxed);
            let initial_tip = state
                .tooltip
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "HelmX - Stopped".to_string());
            add_tray_icon(hwnd, hicon, &initial_tip);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use super::TrayAction;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use eframe::egui;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct TrayController {
        tray: Option<TrayIcon>,
        toggle_tun_item: MenuItem,
        whitelist_item: MenuItem,
        blacklist_item: MenuItem,
        quit_requested: Arc<AtomicBool>,
        pending_show: Arc<AtomicBool>,
        pending_actions: Arc<Mutex<VecDeque<TrayAction>>>,
        last_status: Mutex<(bool, bool)>,
        last_tooltip: Mutex<String>,
    }

    fn load_tray_icon() -> Option<Icon> {
        let png = include_bytes!("../assets/helmx.png");
        let data = eframe::icon_data::from_png_bytes(png).ok()?;
        Icon::from_rgba(data.rgba, data.width, data.height).ok()
    }

    fn mode_labels(whitelist: bool) -> (&'static str, &'static str) {
        if whitelist {
            ("✓ Mode: Whitelist", "   Mode: Blacklist")
        } else {
            ("   Mode: Whitelist", "✓ Mode: Blacklist")
        }
    }

    impl TrayController {
        pub fn is_supported() -> bool {
            true
        }

        pub fn start(ctx: egui::Context, _main_hwnd: isize) -> Self {
            let quit_requested = Arc::new(AtomicBool::new(false));
            let pending_show = Arc::new(AtomicBool::new(false));
            let pending_actions = Arc::new(Mutex::new(VecDeque::new()));

            let menu = Menu::new();
            let open_item = MenuItem::new("Open HelmX", true, None);
            let toggle_tun_item = MenuItem::new("Start TUN", true, None);
            let (wl_lbl, bl_lbl) = mode_labels(true);
            let whitelist_item = MenuItem::new(wl_lbl, true, None);
            let blacklist_item = MenuItem::new(bl_lbl, true, None);
            let exit_item = MenuItem::new("Exit", true, None);

            let open_id = open_item.id().clone();
            let toggle_id = toggle_tun_item.id().clone();
            let wl_id = whitelist_item.id().clone();
            let bl_id = blacklist_item.id().clone();
            let exit_id = exit_item.id().clone();

            let _ = menu.append(&open_item);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&toggle_tun_item);
            let _ = menu.append(&whitelist_item);
            let _ = menu.append(&blacklist_item);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&exit_item);

            let mut builder = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip("HelmX - Stopped");
            if let Some(icon) = load_tray_icon() {
                builder = builder.with_icon(icon);
            }
            let tray = builder.build().ok();

            if tray.is_some() {
                let show_flag = Arc::clone(&pending_show);
                let quit_flag = Arc::clone(&quit_requested);
                let actions = Arc::clone(&pending_actions);
                let menu_ctx = ctx.clone();
                MenuEvent::set_event_handler(Some(Arc::new(move |event| {
                    if event.id == open_id {
                        show_flag.store(true, Ordering::SeqCst);
                        menu_ctx.request_repaint();
                    } else if event.id == toggle_id {
                        if let Ok(mut q) = actions.lock() {
                            q.push_back(TrayAction::ToggleTun);
                        }
                        menu_ctx.request_repaint();
                    } else if event.id == wl_id {
                        if let Ok(mut q) = actions.lock() {
                            q.push_back(TrayAction::SetWhitelist);
                        }
                        menu_ctx.request_repaint();
                    } else if event.id == bl_id {
                        if let Ok(mut q) = actions.lock() {
                            q.push_back(TrayAction::SetBlacklist);
                        }
                        menu_ctx.request_repaint();
                    } else if event.id == exit_id {
                        quit_flag.store(true, Ordering::SeqCst);
                        menu_ctx.request_repaint();
                    }
                })));

                let click_show = Arc::clone(&pending_show);
                let click_ctx = ctx;
                TrayIconEvent::set_event_handler(Some(move |event| match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        click_show.store(true, Ordering::SeqCst);
                        click_ctx.request_repaint();
                    }
                    _ => {}
                }));
            }

            Self {
                tray,
                toggle_tun_item,
                whitelist_item,
                blacklist_item,
                quit_requested,
                pending_show,
                pending_actions,
                last_status: Mutex::new((false, true)),
                last_tooltip: Mutex::new("HelmX - Stopped".to_string()),
            }
        }

        pub fn set_main_hwnd(&self, _main_hwnd: isize) {}

        pub fn is_quit_requested(&self) -> bool {
            self.quit_requested.load(Ordering::SeqCst)
        }

        pub fn hide_main_window_ctx(&self, ctx: &egui::Context) {
            if self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }

        pub fn poll_events(&self, ctx: &egui::Context) {
            if self.pending_show.swap(false, Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            if self.quit_requested.load(Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        pub fn set_status(&self, running: bool, whitelist: bool) {
            if let Ok(mut guard) = self.last_status.lock() {
                if *guard == (running, whitelist) {
                    return;
                }
                *guard = (running, whitelist);
            }
            self.toggle_tun_item
                .set_text(if running { "Stop TUN" } else { "Start TUN" });
            let (wl_lbl, bl_lbl) = mode_labels(whitelist);
            self.whitelist_item.set_text(wl_lbl);
            self.blacklist_item.set_text(bl_lbl);
        }

        pub fn drain_actions(&self) -> Vec<TrayAction> {
            let Ok(mut q) = self.pending_actions.lock() else {
                return Vec::new();
            };
            q.drain(..).collect()
        }

        pub fn set_tooltip(&self, text: &str) {
            if let Ok(mut guard) = self.last_tooltip.lock() {
                if *guard == text {
                    return;
                }
                *guard = text.to_string();
            }
            if let Some(tray) = &self.tray {
                let _ = tray.set_tooltip(Some(text));
            }
        }

        pub fn shutdown(&mut self) {
            if self.tray.take().is_some() {
                MenuEvent::set_event_handler(None);
                TrayIconEvent::set_event_handler::<fn(TrayIconEvent)>(None);
            }
        }
    }

    impl Drop for TrayController {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use super::TrayAction;

    /// Fallback stub on unsupported Unix platforms.
    pub struct TrayController;

    impl TrayController {
        pub fn is_supported() -> bool {
            false
        }

        pub fn start(_ctx: eframe::egui::Context, _main_hwnd: isize) -> Self {
            Self
        }

        pub fn set_main_hwnd(&self, _main_hwnd: isize) {}

        pub fn is_quit_requested(&self) -> bool {
            false
        }

        pub fn hide_main_window_ctx(&self, _ctx: &eframe::egui::Context) {}

        pub fn poll_events(&self, _ctx: &eframe::egui::Context) {}

        pub fn set_status(&self, _running: bool, _whitelist: bool) {}

        pub fn drain_actions(&self) -> Vec<TrayAction> {
            Vec::new()
        }

        pub fn set_tooltip(&self, _text: &str) {}

        pub fn shutdown(&mut self) {}
    }
}

pub use imp::TrayController;
