use crate::config_gen::generate_singbox_config;
use crate::job_object::{ChildJobObject, graceful_stop_child};
use crate::models::{
    AppSettings, find_sing_box_binary, runtime_config_path, sing_box_binary_name,
};
use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

const MAX_LOG_LINES: usize = 600;

fn configure_background_command(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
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
    logs: Arc<Mutex<VecDeque<String>>>,
    active_settings: Option<AppSettings>,
}

impl SingBoxRunner {
    pub fn new() -> Self {
        Self {
            child: None,
            job: ChildJobObject::new().ok(),
            state: EngineState::Stopped,
            logs: Arc::new(Mutex::new(VecDeque::new())),
            active_settings: None,
        }
    }

    pub fn state(&self) -> &EngineState {
        &self.state
    }

    pub fn is_running(&self) -> bool {
        matches!(self.state, EngineState::Running { .. })
    }

    pub fn is_dirty(&self, current: &AppSettings) -> bool {
        self.is_running() && self.active_settings.as_ref() != Some(current)
    }

    pub fn logs_snapshot(&self) -> Vec<String> {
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

    fn push_log(logs: &Arc<Mutex<VecDeque<String>>>, line: String) {
        if let Ok(mut q) = logs.lock() {
            if q.len() >= MAX_LOG_LINES {
                q.pop_front();
            }
            q.push_back(line);
        }
    }

    pub fn poll(&mut self) {
        if let Some(child) = self.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            self.child = None;
            self.active_settings = None;
            let msg = format!("sing-box exited with status: {status}");
            Self::push_log(&self.logs, format!("[manager] {msg}"));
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
        let cfg_path = Self::write_runtime_config(base_dir, settings)?;
        let mut cmd = Command::new(&core_path);
        cmd.args(["check", "-c"]).arg(&cfg_path);
        configure_background_command(&mut cmd);
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to run {bin} check: {e}"))?;

        if output.status.success() {
            Ok("Configuration is valid.".to_string())
        } else {
            let err = String::from_utf8_lossy(&output.stderr);
            let out = String::from_utf8_lossy(&output.stdout);
            Err(format!("Config check failed: {} {}", err.trim(), out.trim()).trim().to_string())
        }
    }

    fn write_runtime_config(base_dir: &Path, settings: &AppSettings) -> Result<PathBuf, String> {
        let json = generate_singbox_config(settings)?;
        let cfg_path = runtime_config_path(base_dir);
        if let Some(parent) = cfg_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory: {e}"))?;
        }
        fs::write(&cfg_path, json)
            .map_err(|e| format!("Failed to write singbox-runtime.json: {e}"))?;
        Ok(cfg_path)
    }

    pub fn start(&mut self, base_dir: &Path, settings: &AppSettings) -> Result<(), String> {
        self.stop();

        let bin = sing_box_binary_name();
        let core_path = find_sing_box_binary(base_dir).ok_or_else(|| {
            let msg = format!(
                "{bin} not found. Place it inside core/{bin} next to this executable or on PATH."
            );
            self.state = EngineState::Error(msg.clone());
            msg
        })?;

        let cfg_path = match Self::write_runtime_config(base_dir, settings) {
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
            let err = format!(
                "sing-box config check failed: {} {}",
                String::from_utf8_lossy(&check.stderr).trim(),
                String::from_utf8_lossy(&check.stdout).trim()
            )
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
        self.state = EngineState::Running { pid, core_path };
        Ok(())
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            Self::push_log(&self.logs, "[manager] Stopping sing-box...".to_string());
            graceful_stop_child(&mut child);
            Self::push_log(&self.logs, "[manager] sing-box stopped.".to_string());
        }
        self.active_settings = None;
        if matches!(self.state, EngineState::Running { .. }) {
            self.state = EngineState::Stopped;
        }
    }
}

impl Drop for SingBoxRunner {
    fn drop(&mut self) {
        self.stop();
    }
}
