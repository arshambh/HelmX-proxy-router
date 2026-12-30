#[cfg(any(target_os = "linux", test))]
fn format_linux_desktop_entry(exe_path: &str) -> String {
    let escaped = exe_path.replace('"', "\\\"");
    format!(
        "[Desktop Entry]\nType=Application\nName=HelmX\nExec=\"{escaped}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

#[cfg(any(target_os = "macos", test))]
fn format_macos_launch_agent(exe_path: &str) -> String {
    let escaped = xml_escape(exe_path);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.helmx.app</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#
    )
}

#[cfg(any(windows, target_os = "macos", test))]
fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(any(windows, test))]
fn xml_unescape(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(any(windows, test))]
fn format_windows_task_xml(exe_path: &str, working_dir: &str) -> String {
    let cmd = xml_escape(exe_path);
    let cwd = xml_escape(working_dir);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <WorkingDirectory>{cwd}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#
    )
}

#[cfg(any(windows, test))]
fn decode_schtasks_output(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(any(windows, test))]
fn extract_task_command(xml: &str) -> Option<String> {
    let open = "<Command>";
    let close = "</Command>";
    let start = xml.find(open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(close)?;
    let raw = rest[..end].trim();
    if raw.is_empty() {
        return None;
    }
    let unescaped = xml_unescape(raw);
    Some(unescaped.trim().trim_matches('"').to_string())
}

#[cfg(any(windows, test))]
fn windows_paths_equal(a: &str, b: &str) -> bool {
    a.trim().trim_matches('"').eq_ignore_ascii_case(b.trim().trim_matches('"'))
}

#[cfg(windows)]
mod imp {
    use super::{extract_task_command, format_windows_task_xml, windows_paths_equal};
    use std::fs;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const TASK_NAME: &str = "HelmX";
    const LEGACY_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn is_supported() -> bool {
        true
    }

    fn cleanup_legacy_run_entry() {
        let _ = Command::new("reg")
            .args(["delete", LEGACY_RUN_KEY, "/v", TASK_NAME, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    fn query_registered_command() -> Option<String> {
        let out = Command::new("schtasks")
            .args(["/Query", "/TN", TASK_NAME, "/XML"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let xml = super::decode_schtasks_output(&out.stdout);
        extract_task_command(&xml)
    }

    fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(2 + text.len() * 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn create_or_update_task(exe_path: &str, working_dir: &str) -> Result<(), String> {
        let xml = format_windows_task_xml(exe_path, working_dir);
        let tmp_path = std::env::temp_dir().join(format!("helmx-task-{}.xml", std::process::id()));
        fs::write(&tmp_path, encode_utf16le_with_bom(&xml))
            .map_err(|e| format!("Failed to write temp task XML: {e}"))?;

        let xml_arg = tmp_path.to_string_lossy().to_string();
        let out = Command::new("schtasks")
            .args(["/Create", "/TN", TASK_NAME, "/XML", &xml_arg, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = fs::remove_file(&tmp_path);

        let out = out.map_err(|e| format!("Failed to run schtasks.exe: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let msg = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            if msg.to_ascii_lowercase().contains("access is denied") {
                return Err(
                    "Administrator rights are required to configure Windows Task Scheduler autostart."
                        .to_string(),
                );
            }
            return Err(format!("Failed to update Task Scheduler entry: {msg}"));
        }
        cleanup_legacy_run_entry();
        Ok(())
    }

    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to locate HelmX executable: {e}"))?;
            let exe_str = exe.to_string_lossy().to_string();
            let working_dir = exe
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| ".".to_string());
            create_or_update_task(&exe_str, &working_dir)
        } else {
            cleanup_legacy_run_entry();
            let out = Command::new("schtasks")
                .args(["/Delete", "/TN", TASK_NAME, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed to run schtasks.exe: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let combined = format!("{stderr} {stdout}").to_ascii_lowercase();
                if !combined.contains("cannot find") && !combined.contains("does not exist") {
                    let msg = if !stderr.trim().is_empty() {
                        stderr.trim()
                    } else {
                        stdout.trim()
                    };
                    return Err(format!("Failed to remove Task Scheduler entry: {msg}"));
                }
            }
            Ok(())
        }
    }

    /// Ensures the Task Scheduler entry matches the current executable path when autostart is enabled.
    /// Returns `Ok(true)` if the task was created or updated to a new path.
    pub fn sync_if_enabled(enabled: bool) -> Result<bool, String> {
        if !enabled {
            return Ok(false);
        }
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate HelmX executable: {e}"))?;
        let exe_str = exe.to_string_lossy().to_string();
        if let Some(current_cmd) = query_registered_command()
            && windows_paths_equal(&current_cmd, &exe_str)
        {
            return Ok(false);
        }
        let working_dir = exe
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| ".".to_string());
        create_or_update_task(&exe_str, &working_dir)?;
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::format_linux_desktop_entry;
    use std::fs;
    use std::path::PathBuf;

    fn desktop_path() -> Result<PathBuf, String> {
        let base = if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            PathBuf::from(xdg)
        } else if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            PathBuf::from(home).join(".config")
        } else {
            return Err("Could not determine user config directory for autostart.".to_string());
        };
        Ok(base.join("autostart").join("helmx.desktop"))
    }

    pub fn is_supported() -> bool {
        true
    }

    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        let path = desktop_path()?;
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to locate HelmX executable: {e}"))?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create autostart directory: {e}"))?;
            }
            let content = format_linux_desktop_entry(&exe.to_string_lossy());
            fs::write(&path, content)
                .map_err(|e| format!("Failed to write autostart desktop entry: {e}"))?;
        } else if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("Failed to remove autostart desktop entry: {e}"))?;
        }
        Ok(())
    }

    pub fn sync_if_enabled(enabled: bool) -> Result<bool, String> {
        if !enabled {
            return Ok(false);
        }
        let path = desktop_path()?;
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate HelmX executable: {e}"))?;
        let expected = format_linux_desktop_entry(&exe.to_string_lossy());
        if let Ok(existing) = fs::read_to_string(&path)
            && existing == expected
        {
            return Ok(false);
        }
        set_enabled(true)?;
        Ok(true)
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::format_macos_launch_agent;
    use std::fs;
    use std::path::PathBuf;

    fn plist_path() -> Result<PathBuf, String> {
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "Could not determine HOME directory for LaunchAgent.".to_string())?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join("io.helmx.app.plist"))
    }

    pub fn is_supported() -> bool {
        true
    }

    pub fn set_enabled(enabled: bool) -> Result<(), String> {
        let path = plist_path()?;
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Failed to locate HelmX executable: {e}"))?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create LaunchAgents directory: {e}"))?;
            }
            let content = format_macos_launch_agent(&exe.to_string_lossy());
            fs::write(&path, content)
                .map_err(|e| format!("Failed to write LaunchAgent plist: {e}"))?;
        } else if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| format!("Failed to remove LaunchAgent plist: {e}"))?;
        }
        Ok(())
    }

    pub fn sync_if_enabled(enabled: bool) -> Result<bool, String> {
        if !enabled {
            return Ok(false);
        }
        let path = plist_path()?;
        let exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate HelmX executable: {e}"))?;
        let expected = format_macos_launch_agent(&exe.to_string_lossy());
        if let Ok(existing) = fs::read_to_string(&path)
            && existing == expected
        {
            return Ok(false);
        }
        set_enabled(true)?;
        Ok(true)
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    pub fn is_supported() -> bool {
        false
    }

    pub fn set_enabled(_enabled: bool) -> Result<(), String> {
        Err("Autostart is not supported on this operating system.".to_string())
    }

    pub fn sync_if_enabled(_enabled: bool) -> Result<bool, String> {
        Ok(false)
    }
}

pub use imp::{is_supported, set_enabled, sync_if_enabled};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_linux_desktop_entry_and_macos_plist() {
        let desktop = format_linux_desktop_entry("/opt/helmx/HelmX");
        assert!(desktop.contains("[Desktop Entry]"));
        assert!(desktop.contains("Exec=\"/opt/helmx/HelmX\""));
        assert!(desktop.contains("X-GNOME-Autostart-enabled=true"));

        let plist = format_macos_launch_agent("/Applications/HelmX & Tools.app/Contents/MacOS/HelmX");
        assert!(plist.contains("<string>io.helmx.app</string>"));
        assert!(plist.contains("HelmX &amp; Tools.app"));
        assert!(plist.contains("<true/>"));
    }

    #[test]
    fn windows_task_xml_and_command_extraction_handle_paths_and_entities() {
        let exe = r"D:\Apps & Tools\HelmX\HelmX.exe";
        let cwd = r"D:\Apps & Tools\HelmX";
        let xml = format_windows_task_xml(exe, cwd);
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("D:\\Apps &amp; Tools\\HelmX\\HelmX.exe"));

        let extracted = extract_task_command(&xml).expect("command should extract");
        assert_eq!(extracted, exe);
        assert!(windows_paths_equal(&extracted, r#""d:\apps & tools\helmx\helmx.exe""#));
        assert!(!windows_paths_equal(&extracted, r"C:\Other\HelmX.exe"));

        // Verify UTF-16LE BOM decoding as emitted by schtasks /Query /XML.
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for unit in xml.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(extract_task_command(&decode_schtasks_output(&utf16)).as_deref(), Some(exe));
    }
}
