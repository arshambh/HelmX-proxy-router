use crate::models::{ProxyProtocol, find_sing_box_binary, rule_sets_dir, sing_box_binary_name};
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HELMX_REPO_API: &str =
    "https://api.github.com/repos/arshambh/helmx-proxy-router/releases/latest";
pub const SING_BOX_REPO_API: &str =
    "https://api.github.com/repos/SagerNet/sing-box/releases/latest";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateTarget {
    HelmX,
    SingBox,
}

#[derive(Debug, Clone)]
pub struct UpdateCheckResult {
    pub helmx_latest: Option<String>,
    pub helmx_asset_url: Option<String>,
    pub helmx_asset_name: Option<String>,
    pub helmx_error: Option<String>,
    pub sing_box_installed: Option<String>,
    pub sing_box_latest: Option<String>,
    pub sing_box_asset_url: Option<String>,
    pub sing_box_error: Option<String>,
    pub rule_set_updates: Vec<RuleSetUpdateAvailable>,
}

#[derive(Debug, Clone)]
pub struct LocalRuleSetCheck {
    pub tag: String,
    pub source_url: String,
    pub local_path: PathBuf,
    pub use_proxy: bool,
    pub etag: String,
    pub last_modified: String,
}

#[derive(Debug, Clone)]
pub struct RuleSetUpdateAvailable {
    pub tag: String,
    pub source_url: String,
    pub use_proxy: bool,
}

#[derive(Debug, Clone)]
pub enum UpdateEvent {
    CheckFinished(UpdateCheckResult),
    Progress {
        downloaded: u64,
        total: Option<u64>,
        status: String,
    },
    SingBoxInstalled {
        version: String,
        path: PathBuf,
    },
    HelmXReadyToRestart {
        version: String,
    },
    Failed {
        target: UpdateTarget,
        error: String,
    },
}

#[derive(Debug, Clone)]
pub struct ProxyTestResult {
    pub latency_ms: u64,
    pub exit_ip: Option<String>,
    pub endpoint: String,
}

const PROXY_TEST_ENDPOINTS: &[&str] = &[
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
];

fn validate_proxy_test_url(proxy: &ProxyConfig) -> Result<String, String> {
    let host = proxy.host.trim();
    if host.is_empty() || proxy.port == 0 {
        return Err("Please enter both proxy IP/host and port (1-65535).".to_string());
    }
    if proxy.username.trim().is_empty() && !proxy.password.is_empty() {
        return Err("Proxy username is required when proxy password is set.".to_string());
    }
    proxy
        .proxy_url()
        .ok_or_else(|| "Invalid proxy URL or authentication settings.".to_string())
}

fn parse_exit_ip(body: &str) -> Option<String> {
    let trimmed = body.trim();
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

pub struct RuleSetDownloadResult {
    pub tag: String,
    pub source_url: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub etag: String,
    pub last_modified: String,
}

fn header_value_str(resp: &ureq::http::Response<ureq::Body>, name: &str) -> String {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

fn has_rule_set_update(
    status: u16,
    local_etag: &str,
    local_last_modified: &str,
    local_file_len: Option<u64>,
    remote_etag: &str,
    remote_last_modified: &str,
    remote_content_length: Option<u64>,
) -> bool {
    if status == 304 || status >= 400 {
        return false;
    }
    let le = local_etag.trim();
    let re = remote_etag.trim();
    if !le.is_empty() && !re.is_empty() {
        return le != re;
    }
    let ll = local_last_modified.trim();
    let rl = remote_last_modified.trim();
    if !ll.is_empty() && !rl.is_empty() {
        return ll != rl;
    }
    if let (Some(local_len), Some(remote_len)) = (local_file_len, remote_content_length) {
        return local_len != remote_len;
    }
    false
}

fn check_single_local_rule_set(item: &LocalRuleSetCheck, proxy: &ProxyConfig) -> bool {
    let url = item.source_url.trim();
    if url.is_empty() {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return false;
    }

    let attempt = |proxy_url: Option<&str>| -> Result<ureq::http::Response<ureq::Body>, String> {
        let agent = build_agent(proxy_url, 12)?;
        let mut req = agent.head(url);
        if !item.etag.trim().is_empty() {
            req = req.header("If-None-Match", item.etag.trim());
        }
        if !item.last_modified.trim().is_empty() {
            req = req.header("If-Modified-Since", item.last_modified.trim());
        }
        req.call().map_err(|e| format!("{e}"))
    };

    let resp = if item.use_proxy {
        if let Some(proxy_url) = proxy.proxy_url() {
            attempt(Some(&proxy_url)).or_else(|_| attempt(None))
        } else {
            attempt(None)
        }
    } else {
        attempt(None)
    };

    let Ok(resp) = resp else {
        return false;
    };
    let status = resp.status().as_u16();
    let remote_etag = header_value_str(&resp, "etag");
    let remote_last_modified = header_value_str(&resp, "last-modified");
    let remote_len = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let local_len = fs::metadata(&item.local_path).ok().map(|m| m.len());

    has_rule_set_update(
        status,
        &item.etag,
        &item.last_modified,
        local_len,
        &remote_etag,
        &remote_last_modified,
        remote_len,
    )
}

fn rule_set_file_ext(url: &str) -> &'static str {
    let base = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .trim()
        .to_ascii_lowercase();
    if base.ends_with(".json") {
        "json"
    } else {
        "srs"
    }
}

pub fn spawn_rule_set_download(
    base_dir: PathBuf,
    tag: String,
    url: String,
    use_proxy: bool,
    proxy: ProxyConfig,
    ctx: eframe::egui::Context,
) -> Receiver<Result<RuleSetDownloadResult, String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let outcome = (|| -> Result<RuleSetDownloadResult, String> {
            let clean_tag = tag.trim();
            let clean_url = url.trim();
            if clean_tag.is_empty() || clean_url.is_empty() {
                return Err("Rule set tag and URL are required.".to_string());
            }
            let lower = clean_url.to_ascii_lowercase();
            if !lower.starts_with("http://") && !lower.starts_with("https://") {
                return Err("Remote URL must start with http:// or https://.".to_string());
            }

            let resp = if use_proxy {
                fetch_with_fallback(clean_url, &proxy, 30, false)?
            } else {
                let agent = build_agent(None, 30)?;
                agent
                    .get(clean_url)
                    .call()
                    .map_err(|e| format!("Direct download failed: {e}"))?
            };
            let status = resp.status().as_u16();
            if status >= 400 {
                return Err(format!("Rule set download returned HTTP {status}."));
            }
            let etag = header_value_str(&resp, "etag");
            let last_modified = header_value_str(&resp, "last-modified");

            let dir = rule_sets_dir(&base_dir);
            fs::create_dir_all(&dir)
                .map_err(|e| format!("Failed to create rule-sets folder: {e}"))?;
            let ext = rule_set_file_ext(clean_url);
            let target_path = dir.join(format!("{clean_tag}.{ext}"));
            let tmp_path = dir.join(format!("{clean_tag}.{ext}.tmp"));

            let mut reader = resp.into_body().into_reader();
            let mut file = File::create(&tmp_path)
                .map_err(|e| format!("Failed to create temp rule set file: {e}"))?;
            let mut buf = [0u8; 16384];
            let mut total: u64 = 0;
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| format!("Failed reading rule set response: {e}"))?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n])
                    .map_err(|e| format!("Failed writing rule set file: {e}"))?;
                total += n as u64;
            }
            file.flush()
                .map_err(|e| format!("Failed flushing rule set file: {e}"))?;
            drop(file);

            if total == 0 {
                let _ = fs::remove_file(&tmp_path);
                return Err("Downloaded rule set file is empty.".to_string());
            }

            fs::rename(&tmp_path, &target_path)
                .map_err(|e| format!("Failed saving rule set file: {e}"))?;

            Ok(RuleSetDownloadResult {
                tag: clean_tag.to_string(),
                source_url: clean_url.to_string(),
                path: target_path,
                bytes: total,
                etag,
                last_modified,
            })
        })();
        let _ = tx.send(outcome);
        ctx.request_repaint();
    });
    rx
}

pub fn spawn_proxy_test(
    proxy: ProxyConfig,
    ctx: eframe::egui::Context,
) -> Receiver<Result<ProxyTestResult, String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let outcome = (|| -> Result<ProxyTestResult, String> {
            let proxy_url = validate_proxy_test_url(&proxy)?;
            let agent = build_agent(Some(&proxy_url), 8)?;
            let mut last_err = String::new();

            for endpoint in PROXY_TEST_ENDPOINTS {
                let start = Instant::now();
                match agent.get(*endpoint).call() {
                    Ok(mut resp) => {
                        let status = resp.status().as_u16();
                        if status == 407 {
                            return Err(
                                "Proxy authentication failed (HTTP 407). Check username and password."
                                    .to_string(),
                            );
                        }
                        if status >= 400 {
                            last_err = format!("HTTP {status} from {endpoint}");
                            continue;
                        }
                        let latency_ms = start.elapsed().as_millis() as u64;
                        let exit_ip = resp
                            .body_mut()
                            .read_to_string()
                            .ok()
                            .and_then(|body| parse_exit_ip(&body));
                        return Ok(ProxyTestResult {
                            latency_ms,
                            exit_ip,
                            endpoint: (*endpoint).to_string(),
                        });
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("407") {
                            return Err(
                                "Proxy authentication failed (HTTP 407). Check username and password."
                                    .to_string(),
                            );
                        }
                        last_err = msg;
                    }
                }
            }

            if last_err.is_empty() {
                Err("Could not reach test endpoints through the proxy.".to_string())
            } else {
                Err(last_err)
            }
        })();
        let _ = tx.send(outcome);
        ctx.request_repaint();
    });
    rx
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    pub protocol: ProxyProtocol,
    pub username: String,
    pub password: String,
}

fn percent_encode_userinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

impl ProxyConfig {
    fn proxy_url(&self) -> Option<String> {
        let host = self.host.trim();
        if host.is_empty() || self.port == 0 {
            return None;
        }
        let scheme = match self.protocol {
            ProxyProtocol::Socks5 => "socks5h",
            ProxyProtocol::Http => "http",
            ProxyProtocol::Https => "https",
        };
        let user = self.username.trim();
        if user.is_empty() {
            if !self.password.is_empty() {
                return None;
            }
            return Some(format!("{scheme}://{host}:{}", self.port));
        }
        let enc_user = percent_encode_userinfo(user);
        if self.password.is_empty() {
            Some(format!("{scheme}://{enc_user}@{host}:{}", self.port))
        } else {
            let enc_pass = percent_encode_userinfo(&self.password);
            Some(format!(
                "{scheme}://{enc_user}:{enc_pass}@{host}:{}",
                self.port
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

pub fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let (Some(l), Some(c)) = (parse_semver(latest), parse_semver(current)) else {
        return false;
    };
    match (l.major, l.minor, l.patch).cmp(&(c.major, c.minor, c.patch)) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (&l.pre, &c.pre) {
            (None, Some(_)) => true,  // stable > prerelease
            (Some(_), None) => false, // prerelease < stable
            (Some(lp), Some(cp)) => lp > cp,
            (None, None) => false,
        },
    }
}

pub fn sing_box_platform_spec() -> Result<(&'static str, &'static str, &'static str), String> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Ok(("windows", "amd64", "zip"))
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        Ok(("windows", "arm64", "zip"))
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Ok(("linux", "amd64", "tar.gz"))
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Ok(("linux", "arm64", "tar.gz"))
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok(("darwin", "arm64", "tar.gz"))
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Ok(("darwin", "amd64", "tar.gz"))
    } else {
        Err("Unsupported OS/architecture for automatic sing-box download.".to_string())
    }
}

pub fn helmx_platform_suffixes() -> Result<&'static [&'static str], String> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Ok(&["-windows-x64.exe", "-windows-x64.zip"])
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Ok(&["-linux-x64.tar.gz", "-linux-x64"])
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok(&["-macos-arm64.tar.gz", "-macos-arm64"])
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Ok(&["-macos-x64.tar.gz", "-macos-x64"])
    } else {
        Err("Unsupported OS/architecture for automatic HelmX updates.".to_string())
    }
}

pub fn detect_sing_box_version(base_dir: &Path) -> Option<String> {
    let bin_path = find_sing_box_binary(base_dir)?;
    let mut cmd = Command::new(bin_path);
    cmd.arg("version");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first = stdout.lines().next()?.trim();
    // Format: "sing-box version 1.14.11"
    first
        .split_whitespace()
        .find_map(|tok| parse_semver(tok).map(|_| tok.trim_start_matches(['v', 'V']).to_string()))
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

fn build_agent(proxy_url: Option<&str>, timeout_secs: u64) -> Result<ureq::Agent, String> {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .build();
    let mut cfg = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .user_agent(format!("HelmX/{APP_VERSION}"));
    if let Some(url) = proxy_url {
        // Avoid including raw proxy URLs (which may contain credentials) in error messages.
        let proxy =
            ureq::Proxy::new(url).map_err(|_| "Invalid proxy URL or authentication settings.".to_string())?;
        cfg = cfg.proxy(Some(proxy));
    }
    Ok(cfg.build().into())
}

fn fetch_with_fallback(
    url: &str,
    proxy: &ProxyConfig,
    timeout_secs: u64,
    accept_json: bool,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let attempt = |proxy_url: Option<&str>| -> Result<ureq::http::Response<ureq::Body>, String> {
        let agent = build_agent(proxy_url, timeout_secs)?;
        let mut req = agent.get(url);
        if accept_json {
            req = req.header("Accept", "application/vnd.github+json");
        }
        req.call().map_err(|e| format!("{e}"))
    };

    if let Some(proxy_url) = proxy.proxy_url() {
        match attempt(Some(&proxy_url)) {
            Ok(resp) => return Ok(resp),
            Err(proxy_err) => {
                // Retry directly in case the local proxy is stopped or not needed.
                return attempt(None).map_err(|direct_err| {
                    format!("Proxy ({proxy_err}) and direct ({direct_err}) requests failed.")
                });
            }
        }
    }
    attempt(None)
}

fn fetch_latest_release(api_url: &str, proxy: &ProxyConfig) -> Result<GitHubRelease, String> {
    let mut resp = fetch_with_fallback(api_url, proxy, 20, true)?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Err("No published GitHub release found yet.".to_string());
    }
    if status == 403 {
        return Err("GitHub API rate limit reached (HTTP 403). Try again later.".to_string());
    }
    if status >= 400 {
        return Err(format!("GitHub API returned HTTP {status}."));
    }
    resp.body_mut()
        .read_json::<GitHubRelease>()
        .map_err(|e| format!("Failed to parse release metadata: {e}"))
}

pub fn spawn_update_check(
    base_dir: PathBuf,
    proxy: ProxyConfig,
    local_rule_sets: Vec<LocalRuleSetCheck>,
    ctx: eframe::egui::Context,
) -> Receiver<UpdateEvent> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let sing_box_installed = detect_sing_box_version(&base_dir);

        let (helmx_latest, helmx_asset_url, helmx_asset_name, helmx_error) =
            match fetch_latest_release(HELMX_REPO_API, &proxy) {
                Ok(rel) => {
                    let latest = rel.tag_name.trim_start_matches(['v', 'V']).to_string();
                    let asset = match helmx_platform_suffixes() {
                        Ok(suffixes) => suffixes.iter().find_map(|suf| {
                            rel.assets
                                .iter()
                                .find(|a| a.name.to_lowercase().ends_with(suf))
                        }),
                        Err(_) => None,
                    };
                    (
                        Some(latest),
                        asset.map(|a| a.browser_download_url.clone()),
                        asset.map(|a| a.name.clone()),
                        None,
                    )
                }
                Err(e) => (None, None, None, Some(e)),
            };

        let (sing_box_latest, sing_box_asset_url, sing_box_error) =
            match fetch_latest_release(SING_BOX_REPO_API, &proxy) {
                Ok(rel) => {
                    let latest = rel.tag_name.trim_start_matches(['v', 'V']).to_string();
                    let asset = match sing_box_platform_spec() {
                        Ok((os, arch, ext)) => {
                            let suffix = format!("-{os}-{arch}.{ext}");
                            rel.assets
                                .iter()
                                .find(|a| a.name.to_lowercase().ends_with(&suffix))
                        }
                        Err(_) => None,
                    };
                    let err = if asset.is_none() {
                        Some("No matching sing-box release asset for this OS/architecture.".into())
                    } else {
                        None
                    };
                    (
                        Some(latest),
                        asset.map(|a| a.browser_download_url.clone()),
                        err,
                    )
                }
                Err(e) => (None, None, Some(e)),
            };

        let mut rule_set_updates = Vec::new();
        for item in local_rule_sets {
            if check_single_local_rule_set(&item, &proxy) {
                rule_set_updates.push(RuleSetUpdateAvailable {
                    tag: item.tag,
                    source_url: item.source_url,
                    use_proxy: item.use_proxy,
                });
            }
        }

        let _ = tx.send(UpdateEvent::CheckFinished(UpdateCheckResult {
            helmx_latest,
            helmx_asset_url,
            helmx_asset_name,
            helmx_error,
            sing_box_installed,
            sing_box_latest,
            sing_box_asset_url,
            sing_box_error,
            rule_set_updates,
        }));
        ctx.request_repaint();
    });
    rx
}

fn download_to_file(
    url: &str,
    dest: &Path,
    proxy: &ProxyConfig,
    label: &str,
    tx: &mpsc::Sender<UpdateEvent>,
    ctx: &eframe::egui::Context,
) -> Result<(), String> {
    let _ = tx.send(UpdateEvent::Progress {
        downloaded: 0,
        total: None,
        status: format!("Connecting to download {label}..."),
    });
    ctx.request_repaint();

    let mut resp = fetch_with_fallback(url, proxy, 300, false)?;
    let status = resp.status().as_u16();
    if status >= 400 {
        return Err(format!("Download failed with HTTP {status}."));
    }

    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create download folder: {e}"))?;
    }

    let mut file =
        File::create(dest).map_err(|e| format!("Failed to create temp file: {e}"))?;
    let mut reader = resp.body_mut().as_reader();
    let mut buf = [0u8; 32 * 1024];
    let mut downloaded: u64 = 0;
    let mut last_notify = Instant::now();

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Download interrupted: {e}"))?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])
            .map_err(|e| format!("Failed to write downloaded data: {e}"))?;
        downloaded += n as u64;

        if last_notify.elapsed() >= Duration::from_millis(80) {
            let _ = tx.send(UpdateEvent::Progress {
                downloaded,
                total,
                status: format!("Downloading {label}..."),
            });
            ctx.request_repaint();
            last_notify = Instant::now();
        }
    }

    if downloaded == 0 {
        return Err("Downloaded file was empty.".to_string());
    }

    file.flush()
        .map_err(|e| format!("Failed to flush downloaded file: {e}"))?;
    let _ = tx.send(UpdateEvent::Progress {
        downloaded,
        total: total.or(Some(downloaded)),
        status: format!("Installing {label}..."),
    });
    ctx.request_repaint();
    Ok(())
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("Failed to read permissions: {e}"))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).map_err(|e| format!("Failed to chmod +x: {e}"))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn extract_from_zip(archive_path: &Path, target_dir: &Path, want_name: &str) -> Result<PathBuf, String> {
    let file = File::open(archive_path).map_err(|e| format!("Failed to open zip archive: {e}"))?;
    let mut zip =
        zip::ZipArchive::new(file).map_err(|e| format!("Failed to read zip archive: {e}"))?;

    fs::create_dir_all(target_dir).map_err(|e| format!("Failed to create target folder: {e}"))?;
    let mut found_main: Option<PathBuf> = None;

    for i in 0..zip.len() {
        let mut entry = zip
            .by_index(i)
            .map_err(|e| format!("Failed to read zip entry: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let Some(fname) = entry.enclosed_name().and_then(|p| p.file_name().map(|f| f.to_owned()))
        else {
            continue;
        };
        let fname_str = fname.to_string_lossy().to_string();
        let is_main = fname_str.eq_ignore_ascii_case(want_name);
        let is_dll = fname_str.to_lowercase().ends_with(".dll");

        if is_main || is_dll {
            let out_path = target_dir.join(&fname_str);
            let tmp_path = target_dir.join(format!("{fname_str}.tmp"));
            let mut out = File::create(&tmp_path)
                .map_err(|e| format!("Failed to create {}: {e}", tmp_path.display()))?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|e| format!("Failed to extract {fname_str}: {e}"))?;
            out.flush().ok();
            drop(out);
            let _ = fs::remove_file(&out_path);
            fs::rename(&tmp_path, &out_path)
                .map_err(|e| format!("Failed to replace {}: {e}", out_path.display()))?;
            make_executable(&out_path)?;
            if is_main {
                found_main = Some(out_path);
            }
        }
    }

    found_main.ok_or_else(|| format!("'{want_name}' was not found inside downloaded zip archive."))
}

fn extract_from_targz(
    archive_path: &Path,
    target_dir: &Path,
    want_name: &str,
) -> Result<PathBuf, String> {
    let file =
        File::open(archive_path).map_err(|e| format!("Failed to open tar.gz archive: {e}"))?;
    let gz = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(gz);

    fs::create_dir_all(target_dir).map_err(|e| format!("Failed to create target folder: {e}"))?;
    let mut found_main: Option<PathBuf> = None;

    for entry_res in tar
        .entries()
        .map_err(|e| format!("Failed to read tar.gz entries: {e}"))?
    {
        let mut entry = entry_res.map_err(|e| format!("Failed to read tar entry: {e}"))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|e| format!("Invalid tar entry path: {e}"))?;
        let Some(fname) = path.file_name().map(|f| f.to_string_lossy().to_string()) else {
            continue;
        };
        if fname.eq_ignore_ascii_case(want_name) {
            let out_path = target_dir.join(&fname);
            let tmp_path = target_dir.join(format!("{fname}.tmp"));
            let mut out = File::create(&tmp_path)
                .map_err(|e| format!("Failed to create {}: {e}", tmp_path.display()))?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|e| format!("Failed to extract {fname}: {e}"))?;
            out.flush().ok();
            drop(out);
            let _ = fs::remove_file(&out_path);
            fs::rename(&tmp_path, &out_path)
                .map_err(|e| format!("Failed to replace {}: {e}", out_path.display()))?;
            make_executable(&out_path)?;
            found_main = Some(out_path);
            break;
        }
    }

    found_main
        .ok_or_else(|| format!("'{want_name}' was not found inside downloaded tar.gz archive."))
}

pub fn spawn_sing_box_install(
    base_dir: PathBuf,
    proxy: ProxyConfig,
    known_version: Option<String>,
    known_url: Option<String>,
    ctx: eframe::egui::Context,
) -> Receiver<UpdateEvent> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<(String, PathBuf), String> {
            let (os, arch, ext) = sing_box_platform_spec()?;
            let (version, url) = match (known_version, known_url) {
                (Some(v), Some(u)) => (v, u),
                _ => {
                    let _ = tx.send(UpdateEvent::Progress {
                        downloaded: 0,
                        total: None,
                        status: format!("Checking latest sing-box release for {os}/{arch}..."),
                    });
                    ctx.request_repaint();
                    let rel = fetch_latest_release(SING_BOX_REPO_API, &proxy)?;
                    let v = rel.tag_name.trim_start_matches(['v', 'V']).to_string();
                    let suffix = format!("-{os}-{arch}.{ext}");
                    let asset = rel
                        .assets
                        .iter()
                        .find(|a| a.name.to_lowercase().ends_with(&suffix))
                        .ok_or_else(|| {
                            format!("No sing-box v{v} release asset found for {os}/{arch}.")
                        })?;
                    (v, asset.browser_download_url.clone())
                }
            };

            let temp_archive = std::env::temp_dir().join(format!("helmx-sing-box-v{version}.{ext}"));
            let label = format!("sing-box v{version} ({os}/{arch})");
            download_to_file(
                &url,
                &temp_archive,
                &proxy,
                &label,
                &tx,
                &ctx,
            )?;

            let core_dir = base_dir.join("core");
            let want_bin = sing_box_binary_name();
            let installed_path = if ext == "zip" {
                extract_from_zip(&temp_archive, &core_dir, want_bin)?
            } else {
                extract_from_targz(&temp_archive, &core_dir, want_bin)?
            };
            let _ = fs::remove_file(&temp_archive);

            let verified = detect_sing_box_version(&base_dir).unwrap_or(version);
            Ok((verified, installed_path))
        })();

        match result {
            Ok((version, path)) => {
                let _ = tx.send(UpdateEvent::SingBoxInstalled { version, path });
            }
            Err(error) => {
                let _ = tx.send(UpdateEvent::Failed {
                    target: UpdateTarget::SingBox,
                    error,
                });
            }
        }
        ctx.request_repaint();
    });
    rx
}

pub fn spawn_helmx_update(
    version: String,
    asset_url: String,
    asset_name: String,
    proxy: ProxyConfig,
    ctx: eframe::egui::Context,
) -> Receiver<UpdateEvent> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<String, String> {
            let current_exe = std::env::current_exe()
                .map_err(|e| format!("Failed to locate current executable: {e}"))?;
            let bin_name = if cfg!(windows) { "HelmX.exe" } else { "HelmX" };
            let temp_dir = std::env::temp_dir().join("helmx-update");
            fs::create_dir_all(&temp_dir)
                .map_err(|e| format!("Failed to create temp update folder: {e}"))?;

            let download_path = temp_dir.join(&asset_name);
            let label = format!("HelmX v{version}");
            download_to_file(
                &asset_url,
                &download_path,
                &proxy,
                &label,
                &tx,
                &ctx,
            )?;

            let new_bin_path = if asset_name.to_lowercase().ends_with(".zip") {
                extract_from_zip(&download_path, &temp_dir, bin_name)?
            } else if asset_name.to_lowercase().ends_with(".tar.gz") {
                extract_from_targz(&download_path, &temp_dir, bin_name)?
            } else {
                make_executable(&download_path)?;
                download_path.clone()
            };

            install_self_and_relaunch(&current_exe, &new_bin_path)?;
            Ok(version)
        })();

        match result {
            Ok(version) => {
                let _ = tx.send(UpdateEvent::HelmXReadyToRestart { version });
            }
            Err(error) => {
                let _ = tx.send(UpdateEvent::Failed {
                    target: UpdateTarget::HelmX,
                    error,
                });
            }
        }
        ctx.request_repaint();
    });
    rx
}

#[cfg(windows)]
fn install_self_and_relaunch(current_exe: &Path, new_bin: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let pid = std::process::id();
    let script_path = std::env::temp_dir().join("helmx-apply-update.cmd");
    let script = format!(
        "@echo off\r\n\
        :wait_loop\r\n\
        tasklist /FI \"PID eq {pid}\" 2>nul | find \"{pid}\" >nul\r\n\
        if not errorlevel 1 (\r\n\
            timeout /t 1 /nobreak >nul\r\n\
            goto wait_loop\r\n\
        )\r\n\
        copy /y \"{new_bin}\" \"{current_exe}\" >nul\r\n\
        start \"\" \"{current_exe}\"\r\n\
        del /f /q \"{new_bin}\" >nul 2>&1\r\n\
        del /f /q \"%~f0\" >nul 2>&1\r\n",
        new_bin = new_bin.display(),
        current_exe = current_exe.display(),
    );
    fs::write(&script_path, script)
        .map_err(|e| format!("Failed to write Windows update script: {e}"))?;

    Command::new("cmd")
        .args(["/C", &script_path.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000)
        .spawn()
        .map_err(|e| format!("Failed to launch Windows updater: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn install_self_and_relaunch(current_exe: &Path, new_bin: &Path) -> Result<(), String> {
    let staged = current_exe.with_extension("new");
    fs::copy(new_bin, &staged).map_err(|e| format!("Failed to stage updated binary: {e}"))?;
    make_executable(&staged)?;
    fs::rename(&staged, current_exe)
        .map_err(|e| format!("Failed to replace executable {}: {e}", current_exe.display()))?;
    let _ = fs::remove_file(new_bin);
    Command::new(current_exe)
        .spawn()
        .map_err(|e| format!("Updated successfully, but failed to relaunch HelmX: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("v0.2.0", "0.1.0"));
        assert!(is_newer_version("1.14.12", "1.14.11"));
        assert!(is_newer_version("1.0.0", "1.0.0-beta.1"));
        assert!(!is_newer_version("1.0.0-beta.1", "1.0.0"));
        assert!(!is_newer_version("v0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
    }

    #[test]
    fn platform_asset_specs_are_defined() {
        let _ = sing_box_platform_spec().expect("current platform should map to sing-box asset");
        let suffixes = helmx_platform_suffixes().expect("current platform should map to helmx asset");
        assert!(!suffixes.is_empty());
    }

    #[test]
    fn agent_uses_native_tls_provider() {
        let agent = build_agent(None, 5).expect("agent should build with NativeTls");
        assert_eq!(agent.config().tls_config().provider(), ureq::tls::TlsProvider::NativeTls);
    }

    #[test]
    fn proxy_url_handles_auth_and_percent_encodes_special_chars() {
        let base = ProxyConfig {
            host: "127.0.0.1".into(),
            port: 1080,
            protocol: ProxyProtocol::Socks5,
            username: String::new(),
            password: String::new(),
        };
        assert_eq!(
            base.proxy_url().as_deref(),
            Some("socks5h://127.0.0.1:1080")
        );

        let user_only = ProxyConfig {
            username: "  alice  ".into(),
            ..base.clone()
        };
        assert_eq!(
            user_only.proxy_url().as_deref(),
            Some("socks5h://alice@127.0.0.1:1080")
        );

        let with_special = ProxyConfig {
            protocol: ProxyProtocol::Http,
            username: "user@corp".into(),
            password: "p:a/s%s w+d".into(),
            ..base.clone()
        };
        assert_eq!(
            with_special.proxy_url().as_deref(),
            Some("http://user%40corp:p%3Aa%2Fs%25s%20w%2Bd@127.0.0.1:1080")
        );

        // Password without username should not emit malformed URL.
        let pass_only = ProxyConfig {
            password: "secret".into(),
            ..base.clone()
        };
        assert_eq!(pass_only.proxy_url(), None);

        // HTTPS proxy URL builds cleanly and is accepted by ureq::Proxy.
        let https_proxy = ProxyConfig {
            protocol: ProxyProtocol::Https,
            username: "alice".into(),
            password: "secret".into(),
            ..base
        };
        let https_url = https_proxy.proxy_url().expect("https proxy url");
        assert_eq!(https_url, "https://alice:secret@127.0.0.1:1080");
        assert!(build_agent(Some(&https_url), 5).is_ok());
    }

    #[test]
    fn proxy_test_helpers_validate_inputs_and_parse_exit_ip() {
        assert_eq!(parse_exit_ip("203.0.113.10\n").as_deref(), Some("203.0.113.10"));
        assert_eq!(parse_exit_ip(" 2001:db8::1 "), Some("2001:db8::1".to_string()));
        assert_eq!(parse_exit_ip("<html>error</html>"), None);

        let missing_host = ProxyConfig {
            host: String::new(),
            port: 1080,
            protocol: ProxyProtocol::Socks5,
            username: String::new(),
            password: String::new(),
        };
        assert!(validate_proxy_test_url(&missing_host).is_err());

        let pass_only = ProxyConfig {
            host: "127.0.0.1".into(),
            password: "secret".into(),
            ..missing_host
        };
        let err = validate_proxy_test_url(&pass_only).unwrap_err();
        assert!(err.contains("username"));
    }

    #[test]
    fn has_rule_set_update_checks_304_etag_last_modified_and_size() {
        assert!(!has_rule_set_update(304, "\"abc\"", "", Some(10), "\"xyz\"", "", Some(20)));
        assert!(!has_rule_set_update(405, "\"abc\"", "", Some(10), "\"xyz\"", "", Some(20)));
        assert!(!has_rule_set_update(200, "\"abc\"", "", Some(10), "\"abc\"", "", Some(20)));
        assert!(has_rule_set_update(200, "\"abc\"", "", Some(10), "\"def\"", "", Some(10)));
        assert!(!has_rule_set_update(200, "", "Mon, 01 Jan 2026 00:00:00 GMT", Some(10), "", "Mon, 01 Jan 2026 00:00:00 GMT", Some(10)));
        assert!(has_rule_set_update(200, "", "Mon, 01 Jan 2026 00:00:00 GMT", Some(10), "", "Tue, 02 Jan 2026 00:00:00 GMT", Some(10)));
        assert!(has_rule_set_update(200, "", "", Some(100), "", "", Some(120)));
        assert!(!has_rule_set_update(200, "", "", Some(100), "", "", Some(100)));
    }
}
