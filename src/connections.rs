use crate::config_gen::LiveApiConfig;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct LiveConnection {
    pub id: String,
    pub process_name: String,
    pub process_path: String,
    pub host: String,
    pub port: String,
    pub destination: String,
    pub network: String,
    pub rule: String,
    pub outbound: String,
    pub upload: u64,
    pub download: u64,
    pub upload_speed: f64,
    pub download_speed: f64,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionsSnapshot {
    pub connections: Vec<LiveConnection>,
    pub upload_total: u64,
    pub download_total: u64,
    pub upload_speed: f64,
    pub download_speed: f64,
    pub totals_map: HashMap<String, (u64, u64)>,
}

#[derive(Debug, Deserialize)]
struct RawConnectionsResponse {
    #[serde(rename = "uploadTotal", default)]
    upload_total: u64,
    #[serde(rename = "downloadTotal", default)]
    download_total: u64,
    #[serde(default)]
    connections: Option<Vec<RawConnection>>,
}

#[derive(Debug, Deserialize)]
struct RawConnection {
    #[serde(default)]
    id: String,
    #[serde(default)]
    metadata: RawMetadata,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(rename = "rulePayload", default)]
    rule_payload: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawMetadata {
    #[serde(default)]
    network: String,
    #[serde(rename = "destinationIP", default)]
    destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    destination_port: String,
    #[serde(default)]
    host: String,
    #[serde(rename = "processPath", default)]
    process_path: String,
}

fn build_local_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(2)))
        .build()
        .into()
}

fn extract_file_name(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Handle both Windows and Unix separators cleanly regardless of host OS.
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| Path::new(trimmed).file_name().and_then(|s| s.to_str()).unwrap_or(trimmed).to_string())
}

pub fn parse_connections_json(
    raw: &str,
    prev_totals: &HashMap<String, (u64, u64)>,
    prev_global: (u64, u64),
    elapsed_secs: f64,
) -> Result<ConnectionsSnapshot, String> {
    let parsed: RawConnectionsResponse = serde_json::from_str(raw)
        .map_err(|e| format!("Failed to parse clash_api /connections response: {e}"))?;

    let dt = elapsed_secs.max(0.1);
    let mut totals_map = HashMap::new();
    let mut connections = Vec::new();

    if let Some(items) = parsed.connections {
        connections.reserve(items.len());
        for item in items {
            let process_path = item.metadata.process_path.trim().to_string();
            let process_name = extract_file_name(&process_path);

            let host = if !item.metadata.host.trim().is_empty() {
                item.metadata.host.trim().to_string()
            } else {
                item.metadata.destination_ip.trim().to_string()
            };
            let port = item.metadata.destination_port.trim().to_string();
            let destination = if host.is_empty() {
                port.clone()
            } else if port.is_empty() {
                host.clone()
            } else if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };

            let outbound = item
                .chains
                .first()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "—".to_string());

            let rule = if item.rule_payload.trim().is_empty() {
                item.rule.trim().to_string()
            } else {
                format!("{} ({})", item.rule.trim(), item.rule_payload.trim())
            };

            let (prev_up, prev_down) = prev_totals.get(&item.id).copied().unwrap_or((item.upload, item.download));
            let upload_speed = item.upload.saturating_sub(prev_up) as f64 / dt;
            let download_speed = item.download.saturating_sub(prev_down) as f64 / dt;
            totals_map.insert(item.id.clone(), (item.upload, item.download));

            connections.push(LiveConnection {
                id: item.id,
                process_name,
                process_path,
                host,
                port,
                destination,
                network: item.metadata.network.trim().to_ascii_uppercase(),
                rule,
                outbound,
                upload: item.upload,
                download: item.download,
                upload_speed,
                download_speed,
            });
        }
    }

    // Most active connections first (highest combined speed, then total transfer).
    connections.sort_by(|a, b| {
        let sa = a.upload_speed + a.download_speed;
        let sb = b.upload_speed + b.download_speed;
        sb.total_cmp(&sa)
            .then_with(|| (b.upload + b.download).cmp(&(a.upload + a.download)))
            .then_with(|| a.process_name.cmp(&b.process_name))
    });

    let upload_speed = if parsed.upload_total >= prev_global.0 && prev_global.0 > 0 {
        (parsed.upload_total - prev_global.0) as f64 / dt
    } else {
        0.0
    };
    let download_speed = if parsed.download_total >= prev_global.1 && prev_global.1 > 0 {
        (parsed.download_total - prev_global.1) as f64 / dt
    } else {
        0.0
    };

    Ok(ConnectionsSnapshot {
        connections,
        upload_total: parsed.upload_total,
        download_total: parsed.download_total,
        upload_speed,
        download_speed,
        totals_map,
    })
}

pub fn spawn_connections_fetch(
    api: LiveApiConfig,
    prev_totals: HashMap<String, (u64, u64)>,
    prev_global: (u64, u64),
    elapsed_secs: f64,
    ctx: eframe::egui::Context,
) -> Receiver<Result<ConnectionsSnapshot, String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let agent = build_local_agent();
        let url = format!("http://{}/connections", api.addr);
        let result = (|| -> Result<ConnectionsSnapshot, String> {
            let mut resp = agent
                .get(&url)
                .header("Authorization", format!("Bearer {}", api.secret))
                .call()
                .map_err(|e| format!("Live monitor unavailable: {e}"))?;
            let status = resp.status().as_u16();
            if status >= 400 {
                return Err(format!("Live monitor returned HTTP {status}."));
            }
            let body = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| format!("Failed reading live connections: {e}"))?;
            parse_connections_json(&body, &prev_totals, prev_global, elapsed_secs)
        })();
        let _ = tx.send(result);
        ctx.request_repaint();
    });
    rx
}

pub fn spawn_close_connection(
    api: LiveApiConfig,
    conn_id: Option<String>,
    ctx: eframe::egui::Context,
) -> Receiver<Result<(), String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let agent = build_local_agent();
        let url = match conn_id {
            Some(id) => format!("http://{}/connections/{id}", api.addr),
            None => format!("http://{}/connections", api.addr),
        };
        let result = agent
            .delete(&url)
            .header("Authorization", format!("Bearer {}", api.secret))
            .call()
            .map(|_| ())
            .map_err(|e| format!("Failed to close connection: {e}"));
        let _ = tx.send(result);
        ctx.request_repaint();
    });
    rx
}

pub fn parse_active_proxy_json(raw: &str) -> Result<Option<String>, String> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("Failed to parse clash_api /proxies response: {e}"))?;
    let now = val
        .get("now")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    Ok(now)
}

pub fn spawn_active_proxy_fetch(
    api: LiveApiConfig,
    ctx: eframe::egui::Context,
) -> Receiver<Result<Option<String>, String>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let agent = build_local_agent();
        let url = format!("http://{}/proxies/proxy-out", api.addr);
        let result = (|| -> Result<Option<String>, String> {
            let mut resp = agent
                .get(&url)
                .header("Authorization", format!("Bearer {}", api.secret))
                .call()
                .map_err(|e| format!("Active proxy lookup unavailable: {e}"))?;
            let status = resp.status().as_u16();
            if status >= 400 {
                return Err(format!("Active proxy lookup returned HTTP {status}."));
            }
            let body = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| format!("Failed reading active proxy: {e}"))?;
            parse_active_proxy_json(&body)
        })();
        let _ = tx.send(result);
        ctx.request_repaint();
    });
    rx
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    if bytes_per_sec >= MB {
        format!("{:.1} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.0} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_connections_json_extracts_metadata_and_speeds() {
        let sample = r#"{
            "downloadTotal": 5000,
            "uploadTotal": 2000,
            "connections": [
                {
                    "id": "c1",
                    "metadata": {
                        "network": "tcp",
                        "destinationIP": "104.46.162.230",
                        "destinationPort": "443",
                        "host": "example.com",
                        "processPath": "C:\\Program Files\\Microsoft VS Code\\Code.exe"
                    },
                    "upload": 1500,
                    "download": 4000,
                    "chains": ["proxy-out"],
                    "rule": "process_name=[Code.exe]",
                    "rulePayload": ""
                },
                {
                    "id": "c2",
                    "metadata": {
                        "network": "udp",
                        "destinationIP": "8.8.8.8",
                        "destinationPort": "53",
                        "host": "",
                        "processPath": "/usr/bin/systemd-resolved"
                    },
                    "upload": 100,
                    "download": 200,
                    "chains": ["direct-out"],
                    "rule": "final",
                    "rulePayload": "default"
                }
            ]
        }"#;

        let mut prev = HashMap::new();
        prev.insert("c1".to_string(), (500, 2000));

        let snap = parse_connections_json(sample, &prev, (1000, 3000), 2.0).unwrap();
        assert_eq!(snap.connections.len(), 2);
        assert_eq!(snap.upload_speed, 500.0);
        assert_eq!(snap.download_speed, 1000.0);

        let first = &snap.connections[0];
        assert_eq!(first.id, "c1");
        assert_eq!(first.process_name, "Code.exe");
        assert_eq!(first.destination, "example.com:443");
        assert_eq!(first.network, "TCP");
        assert_eq!(first.outbound, "proxy-out");
        assert_eq!(first.upload_speed, 500.0);
        assert_eq!(first.download_speed, 1000.0);

        let second = &snap.connections[1];
        assert_eq!(second.process_name, "systemd-resolved");
        assert_eq!(second.destination, "8.8.8.8:53");
        assert_eq!(second.rule, "final (default)");
    }

    #[test]
    fn parse_active_proxy_json_extracts_now_field() {
        let sample = r#"{"name":"proxy-out","type":"URLTest","now":"proxy-de"}"#;
        assert_eq!(parse_active_proxy_json(sample).unwrap().as_deref(), Some("proxy-de"));
        let empty = r#"{"name":"proxy-out","type":"Direct"}"#;
        assert_eq!(parse_active_proxy_json(empty).unwrap(), None);
    }
}
