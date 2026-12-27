use crate::models::{
    AppSettings, DnsMode, MatchBy, ProxyProtocol, RoutingMode, sing_box_binary_name,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Generates a sing-box v1.12–1.14+ compatible JSON configuration string.
pub fn generate_singbox_config(settings: &AppSettings) -> Result<String, String> {
    let host = settings.proxy_host.trim();
    if host.is_empty() || settings.proxy_port == 0 {
        return Err("Please enter both proxy IP/host and port (1-65535).".to_string());
    }
    let tun_name = settings.tun_interface_name.trim();
    if tun_name.is_empty() {
        return Err("TUN interface name cannot be empty.".to_string());
    }

    let mut proxy_names: BTreeSet<String> = BTreeSet::new();
    let mut proxy_paths: BTreeSet<String> = BTreeSet::new();

    for rule in settings.rules.iter().filter(|r| r.enabled) {
        match rule.match_by {
            MatchBy::FullPath => {
                if let Some(path) = rule.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    proxy_paths.insert(path.to_string());
                } else if !rule.name.trim().is_empty() {
                    proxy_names.insert(rule.name.trim().to_string());
                }
            }
            MatchBy::Name => {
                if !rule.name.trim().is_empty() {
                    proxy_names.insert(rule.name.trim().to_string());
                }
            }
        }
    }

    let mut excluded: BTreeSet<String> = BTreeSet::new();
    for proc_name in &settings.excluded_core_processes {
        let trimmed = proc_name.trim();
        if !trimmed.is_empty() {
            excluded.insert(trimmed.to_string());
        }
    }
    // Always guard against sing-box looping back into itself.
    excluded.insert(sing_box_binary_name().to_string());

    let proxy_outbound = match settings.proxy_protocol {
        ProxyProtocol::Socks5 => json!({
            "type": "socks",
            "tag": "proxy-out",
            "server": host,
            "server_port": settings.proxy_port,
            "version": "5"
        }),
        ProxyProtocol::Http => json!({
            "type": "http",
            "tag": "proxy-out",
            "server": host,
            "server_port": settings.proxy_port
        }),
    };

    let (dns_servers, dns_final) = match settings.dns_mode {
        DnsMode::Direct => (
            vec![json!({
                "tag": "direct-dns",
                "type": "udp",
                "server": "8.8.8.8",
                "server_port": 53
            })],
            "direct-dns",
        ),
        DnsMode::Proxy => (
            vec![
                json!({
                    "tag": "proxy-dns",
                    "type": "udp",
                    "server": "1.1.1.1",
                    "server_port": 53,
                    "detour": "proxy-out"
                }),
                json!({
                    "tag": "direct-dns",
                    "type": "udp",
                    "server": "8.8.8.8",
                    "server_port": 53
                }),
            ],
            "proxy-dns",
        ),
    };

    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];

    if settings.bypass_private_ips {
        route_rules.push(json!({
            "ip_is_private": true,
            "outbound": "direct-out"
        }));
    }

    // Loop prevention: upstream VPN client (e.g. Arman VPN) & core always go direct.
    if !excluded.is_empty() {
        route_rules.push(json!({
            "process_name": excluded.into_iter().collect::<Vec<_>>(),
            "outbound": "direct-out"
        }));
    }

    let names_vec: Vec<String> = proxy_names.into_iter().collect();
    let paths_vec: Vec<String> = proxy_paths.into_iter().collect();

    let route_final = match settings.routing_mode {
        RoutingMode::Whitelist => {
            if settings.proxy_protocol == ProxyProtocol::Http && settings.block_quic_on_http {
                if !names_vec.is_empty() {
                    route_rules.push(json!({
                        "process_name": names_vec.clone(),
                        "network": "udp",
                        "port": 443,
                        "action": "reject"
                    }));
                }
                if !paths_vec.is_empty() {
                    route_rules.push(json!({
                        "process_path": paths_vec.clone(),
                        "network": "udp",
                        "port": 443,
                        "action": "reject"
                    }));
                }
            }
            if !names_vec.is_empty() {
                route_rules.push(json!({
                    "process_name": names_vec,
                    "outbound": "proxy-out"
                }));
            }
            if !paths_vec.is_empty() {
                route_rules.push(json!({
                    "process_path": paths_vec,
                    "outbound": "proxy-out"
                }));
            }
            "direct-out"
        }
        RoutingMode::Blacklist => {
            if !names_vec.is_empty() {
                route_rules.push(json!({
                    "process_name": names_vec,
                    "outbound": "direct-out"
                }));
            }
            if !paths_vec.is_empty() {
                route_rules.push(json!({
                    "process_path": paths_vec,
                    "outbound": "direct-out"
                }));
            }
            if settings.proxy_protocol == ProxyProtocol::Http && settings.block_quic_on_http {
                route_rules.push(json!({
                    "network": "udp",
                    "port": 443,
                    "action": "reject"
                }));
            }
            "proxy-out"
        }
    };

    let config = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": {
            "servers": dns_servers,
            "final": dns_final,
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": tun_name,
                "address": ["172.19.0.1/30"],
                "mtu": 9000,
                "auto_route": true,
                "strict_route": true,
                "stack": "mixed"
            }
        ],
        "outbounds": [
            {
                "type": "direct",
                "tag": "direct-out"
            },
            proxy_outbound
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "direct-dns",
            "find_process": true,
            "final": route_final,
            "rules": route_rules
        }
    });

    serde_json::to_string_pretty(&config).map_err(|e| format!("Failed to serialize sing-box config: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ProcessRule;

    #[test]
    fn whitelist_routes_selected_to_proxy_and_defaults_direct() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.routing_mode = RoutingMode::Whitelist;
        settings.rules.push(ProcessRule {
            enabled: true,
            name: "chrome.exe".into(),
            path: None,
            match_by: MatchBy::Name,
        });
        settings.rules.push(ProcessRule {
            enabled: false,
            name: "disabled.exe".into(),
            path: None,
            match_by: MatchBy::Name,
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(val["route"]["final"], "direct-out");
        assert_eq!(val["outbounds"][1]["type"], "socks");
        assert_eq!(val["outbounds"][1]["server_port"], 10810);
        assert!(text.contains("chrome.exe"));
        assert!(!text.contains("disabled.exe"));
        assert!(text.contains(sing_box_binary_name()));
    }

    #[test]
    fn blacklist_routes_selected_direct_and_defaults_proxy() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.routing_mode = RoutingMode::Blacklist;
        settings.proxy_protocol = ProxyProtocol::Http;
        settings.rules.push(ProcessRule {
            enabled: true,
            name: "local.exe".into(),
            path: Some("C:\\Apps\\local.exe".into()),
            match_by: MatchBy::FullPath,
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(val["route"]["final"], "proxy-out");
        assert_eq!(val["outbounds"][1]["type"], "http");
        assert!(text.contains("C:\\\\Apps\\\\local.exe"));
        assert!(text.contains("\"action\": \"reject\""));
    }

    #[test]
    fn missing_proxy_host_or_port_returns_error() {
        let settings = AppSettings::default();
        let err = generate_singbox_config(&settings).unwrap_err();
        assert!(err.contains("IP/host") && err.contains("port"));
    }
}
