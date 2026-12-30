use crate::models::{
    AppSettings, DnsMode, MatchBy, ProxyDnsProtocol, ProxyEndpoint, ProxyProtocol, RoutingMode,
    RuleAction, RuleProtocol, RuleSetConfig, RuleSetSourceType, TrafficRule, sing_box_binary_name,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// Converts an IPv4 range (`start..=end`) into the minimal covering list of CIDR strings.
fn ipv4_range_to_cidrs(start: Ipv4Addr, end: Ipv4Addr) -> Vec<String> {
    let mut cur = u32::from(start);
    let end_u = u32::from(end);
    let mut out = Vec::new();

    while cur <= end_u {
        let mut max_bits = cur.trailing_zeros().min(32);
        while max_bits > 0 {
            let block_size = 1u64 << max_bits;
            if (cur as u64) + block_size - 1 <= end_u as u64 {
                break;
            }
            max_bits -= 1;
        }
        let prefix = 32 - max_bits;
        out.push(format!("{}/{prefix}", Ipv4Addr::from(cur)));
        let step = 1u64 << max_bits;
        if (cur as u64) + step > u32::MAX as u64 {
            break;
        }
        cur = ((cur as u64) + step) as u32;
    }

    out
}

fn parse_ipv4_range(token: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (a, b) = token.split_once('-')?;
    let start: Ipv4Addr = a.trim().parse().ok()?;
    let end: Ipv4Addr = b.trim().parse().ok()?;
    Some((start, end))
}

/// Converts trailing IPv4 octet wildcards such as `10.*.*.*` -> `10.0.0.0/8`
/// or `192.168.1.*` -> `192.168.1.0/24`.
/// Returns `Ok(Some(cidr))` when matched, `Err` for non-trailing wildcards like `10.*.1.*`,
/// and `Ok(None)` when the token is not an IPv4 wildcard pattern.
fn parse_ipv4_wildcard(token: &str) -> Result<Option<String>, String> {
    if !token.contains('*') {
        return Ok(None);
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 4 {
        return Ok(None);
    }
    // Check if every part is either a valid u8 octet or `*`.
    let mut octets = [0u8; 4];
    let mut saw_wildcard = false;
    let mut prefix: u8 = 0;
    for (i, part) in parts.iter().enumerate() {
        let p = part.trim();
        if p == "*" {
            saw_wildcard = true;
            octets[i] = 0;
        } else if let Ok(val) = p.parse::<u8>() {
            if saw_wildcard {
                return Err(format!(
                    "Wildcard IP '{token}' must only use '*' in trailing octets (e.g. 10.*.*.*)."
                ));
            }
            octets[i] = val;
            prefix += 8;
        } else {
            // Not an IPv4 wildcard (could be a domain wildcard like `*.a.b.com`).
            return Ok(None);
        }
    }
    if saw_wildcard && prefix > 0 {
        Ok(Some(format!("{}/{prefix}", Ipv4Addr::from(octets))))
    } else {
        Ok(None)
    }
}

fn split_list_tokens(input: &str) -> Vec<String> {
    input
        .split([';', ',', '\n', '\r'])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("any") && *s != "*")
        .map(ToString::to_string)
        .collect()
}

/// Returns `true` when a CIDR string is safe to place in `inbounds[].route_exclude_address`
/// for a TUN inbound configured with `172.19.0.1/30`.
/// Rejects `/0` catch-all prefixes and any IPv4 CIDR overlapping `172.19.0.0/30`.
fn is_safe_route_exclude_cidr(cidr: &str) -> bool {
    let Some((ip_part, prefix_part)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_part.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_part.trim().parse::<u8>() else {
        return false;
    };
    if prefix == 0 {
        return false;
    }

    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return false;
            }
            let min_prefix = prefix.min(30);
            let mask = !0u32 << (32 - min_prefix);
            let tun_net = u32::from(Ipv4Addr::new(172, 19, 0, 0));
            (u32::from(v4) & mask) != (tun_net & mask)
        }
        IpAddr::V6(_) => prefix <= 128,
    }
}

/// Parses explicit user-configured `route_exclude_address` entries (separated by Enter, `,`, or `;`).
/// Supports single IPv4/IPv6, CIDR, IPv4 ranges (`start-end`), and trailing IPv4 wildcards (`10.*.*.*`).
/// Rejects domain names/wildcards, `/0` catch-all prefixes, and CIDRs overlapping `172.19.0.0/30`.
fn parse_route_exclude_addresses(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();

    for token in split_list_tokens(raw) {
        let host = token.trim();
        let mut cidrs = Vec::new();

        if let Ok(ip) = host.parse::<IpAddr>() {
            let cidr = if ip.is_ipv4() {
                format!("{ip}/32")
            } else {
                format!("{ip}/128")
            };
            cidrs.push(cidr);
        } else if let Some((start, end)) = parse_ipv4_range(host) {
            if u32::from(start) > u32::from(end) {
                return Err(format!(
                    "Route Exclude Addresses: IP range '{host}' must have start <= end."
                ));
            }
            cidrs.extend(ipv4_range_to_cidrs(start, end));
        } else if let Some(cidr) = parse_ipv4_wildcard(host).map_err(|e| {
            format!("Route Exclude Addresses: {e}")
        })? {
            cidrs.push(cidr);
        } else if let Some((ip_part, prefix_part)) = host.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().map_err(|_| {
                format!("Route Exclude Addresses: invalid IP/CIDR '{host}'.")
            })?;
            let prefix: u8 = prefix_part.trim().parse().map_err(|_| {
                format!("Route Exclude Addresses: invalid CIDR prefix in '{host}'.")
            })?;
            let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max_prefix {
                return Err(format!(
                    "Route Exclude Addresses: CIDR prefix /{prefix} exceeds maximum /{max_prefix} in '{host}'."
                ));
            }
            cidrs.push(format!("{ip}/{prefix}"));
        } else {
            return Err(format!(
                "Route Exclude Addresses: '{host}' is not a valid IP/CIDR. Domain names and domain wildcards (e.g. *.bki.ir) are not supported by OS-level route_exclude_address — add domains in Host & Port with action Direct instead."
            ));
        }

        for cidr in cidrs {
            if !is_safe_route_exclude_cidr(&cidr) {
                return Err(format!(
                    "Route Exclude Addresses: '{host}' ({cidr}) cannot be excluded because /0 catch-all prefixes and the TUN subnet (172.19.0.0/30) are reserved."
                ));
            }
            out.push(cidr);
        }
    }

    Ok(out)
}

/// Validates and compiles a single `TrafficRule` into a sing-box route rule.
pub fn validate_traffic_rule(rule: &TrafficRule) -> Result<(), String> {
    let label = if rule.name.trim().is_empty() {
        "Unnamed rule"
    } else {
        rule.name.trim()
    };

    for token in split_list_tokens(&rule.target_hosts) {
        if let Some((ip_part, prefix_part)) = token.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().map_err(|_| {
                format!("Rule '{label}': invalid IP/CIDR host '{token}'.")
            })?;
            let prefix: u8 = prefix_part.trim().parse().map_err(|_| {
                format!("Rule '{label}': invalid CIDR prefix in '{token}'.")
            })?;
            let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max_prefix {
                return Err(format!(
                    "Rule '{label}': CIDR prefix /{prefix} exceeds maximum /{max_prefix} in '{token}'."
                ));
            }
        } else if let Some((start, end)) = parse_ipv4_range(&token)
            && u32::from(start) > u32::from(end)
        {
            return Err(format!(
                "Rule '{label}': IP range '{token}' must have start <= end."
            ));
        } else if let Err(msg) = parse_ipv4_wildcard(&token) {
            return Err(format!("Rule '{label}': {msg}"));
        }
    }

    for token in split_list_tokens(&rule.target_ports) {
        let normalized = token.replace(':', "-");
        if let Some((start_s, end_s)) = normalized.split_once('-') {
            let start: u16 = start_s.trim().parse().map_err(|_| {
                format!("Rule '{label}': invalid port range '{token}'.")
            })?;
            let end: u16 = end_s.trim().parse().map_err(|_| {
                format!("Rule '{label}': invalid port range '{token}'.")
            })?;
            if start == 0 || end == 0 || start > end {
                return Err(format!(
                    "Rule '{label}': port range '{token}' must be between 1 and 65535 with start <= end."
                ));
            }
        } else {
            let port: u16 = normalized.trim().parse().map_err(|_| {
                format!("Rule '{label}': invalid port '{token}'.")
            })?;
            if port == 0 {
                return Err(format!("Rule '{label}': port must be between 1 and 65535."));
            }
        }
    }

    Ok(())
}

fn compile_traffic_rule(rule: &TrafficRule) -> Result<Value, String> {
    validate_traffic_rule(rule)?;

    let mut obj = Map::new();

    // Applications (process_name / process_path)
    let mut proc_names = Vec::new();
    let mut proc_paths = Vec::new();
    for app in split_list_tokens(&rule.applications) {
        if app.contains('\\') || app.contains('/') {
            proc_paths.push(app);
        } else {
            proc_names.push(app);
        }
    }
    if !proc_names.is_empty() {
        obj.insert("process_name".into(), json!(proc_names));
    }
    if !proc_paths.is_empty() {
        obj.insert("process_path".into(), json!(proc_paths));
    }

    // Target hosts (IP/CIDR, exact domain, *.suffix, *keyword*)
    let mut ip_cidrs = Vec::new();
    let mut domains = Vec::new();
    let mut domain_suffixes = Vec::new();
    let mut domain_keywords = Vec::new();
    for raw_host in split_list_tokens(&rule.target_hosts) {
        let host = raw_host.trim();
        if let Ok(ip) = host.parse::<IpAddr>() {
            let cidr = if ip.is_ipv4() {
                format!("{ip}/32")
            } else {
                format!("{ip}/128")
            };
            ip_cidrs.push(cidr);
        } else if let Some((start, end)) = parse_ipv4_range(host) {
            ip_cidrs.extend(ipv4_range_to_cidrs(start, end));
        } else if let Some(cidr) = parse_ipv4_wildcard(host)? {
            ip_cidrs.push(cidr);
        } else if host.contains('/') {
            ip_cidrs.push(host.to_string());
        } else if host.starts_with('*') && host.ends_with('*') && host.len() > 2 {
            let kw = host.trim_matches('*').trim().to_lowercase();
            if !kw.is_empty() {
                domain_keywords.push(kw);
            }
        } else if let Some(rest) = host.strip_prefix("*.") {
            let suffix = rest.trim().to_lowercase();
            if !suffix.is_empty() {
                domain_suffixes.push(suffix);
            }
        } else if let Some(rest) = host.strip_prefix('.') {
            let suffix = rest.trim().to_lowercase();
            if !suffix.is_empty() {
                domain_suffixes.push(suffix);
            }
        } else if let Some(rest) = host.strip_prefix('*') {
            let suffix = rest.trim().to_lowercase();
            if !suffix.is_empty() {
                domain_suffixes.push(suffix);
            }
        } else {
            domains.push(host.to_lowercase());
        }
    }
    if !ip_cidrs.is_empty() {
        obj.insert("ip_cidr".into(), json!(ip_cidrs));
    }
    if !domains.is_empty() {
        obj.insert("domain".into(), json!(domains));
    }
    if !domain_suffixes.is_empty() {
        obj.insert("domain_suffix".into(), json!(domain_suffixes));
    }
    if !domain_keywords.is_empty() {
        obj.insert("domain_keyword".into(), json!(domain_keywords));
    }

    // Target ports (single ports + ranges converted to sing-box "start:end" format)
    let mut ports: Vec<u16> = Vec::new();
    let mut port_ranges: Vec<String> = Vec::new();
    for token in split_list_tokens(&rule.target_ports) {
        let normalized = token.replace(':', "-");
        if let Some((start_s, end_s)) = normalized.split_once('-') {
            let start: u16 = start_s.trim().parse().unwrap();
            let end: u16 = end_s.trim().parse().unwrap();
            port_ranges.push(format!("{start}:{end}"));
        } else {
            let port: u16 = normalized.trim().parse().unwrap();
            ports.push(port);
        }
    }
    if !ports.is_empty() {
        obj.insert("port".into(), json!(ports));
    }
    if !port_ranges.is_empty() {
        obj.insert("port_range".into(), json!(port_ranges));
    }

    // Protocol
    match rule.protocol {
        RuleProtocol::Any => {}
        RuleProtocol::Tcp => {
            obj.insert("network".into(), json!("tcp"));
        }
        RuleProtocol::Udp => {
            obj.insert("network".into(), json!("udp"));
        }
    }

    // Action
    match rule.action {
        RuleAction::Proxy => {
            let target = rule.outbound_id.trim();
            let outbound = if target.is_empty() { "proxy-out" } else { target };
            obj.insert("outbound".into(), json!(outbound));
        }
        RuleAction::Direct => {
            obj.insert("outbound".into(), json!("direct-out"));
        }
        RuleAction::Block => {
            obj.insert("action".into(), json!("reject"));
        }
    }

    Ok(Value::Object(obj))
}

fn parse_proxy_dns_entry(raw: &str, proto: ProxyDnsProtocol, tag: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Proxy DNS server cannot be empty.".to_string());
    }

    match proto {
        ProxyDnsProtocol::Doh => {
            let without_scheme = trimmed
                .strip_prefix("https://")
                .or_else(|| trimmed.strip_prefix("HTTPS://"))
                .unwrap_or(trimmed);
            let (authority, path) = match without_scheme.split_once('/') {
                Some((auth, rest)) => {
                    let clean_path = format!("/{}", rest.trim_start_matches('/'));
                    (auth.trim(), clean_path)
                }
                None => (without_scheme.trim(), "/dns-query".to_string()),
            };
            if authority.is_empty() {
                return Err(format!("Invalid DoH Proxy DNS server '{trimmed}'."));
            }
            let (server, server_port) = parse_host_and_optional_port(authority, 443, "DoH Proxy DNS")?;
            let mut obj = Map::new();
            obj.insert("tag".into(), json!(tag));
            obj.insert("type".into(), json!("https"));
            obj.insert("server".into(), json!(server));
            obj.insert("server_port".into(), json!(server_port));
            obj.insert("path".into(), json!(path));
            obj.insert("detour".into(), json!("proxy-out"));
            if server.parse::<IpAddr>().is_err() {
                obj.insert("domain_resolver".into(), json!("direct-dns"));
            }
            Ok(Value::Object(obj))
        }
        ProxyDnsProtocol::Udp => {
            let cleaned = trimmed
                .strip_prefix("udp://")
                .or_else(|| trimmed.strip_prefix("UDP://"))
                .unwrap_or(trimmed);
            let (server, server_port) = parse_host_and_optional_port(cleaned, 53, "UDP Proxy DNS")?;
            let mut obj = Map::new();
            obj.insert("tag".into(), json!(tag));
            obj.insert("type".into(), json!("udp"));
            obj.insert("server".into(), json!(server));
            obj.insert("server_port".into(), json!(server_port));
            obj.insert("detour".into(), json!("proxy-out"));
            if server.parse::<IpAddr>().is_err() {
                obj.insert("domain_resolver".into(), json!("direct-dns"));
            }
            Ok(Value::Object(obj))
        }
    }
}

fn parse_host_and_optional_port(
    raw: &str,
    default_port: u16,
    label: &str,
) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} server cannot be empty."));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_s.trim().parse::<u16>()
        && port > 0
    {
        let h = host.trim();
        if h.is_empty() {
            return Err(format!("Invalid {label} server '{trimmed}'."));
        }
        return Ok((h.to_string(), port));
    }
    if !trimmed.contains(' ') {
        return Ok((trimmed.to_string(), default_port));
    }
    Err(format!("Invalid {label} server '{trimmed}'."))
}

fn parse_proxy_dns_servers(raw: &str, proto: ProxyDnsProtocol) -> Result<(Vec<String>, Vec<Value>), String> {
    let tokens = split_list_tokens(raw);
    if tokens.is_empty() {
        return Err(
            "Proxy DNS server list cannot be empty (e.g. 1.1.1.1 or https://dns.google/dns-query)."
                .to_string(),
        );
    }
    let mut tags = Vec::with_capacity(tokens.len());
    let mut entries = Vec::with_capacity(tokens.len());
    for (idx, token) in tokens.into_iter().enumerate() {
        let tag = if idx == 0 {
            "proxy-dns".to_string()
        } else {
            format!("proxy-dns-{}", idx + 1)
        };
        entries.push(parse_proxy_dns_entry(&token, proto, &tag)?);
        tags.push(tag);
    }
    Ok((tags, entries))
}

fn parse_dns_server(raw: &str) -> Result<(String, u16), String> {
    parse_host_and_optional_port(raw, 53, "Direct DNS")
}

fn parse_dns_servers(raw: &str) -> Result<Vec<(String, u16)>, String> {
    let tokens = split_list_tokens(raw);
    if tokens.is_empty() {
        return Err(
            "Direct DNS server list cannot be empty (e.g. 8.8.8.8 or internal DNS IPs)."
                .to_string(),
        );
    }
    let mut servers = Vec::with_capacity(tokens.len());
    for token in tokens {
        servers.push(parse_dns_server(&token)?);
    }
    Ok(servers)
}

fn push_dns_fallback_rules(
    dns_rules: &mut Vec<Value>,
    matchers: &Map<String, Value>,
    server_tags: &[String],
) {
    if server_tags.len() == 1 {
        let mut obj = matchers.clone();
        obj.insert("server".into(), json!(server_tags[0]));
        dns_rules.push(Value::Object(obj));
        return;
    }

    let last_idx = server_tags.len() - 1;
    for (idx, tag) in server_tags.iter().enumerate() {
        if idx < last_idx {
            let mut eval_obj = matchers.clone();
            eval_obj.insert("action".into(), json!("evaluate"));
            eval_obj.insert("server".into(), json!(tag));
            dns_rules.push(Value::Object(eval_obj));

            let mut resp_obj = matchers.clone();
            resp_obj.insert("match_response".into(), json!(true));
            resp_obj.insert("response_rcode".into(), json!("NOERROR"));
            resp_obj.insert("action".into(), json!("respond"));
            dns_rules.push(Value::Object(resp_obj));
        } else {
            let mut last_obj = matchers.clone();
            last_obj.insert("action".into(), json!("route"));
            last_obj.insert("server".into(), json!(tag));
            dns_rules.push(Value::Object(last_obj));
        }
    }
}

/// Localhost-only `experimental.clash_api` settings for live connection monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveApiConfig {
    pub addr: String,
    pub secret: String,
}

fn rule_set_format(path_or_url: &str) -> &'static str {
    let base = path_or_url
        .split(['?', '#'])
        .next()
        .unwrap_or(path_or_url)
        .trim()
        .to_ascii_lowercase();
    if base.ends_with(".json") {
        "source"
    } else {
        "binary"
    }
}

/// Validates a single additional `ProxyEndpoint`.
pub fn validate_proxy_endpoint(ep: &ProxyEndpoint) -> Result<(), String> {
    let id = ep.id.trim();
    if id.is_empty() {
        return Err("Proxy endpoint ID cannot be empty (e.g. proxy-2).".to_string());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "Proxy endpoint ID '{id}' may only contain ASCII letters, digits, '-' and '_'."
        ));
    }
    let lower = id.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "direct-out" | "proxy-out" | "proxy-primary" | "block-out"
    ) {
        return Err(format!("Proxy endpoint ID '{id}' is reserved."));
    }
    if ep.host.trim().is_empty() || ep.port == 0 {
        return Err(format!(
            "Proxy endpoint '{id}': please enter both host/IP and port (1-65535)."
        ));
    }
    if !ep.password.is_empty() && ep.username.trim().is_empty() {
        return Err(format!(
            "Proxy endpoint '{id}': username is required when password is set."
        ));
    }
    Ok(())
}

fn build_proxy_outbound(
    tag: &str,
    host: &str,
    port: u16,
    protocol: ProxyProtocol,
    username: &str,
    password: &str,
) -> Value {
    let mut outbound = match protocol {
        ProxyProtocol::Socks5 => json!({
            "type": "socks",
            "tag": tag,
            "server": host,
            "server_port": port,
            "version": "5",
            "connect_timeout": "10s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "10s"
        }),
        ProxyProtocol::Http => json!({
            "type": "http",
            "tag": tag,
            "server": host,
            "server_port": port,
            "connect_timeout": "10s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "10s"
        }),
        ProxyProtocol::Https => json!({
            "type": "http",
            "tag": tag,
            "server": host,
            "server_port": port,
            "tls": {
                "enabled": true
            },
            "connect_timeout": "10s",
            "tcp_keep_alive": "30s",
            "tcp_keep_alive_interval": "10s"
        }),
    };
    let trimmed_user = username.trim();
    if !trimmed_user.is_empty()
        && let Some(obj) = outbound.as_object_mut()
    {
        obj.insert("username".into(), json!(trimmed_user));
        if !password.is_empty() {
            obj.insert("password".into(), json!(password));
        }
    }
    outbound
}

/// Validates a single `RuleSetConfig` entry (tag syntax, source URL/path).
pub fn validate_rule_set(rs: &RuleSetConfig) -> Result<(), String> {
    let tag = rs.tag.trim();
    if tag.is_empty() {
        return Err("Rule set tag cannot be empty (e.g. geosite-ir).".to_string());
    }
    if !tag
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "Rule set tag '{tag}' may only contain ASCII letters, digits, '-' and '_'."
        ));
    }
    let src = rs.path_or_url.trim();
    if src.is_empty() {
        return Err(format!("Rule set '{tag}': URL or local file path cannot be empty."));
    }
    if rs.source_type == RuleSetSourceType::Remote {
        let lower = src.to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            return Err(format!(
                "Rule set '{tag}': remote URL must start with http:// or https://."
            ));
        }
    }
    Ok(())
}

fn compile_rule_set_entry(rs: &RuleSetConfig) -> Result<Value, String> {
    validate_rule_set(rs)?;
    let tag = rs.tag.trim();
    let src = rs.path_or_url.trim();
    let format = rule_set_format(src);
    let mut obj = Map::new();
    obj.insert("tag".into(), json!(tag));
    obj.insert("format".into(), json!(format));
    match rs.source_type {
        RuleSetSourceType::Remote => {
            obj.insert("type".into(), json!("remote"));
            obj.insert("url".into(), json!(src));
            obj.insert(
                "download_detour".into(),
                json!(if rs.use_proxy_for_download {
                    "proxy-out"
                } else {
                    "direct-out"
                }),
            );
            let interval = rs.update_interval.trim();
            if !interval.is_empty() {
                obj.insert("update_interval".into(), json!(interval));
            }
        }
        RuleSetSourceType::Local => {
            obj.insert("type".into(), json!("local"));
            obj.insert("path".into(), json!(src));
        }
    }
    Ok(Value::Object(obj))
}

/// Generates a sing-box v1.12–1.14+ compatible JSON configuration string.
#[cfg(test)]
pub fn generate_singbox_config(settings: &AppSettings) -> Result<String, String> {
    generate_singbox_config_with_api(settings, None)
}

/// Generates a sing-box v1.12–1.14+ configuration string with optional loopback `clash_api`.
pub fn generate_singbox_config_with_api(
    settings: &AppSettings,
    live_api: Option<&LiveApiConfig>,
) -> Result<String, String> {
    let host = settings.proxy_host.trim();
    if host.is_empty() || settings.proxy_port == 0 {
        return Err("Please enter both proxy IP/host and port (1-65535).".to_string());
    }
    let tun_name = settings.tun_interface_name.trim();
    if tun_name.is_empty() {
        return Err("TUN interface name cannot be empty.".to_string());
    }
    if !(1280..=9000).contains(&settings.tun_mtu) {
        return Err(format!(
            "TUN MTU must be between 1280 and 9000 (got {}).",
            settings.tun_mtu
        ));
    }

    let mut proxy_names: BTreeSet<String> = BTreeSet::new();
    let mut proxy_paths: BTreeSet<String> = BTreeSet::new();
    let mut proxy_names_by_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut proxy_paths_by_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rule in settings.rules.iter().filter(|r| r.enabled) {
        let out_id = {
            let trimmed = rule.outbound_id.trim();
            if trimmed.is_empty() {
                "proxy-out".to_string()
            } else {
                trimmed.to_string()
            }
        };
        match rule.match_by {
            MatchBy::FullPath => {
                if let Some(path) = rule.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    proxy_paths.insert(path.to_string());
                    proxy_paths_by_out
                        .entry(out_id)
                        .or_default()
                        .insert(path.to_string());
                } else if !rule.name.trim().is_empty() {
                    proxy_names.insert(rule.name.trim().to_string());
                    proxy_names_by_out
                        .entry(out_id)
                        .or_default()
                        .insert(rule.name.trim().to_string());
                }
            }
            MatchBy::Name => {
                if !rule.name.trim().is_empty() {
                    proxy_names.insert(rule.name.trim().to_string());
                    proxy_names_by_out
                        .entry(out_id)
                        .or_default()
                        .insert(rule.name.trim().to_string());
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

    let proxy_user = settings.proxy_username.trim();
    let proxy_pass = settings.proxy_password.as_str();
    if !proxy_pass.is_empty() && proxy_user.is_empty() {
        return Err("Proxy username is required when proxy password is set.".to_string());
    }

    let mut seen_proxy_ids: BTreeSet<String> = BTreeSet::new();
    let mut enabled_extra_proxies: Vec<&ProxyEndpoint> = Vec::new();
    for ep in settings.extra_proxies.iter().filter(|p| p.enabled) {
        validate_proxy_endpoint(ep)?;
        let id = ep.id.trim().to_string();
        if !seen_proxy_ids.insert(id.to_ascii_lowercase()) {
            return Err(format!("Duplicate enabled proxy endpoint ID '{id}'."));
        }
        enabled_extra_proxies.push(ep);
    }

    let use_failover = settings.enable_proxy_failover && !enabled_extra_proxies.is_empty();
    let active_id = settings.active_proxy_id.trim();
    let use_selector = !use_failover && !active_id.is_empty() && active_id != "proxy-primary";
    if use_selector
        && !enabled_extra_proxies
            .iter()
            .any(|ep| ep.id.trim() == active_id)
    {
        return Err(format!(
            "Selected active proxy '{active_id}' is missing or disabled."
        ));
    }
    let use_virtual_group = use_failover || use_selector;

    let mut valid_proxy_targets: BTreeSet<String> = BTreeSet::new();
    valid_proxy_targets.insert("proxy-out".to_string());
    if use_virtual_group {
        valid_proxy_targets.insert("proxy-primary".to_string());
    }
    for ep in &enabled_extra_proxies {
        valid_proxy_targets.insert(ep.id.trim().to_string());
    }

    let primary_tag = if use_virtual_group {
        "proxy-primary"
    } else {
        "proxy-out"
    };
    let mut outbounds: Vec<Value> = vec![json!({
        "type": "direct",
        "tag": "direct-out",
        "connect_timeout": "10s",
        "tcp_keep_alive": "30s",
        "tcp_keep_alive_interval": "10s"
    })];
    outbounds.push(build_proxy_outbound(
        primary_tag,
        host,
        settings.proxy_port,
        settings.proxy_protocol,
        proxy_user,
        proxy_pass,
    ));
    let mut failover_members: Vec<String> = vec![primary_tag.to_string()];
    for ep in &enabled_extra_proxies {
        let ep_id = ep.id.trim();
        outbounds.push(build_proxy_outbound(
            ep_id,
            ep.host.trim(),
            ep.port,
            ep.protocol,
            &ep.username,
            &ep.password,
        ));
        failover_members.push(ep_id.to_string());
    }
    if use_failover {
        let test_url = settings.failover_test_url.trim();
        let url = if test_url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            test_url
        };
        if !url.to_ascii_lowercase().starts_with("http://")
            && !url.to_ascii_lowercase().starts_with("https://")
        {
            return Err(format!(
                "Failover test URL '{url}' must start with http:// or https://."
            ));
        }
        outbounds.push(json!({
            "type": "urltest",
            "tag": "proxy-out",
            "outbounds": failover_members,
            "url": url,
            "interval": "1m",
            "tolerance": 150,
            "idle_timeout": "30m"
        }));
    } else if use_selector {
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy-out",
            "outbounds": failover_members,
            "default": active_id
        }));
    }

    let direct_servers_parsed = parse_dns_servers(&settings.direct_dns_server)?;
    let mut direct_dns_tags: Vec<String> = Vec::with_capacity(direct_servers_parsed.len());
    let mut direct_dns_entries: Vec<Value> = Vec::with_capacity(direct_servers_parsed.len());
    for (idx, (host, port)) in direct_servers_parsed.into_iter().enumerate() {
        let tag = if direct_dns_tags.is_empty() && idx == 0 {
            "direct-dns".to_string()
        } else {
            format!("direct-dns-{}", idx + 1)
        };
        direct_dns_entries.push(json!({
            "tag": tag,
            "type": "udp",
            "server": host,
            "server_port": port
        }));
        direct_dns_tags.push(tag);
    }

    let (proxy_dns_tags, proxy_dns_entries) = match settings.dns_mode {
        DnsMode::Proxy => {
            parse_proxy_dns_servers(&settings.proxy_dns_server, settings.proxy_dns_protocol)?
        }
        DnsMode::Direct => (Vec::new(), Vec::new()),
    };

    let (dns_servers, dns_final, has_proxy_dns) = match settings.dns_mode {
        DnsMode::Direct => (direct_dns_entries, "direct-dns", false),
        DnsMode::Proxy => {
            let mut list = proxy_dns_entries;
            list.extend(direct_dns_entries);
            (list, "proxy-dns", true)
        }
    };

    let mut dns_rules: Vec<Value> = Vec::new();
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

    // Loop prevention: core & user-configured upstream proxy/VPN executables always go direct.
    if !excluded.is_empty() {
        route_rules.push(json!({
            "process_name": excluded.into_iter().collect::<Vec<_>>(),
            "outbound": "direct-out"
        }));
    }

    // Host/Port/App/Protocol rules (evaluated top-to-bottom, higher priority than process list).
    // Seed `tun-in.route_exclude_address` with explicit Settings entries first, then also mirror
    // pure IP-level leading Direct rules (no apps, no ports, protocol=Any) so the OS bypasses TUN
    // completely. Stop mirroring once any enabled Proxy/Block rule is encountered so top-to-bottom
    // rule priority is preserved.
    let mut route_exclude_addresses: BTreeSet<String> =
        parse_route_exclude_addresses(&settings.route_exclude_addresses)?
            .into_iter()
            .collect();
    let mut allow_route_exclude = true;

    for rule in settings.traffic_rules.iter().filter(|r| r.enabled) {
        if rule.action == RuleAction::Proxy {
            let target = rule.outbound_id.trim();
            if !target.is_empty() && !valid_proxy_targets.contains(target) {
                let label = if rule.name.trim().is_empty() {
                    "Unnamed rule"
                } else {
                    rule.name.trim()
                };
                return Err(format!(
                    "Rule '{label}' references unknown or disabled proxy endpoint '{target}'."
                ));
            }
        }
        let compiled = compile_traffic_rule(rule)?;

        if allow_route_exclude {
            if rule.action != RuleAction::Direct {
                allow_route_exclude = false;
            } else if split_list_tokens(&rule.applications).is_empty()
                && split_list_tokens(&rule.target_ports).is_empty()
                && rule.protocol == RuleProtocol::Any
                && let Some(cidrs) = compiled.get("ip_cidr").and_then(Value::as_array)
            {
                for cidr in cidrs.iter().filter_map(Value::as_str) {
                    if is_safe_route_exclude_cidr(cidr) {
                        route_exclude_addresses.insert(cidr.to_string());
                    }
                }
            }
        }

        // Mirror domain matchers into dns.rules so Direct domains resolve through direct DNS
        // (with sequential fallback when multiple servers are listed) and Proxy domains use proxy-dns.
        if let Some(map) = compiled.as_object() {
            let mut dns_matchers = Map::new();
            for key in ["domain", "domain_suffix", "domain_keyword"] {
                if let Some(val) = map.get(key) {
                    dns_matchers.insert(key.into(), val.clone());
                }
            }
            if !dns_matchers.is_empty() {
                match rule.action {
                    RuleAction::Direct => {
                        push_dns_fallback_rules(&mut dns_rules, &dns_matchers, &direct_dns_tags);
                    }
                    RuleAction::Proxy if has_proxy_dns => {
                        push_dns_fallback_rules(&mut dns_rules, &dns_matchers, &proxy_dns_tags);
                    }
                    _ => {}
                }
            }
        }

        route_rules.push(compiled);
    }

    // Rule sets (.srs / GeoIP / GeoSite): evaluated after explicit Host & Port overrides and before Process Rules.
    let mut seen_rule_set_tags: BTreeSet<String> = BTreeSet::new();
    let mut route_rule_sets: Vec<Value> = Vec::new();
    for rs in settings.rule_sets.iter().filter(|r| r.enabled) {
        let entry = compile_rule_set_entry(rs)?;
        let tag = rs.tag.trim().to_string();
        if !seen_rule_set_tags.insert(tag.to_ascii_lowercase()) {
            return Err(format!("Duplicate enabled rule set tag '{tag}'."));
        }
        route_rule_sets.push(entry);

        let mut route_rule = Map::new();
        route_rule.insert("rule_set".into(), json!([tag]));
        match rs.action {
            RuleAction::Proxy => {
                let target = rs.outbound_id.trim();
                let outbound = if target.is_empty() {
                    "proxy-out"
                } else {
                    if !valid_proxy_targets.contains(target) {
                        return Err(format!(
                            "Rule set '{tag}' references unknown or disabled proxy endpoint '{target}'."
                        ));
                    }
                    target
                };
                route_rule.insert("outbound".into(), json!(outbound));
            }
            RuleAction::Direct => {
                route_rule.insert("outbound".into(), json!("direct-out"));
            }
            RuleAction::Block => {
                route_rule.insert("action".into(), json!("reject"));
            }
        }
        route_rules.push(Value::Object(route_rule));

        if rs.apply_to_dns {
            let mut dns_matchers = Map::new();
            dns_matchers.insert("rule_set".into(), json!([tag]));
            match rs.action {
                RuleAction::Direct => {
                    push_dns_fallback_rules(&mut dns_rules, &dns_matchers, &direct_dns_tags);
                }
                RuleAction::Proxy if has_proxy_dns => {
                    push_dns_fallback_rules(&mut dns_rules, &dns_matchers, &proxy_dns_tags);
                }
                RuleAction::Block => {
                    dns_matchers.insert("action".into(), json!("reject"));
                    dns_rules.push(Value::Object(dns_matchers));
                }
                RuleAction::Proxy => {}
            }
        }
    }

    // Apply sequential fallback for remaining queries when multiple servers are listed.
    if has_proxy_dns && proxy_dns_tags.len() > 1 {
        push_dns_fallback_rules(&mut dns_rules, &Map::new(), &proxy_dns_tags);
    } else if !has_proxy_dns && direct_dns_tags.len() > 1 {
        push_dns_fallback_rules(&mut dns_rules, &Map::new(), &direct_dns_tags);
    }

    let names_vec: Vec<String> = proxy_names.into_iter().collect();
    let paths_vec: Vec<String> = proxy_paths.into_iter().collect();

    let route_final = match settings.routing_mode {
        RoutingMode::Whitelist => {
            if matches!(
                settings.proxy_protocol,
                ProxyProtocol::Http | ProxyProtocol::Https
            ) && settings.block_quic_on_http
            {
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
            if !names_vec.is_empty() || !paths_vec.is_empty() {
                for out_id in proxy_names_by_out.keys().chain(proxy_paths_by_out.keys()) {
                    if !valid_proxy_targets.contains(out_id) {
                        return Err(format!(
                            "Process rule references unknown or disabled proxy endpoint '{out_id}'."
                        ));
                    }
                }
            }
            for (out_id, names) in proxy_names_by_out {
                let list: Vec<String> = names.into_iter().collect();
                if !list.is_empty() {
                    route_rules.push(json!({
                        "process_name": list,
                        "outbound": out_id
                    }));
                }
            }
            for (out_id, paths) in proxy_paths_by_out {
                let list: Vec<String> = paths.into_iter().collect();
                if !list.is_empty() {
                    route_rules.push(json!({
                        "process_path": list,
                        "outbound": out_id
                    }));
                }
            }
            if settings.enable_kill_switch {
                // Fail-closed in sing-box: block unmatched non-Direct traffic instead of falling back to direct-out.
                route_rules.push(json!({ "action": "reject" }));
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
            if matches!(
                settings.proxy_protocol,
                ProxyProtocol::Http | ProxyProtocol::Https
            ) && (settings.block_quic_on_http || settings.enable_kill_switch)
            {
                route_rules.push(json!({
                    "network": "udp",
                    "port": 443,
                    "action": "reject"
                }));
            }
            "proxy-out"
        }
    };

    let mut dns_block = Map::new();
    dns_block.insert("servers".into(), json!(dns_servers));
    if !dns_rules.is_empty() {
        dns_block.insert("rules".into(), json!(dns_rules));
    }
    dns_block.insert("final".into(), json!(dns_final));
    dns_block.insert("strategy".into(), json!(settings.dns_strategy.as_singbox_str()));
    dns_block.insert("timeout".into(), json!("5s"));
    dns_block.insert("cache_capacity".into(), json!(4096));
    dns_block.insert(
        "optimistic".into(),
        json!({
            "enabled": true,
            "timeout": "1h"
        }),
    );

    let tun_addresses: Vec<&str> = if settings.enable_ipv6 {
        vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
    } else {
        vec!["172.19.0.1/30"]
    };

    let mut tun_inbound = Map::new();
    tun_inbound.insert("type".into(), json!("tun"));
    tun_inbound.insert("tag".into(), json!("tun-in"));
    tun_inbound.insert("interface_name".into(), json!(tun_name));
    tun_inbound.insert("address".into(), json!(tun_addresses));
    tun_inbound.insert("mtu".into(), json!(settings.tun_mtu));
    tun_inbound.insert("auto_route".into(), json!(true));
    tun_inbound.insert("strict_route".into(), json!(true));
    tun_inbound.insert("stack".into(), json!(settings.tun_stack.as_singbox_str()));
    if !route_exclude_addresses.is_empty() {
        tun_inbound.insert(
            "route_exclude_address".into(),
            json!(route_exclude_addresses.into_iter().collect::<Vec<_>>()),
        );
    }

    let mut config_map = Map::new();
    config_map.insert(
        "log".into(),
        json!({
            "level": settings.log_level.as_singbox_str(),
            "timestamp": true
        }),
    );
    config_map.insert("dns".into(), Value::Object(dns_block));
    config_map.insert("inbounds".into(), json!([Value::Object(tun_inbound)]));
    config_map.insert("outbounds".into(), json!(outbounds));
    let mut route_obj = Map::new();
    route_obj.insert("auto_detect_interface".into(), json!(true));
    route_obj.insert("default_domain_resolver".into(), json!("direct-dns"));
    route_obj.insert("find_process".into(), json!(true));
    route_obj.insert("final".into(), json!(route_final));
    if !route_rule_sets.is_empty() {
        route_obj.insert("rule_set".into(), json!(route_rule_sets));
    }
    route_obj.insert("rules".into(), json!(route_rules));
    config_map.insert("route".into(), Value::Object(route_obj));
    if let Some(api) = live_api {
        config_map.insert(
            "experimental".into(),
            json!({
                "clash_api": {
                    "external_controller": api.addr,
                    "secret": api.secret
                }
            }),
        );
    }

    serde_json::to_string_pretty(&Value::Object(config_map))
        .map_err(|e| format!("Failed to serialize sing-box config: {e}"))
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
            outbound_id: String::new(),
        });
        settings.rules.push(ProcessRule {
            enabled: false,
            name: "disabled.exe".into(),
            path: None,
            match_by: MatchBy::Name,
            outbound_id: String::new(),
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
            outbound_id: String::new(),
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

    #[test]
    fn traffic_rules_compile_hosts_ports_cidr_and_protocol() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "GitHub & Cloud".into(),
            applications: "curl.exe; C:\\Apps\\tool.exe".into(),
            target_hosts: "*.github.com; api.example.com; *google*; 10.20.0.0/16; 1.1.1.1".into(),
            target_ports: "80; 443; 8000-8080".into(),
            protocol: RuleProtocol::Tcp,
            action: RuleAction::Proxy,
            ..Default::default()
        });
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Block QUIC".into(),
            applications: String::new(),
            target_hosts: String::new(),
            target_ports: "443".into(),
            protocol: RuleProtocol::Udp,
            action: RuleAction::Block,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        let rules = val["route"]["rules"].as_array().unwrap();
        let github = rules
            .iter()
            .find(|r| r.get("domain_suffix").is_some())
            .expect("traffic rule should be emitted");
        assert_eq!(github["domain_suffix"], json!(["github.com"]));
        assert_eq!(github["domain"], json!(["api.example.com"]));
        assert_eq!(github["domain_keyword"], json!(["google"]));
        assert_eq!(github["ip_cidr"], json!(["10.20.0.0/16", "1.1.1.1/32"]));
        assert_eq!(github["port"], json!([80, 443]));
        assert_eq!(github["port_range"], json!(["8000:8080"]));
        assert_eq!(github["network"], "tcp");
        assert_eq!(github["outbound"], "proxy-out");

        let quic = rules
            .iter()
            .find(|r| r.get("action") == Some(&json!("reject")))
            .expect("block rule should be emitted");
        assert_eq!(quic["network"], "udp");
        assert_eq!(quic["port"], json!([443]));
    }

    #[test]
    fn invalid_traffic_rule_port_or_cidr_fails_validation() {
        let bad_port = TrafficRule {
            name: "BadPort".into(),
            target_ports: "9000-8000".into(),
            ..Default::default()
        };
        assert!(validate_traffic_rule(&bad_port).is_err());

        let bad_cidr = TrafficRule {
            name: "BadCidr".into(),
            target_hosts: "10.0.0.1/99".into(),
            ..Default::default()
        };
        assert!(validate_traffic_rule(&bad_cidr).is_err());
    }

    #[test]
    fn direct_domain_rule_mirrors_into_dns_rules() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.dns_mode = DnsMode::Proxy;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Internal BKI".into(),
            applications: String::new(),
            target_hosts: "*bki*; *.bki.ir".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        let dns_rules = val["dns"]["rules"].as_array().expect("dns.rules should exist");
        assert_eq!(dns_rules[0]["server"], "direct-dns");
        assert_eq!(dns_rules[0]["domain_keyword"], json!(["bki"]));
        assert_eq!(dns_rules[0]["domain_suffix"], json!(["bki.ir"]));
    }

    #[test]
    fn ipv4_range_converts_to_minimal_cidrs() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Private 10".into(),
            applications: String::new(),
            target_hosts: "10.0.0.0-10.255.255.255; 192.168.1.10-192.168.1.13".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        let rules = val["route"]["rules"].as_array().unwrap();
        let r = rules
            .iter()
            .find(|r| r.get("ip_cidr").is_some())
            .expect("ip_cidr rule should exist");
        assert_eq!(
            r["ip_cidr"],
            json!(["10.0.0.0/8", "192.168.1.10/31", "192.168.1.12/31"])
        );
    }

    #[test]
    fn ipv4_wildcard_converts_to_cidr() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Wildcard IPs".into(),
            applications: String::new(),
            target_hosts: "10.*.*.*; 192.168.*.*; 172.16.5.*".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        let rules = val["route"]["rules"].as_array().unwrap();
        let r = rules
            .iter()
            .find(|r| r.get("ip_cidr").is_some())
            .expect("ip_cidr rule should exist");
        assert_eq!(
            r["ip_cidr"],
            json!(["10.0.0.0/8", "192.168.0.0/16", "172.16.5.0/24"])
        );

        let bad = TrafficRule {
            name: "BadWild".into(),
            target_hosts: "10.*.1.*".into(),
            ..Default::default()
        };
        assert!(validate_traffic_rule(&bad).is_err());
    }

    #[test]
    fn proxy_dns_supports_doh_and_udp_and_custom_direct_dns() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.dns_mode = DnsMode::Proxy;
        settings.proxy_dns_protocol = ProxyDnsProtocol::Doh;
        settings.direct_dns_server = "10.10.0.5:5353".into();

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(val["dns"]["servers"][0]["type"], "https");
        assert_eq!(val["dns"]["servers"][0]["server"], "1.1.1.1");
        assert_eq!(val["dns"]["servers"][0]["server_port"], 443);
        assert_eq!(val["dns"]["servers"][0]["path"], "/dns-query");
        assert_eq!(val["dns"]["servers"][0]["detour"], "proxy-out");
        assert_eq!(val["dns"]["servers"][1]["server"], "10.10.0.5");
        assert_eq!(val["dns"]["servers"][1]["server_port"], 5353);

        settings.proxy_dns_protocol = ProxyDnsProtocol::Udp;
        settings.direct_dns_server = "192.168.1.1".into();
        let text2 = generate_singbox_config(&settings).unwrap();
        let val2: Value = serde_json::from_str(&text2).unwrap();
        assert_eq!(val2["dns"]["servers"][0]["type"], "udp");
        assert_eq!(val2["dns"]["servers"][0]["server_port"], 53);
        assert_eq!(val2["dns"]["servers"][1]["server"], "192.168.1.1");
        assert_eq!(val2["dns"]["servers"][1]["server_port"], 53);

        settings.direct_dns_server = "   ".into();
        assert!(generate_singbox_config(&settings).is_err());
    }

    #[test]
    fn multiple_direct_dns_servers_generate_sequential_fallback() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.dns_mode = DnsMode::Proxy;
        settings.direct_dns_server = "10.10.0.5\n192.168.1.1:5353; 8.8.8.8, 1.1.1.1".into();
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Internal".into(),
            applications: String::new(),
            target_hosts: "*.bki.ir".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        let servers = val["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 5); // proxy-dns + 4 direct DNS servers
        assert_eq!(servers[1]["tag"], "direct-dns");
        assert_eq!(servers[1]["server"], "10.10.0.5");
        assert_eq!(servers[2]["tag"], "direct-dns-2");
        assert_eq!(servers[2]["server"], "192.168.1.1");
        assert_eq!(servers[2]["server_port"], 5353);
        assert_eq!(servers[3]["tag"], "direct-dns-3");
        assert_eq!(servers[4]["tag"], "direct-dns-4");

        let dns_rules = val["dns"]["rules"].as_array().unwrap();
        assert_eq!(dns_rules[0]["action"], "evaluate");
        assert_eq!(dns_rules[0]["server"], "direct-dns");
        assert_eq!(dns_rules[1]["match_response"], true);
        assert_eq!(dns_rules[1]["response_rcode"], "NOERROR");
        assert_eq!(dns_rules[1]["action"], "respond");
        assert_eq!(dns_rules.last().unwrap()["action"], "route");
        assert_eq!(dns_rules.last().unwrap()["server"], "direct-dns-4");
    }

    #[test]
    fn custom_proxy_dns_supports_doh_urls_udp_and_fallback() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.dns_mode = DnsMode::Proxy;
        settings.proxy_dns_protocol = ProxyDnsProtocol::Doh;
        settings.proxy_dns_server =
            "https://dns.google/dns-query; https://1.0.0.1:8443/custom".into();

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        let servers = val["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers[0]["type"], "https");
        assert_eq!(servers[0]["server"], "dns.google");
        assert_eq!(servers[0]["server_port"], 443);
        assert_eq!(servers[0]["path"], "/dns-query");
        assert_eq!(servers[0]["detour"], "proxy-out");
        assert_eq!(servers[0]["domain_resolver"], "direct-dns");
        assert_eq!(servers[1]["tag"], "proxy-dns-2");
        assert_eq!(servers[1]["server"], "1.0.0.1");
        assert_eq!(servers[1]["server_port"], 8443);
        assert_eq!(servers[1]["path"], "/custom");
        assert!(servers[1].get("domain_resolver").is_none());
        let dns_rules = val["dns"]["rules"].as_array().unwrap();
        assert_eq!(dns_rules[0]["action"], "evaluate");
        assert_eq!(dns_rules[0]["server"], "proxy-dns");
        assert_eq!(dns_rules.last().unwrap()["server"], "proxy-dns-2");

        settings.proxy_dns_protocol = ProxyDnsProtocol::Udp;
        settings.proxy_dns_server = "udp://9.9.9.9:5353".into();
        let text2 = generate_singbox_config(&settings).unwrap();
        let val2: Value = serde_json::from_str(&text2).unwrap();
        assert_eq!(val2["dns"]["servers"][0]["type"], "udp");
        assert_eq!(val2["dns"]["servers"][0]["server"], "9.9.9.9");
        assert_eq!(val2["dns"]["servers"][0]["server_port"], 5353);

        settings.proxy_dns_server = "  ".into();
        assert!(generate_singbox_config(&settings).is_err());
    }

    #[test]
    fn generated_config_includes_dns_and_outbound_resilience_defaults() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();

        assert_eq!(val["dns"]["timeout"], "5s");
        assert_eq!(val["dns"]["cache_capacity"], 4096);
        assert_eq!(val["dns"]["optimistic"]["enabled"], true);
        assert_eq!(val["dns"]["optimistic"]["timeout"], "1h");

        for outbound in val["outbounds"].as_array().unwrap() {
            assert_eq!(outbound["connect_timeout"], "10s");
            assert_eq!(outbound["tcp_keep_alive"], "30s");
            assert_eq!(outbound["tcp_keep_alive_interval"], "10s");
        }
    }

    #[test]
    fn pure_direct_traffic_rules_populate_route_exclude_address() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "LAN Direct".into(),
            applications: String::new(),
            target_hosts: "10.*.*.*; 164.215.57.47; *.bki.ir".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            val["inbounds"][0]["route_exclude_address"],
            json!(["10.0.0.0/8", "164.215.57.47/32"])
        );
        // Domain matcher stays mirrored in route.rules & dns.rules.
        let rules = val["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r.get("domain_suffix") == Some(&json!(["bki.ir"]))));
    }

    #[test]
    fn restricted_direct_rules_do_not_populate_route_exclude_address() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "App only".into(),
            applications: "app.exe".into(),
            target_hosts: "10.0.0.0/8".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Port only".into(),
            applications: String::new(),
            target_hosts: "192.168.0.0/16".into(),
            target_ports: "443".into(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "TCP only".into(),
            applications: String::new(),
            target_hosts: "8.8.8.8".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Tcp,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert!(val["inbounds"][0].get("route_exclude_address").is_none());
    }

    #[test]
    fn earlier_proxy_or_block_rule_stops_route_exclude_address() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "First Direct".into(),
            applications: String::new(),
            target_hosts: "164.215.57.47".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Proxy Override".into(),
            applications: String::new(),
            target_hosts: "10.0.34.168".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Proxy,
            ..Default::default()
        });
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Later Direct".into(),
            applications: String::new(),
            target_hosts: "10.*.*.*".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            val["inbounds"][0]["route_exclude_address"],
            json!(["164.215.57.47/32"])
        );
    }

    #[test]
    fn route_exclude_address_skips_catch_all_and_tun_subnet() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Broad Direct".into(),
            applications: String::new(),
            target_hosts: "0.0.0.0/0; ::/0; 172.16.0.0/12; 172.19.0.1/32; 172.19.0.2/32; 10.0.0.0/8".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            val["inbounds"][0]["route_exclude_address"],
            json!(["10.0.0.0/8"])
        );
    }

    #[test]
    fn explicit_route_exclude_addresses_support_lists_ranges_wildcards_and_merge() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.route_exclude_addresses =
            "192.168.*.*\n164.215.57.47; 172.20.0.0/16, 10.10.0.0-10.10.0.3".into();
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Rule Direct".into(),
            applications: String::new(),
            target_hosts: "10.0.34.168".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Direct,
            ..Default::default()
        });

        let text = generate_singbox_config(&settings).unwrap();
        let val: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            val["inbounds"][0]["route_exclude_address"],
            json!([
                "10.0.34.168/32",
                "10.10.0.0/30",
                "164.215.57.47/32",
                "172.20.0.0/16",
                "192.168.0.0/16"
            ])
        );
    }

    #[test]
    fn explicit_route_exclude_addresses_reject_domains_and_reserved_cidrs() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;

        settings.route_exclude_addresses = "*.bki.ir".into();
        let err = generate_singbox_config(&settings).unwrap_err();
        assert!(err.contains("Domain names") && err.contains("Host & Port"));

        settings.route_exclude_addresses = "10.*.1.*".into();
        assert!(generate_singbox_config(&settings).is_err());

        settings.route_exclude_addresses = "172.16.0.0/12".into();
        let err = generate_singbox_config(&settings).unwrap_err();
        assert!(err.contains("172.19.0.0/30"));

        settings.route_exclude_addresses = "0.0.0.0/0".into();
        assert!(generate_singbox_config(&settings).is_err());
    }

    #[test]
    fn socks5_and_http_outbounds_include_auth_only_when_configured() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;

        // Without auth: credential keys must be omitted.
        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let out = &val["outbounds"][1];
        assert!(out.get("username").is_none());
        assert!(out.get("password").is_none());

        // SOCKS5 with username & password (preserve leading/trailing spaces in password).
        settings.proxy_username = "  alice  ".into();
        settings.proxy_password = " p@ss:1 ".into();
        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let out = &val["outbounds"][1];
        assert_eq!(out["type"], "socks");
        assert_eq!(out["username"], "alice");
        assert_eq!(out["password"], " p@ss:1 ");

        // HTTP with username & password.
        settings.proxy_protocol = ProxyProtocol::Http;
        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let out = &val["outbounds"][1];
        assert_eq!(out["type"], "http");
        assert!(out.get("tls").is_none());
        assert_eq!(out["username"], "alice");
        assert_eq!(out["password"], " p@ss:1 ");

        // HTTPS with username & password enables TLS and rejects UDP/443 QUIC when configured.
        settings.proxy_protocol = ProxyProtocol::Https;
        settings.routing_mode = RoutingMode::Blacklist;
        settings.block_quic_on_http = true;
        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let out = &val["outbounds"][1];
        assert_eq!(out["type"], "http");
        assert_eq!(out["tls"]["enabled"], true);
        assert_eq!(out["username"], "alice");
        assert_eq!(out["password"], " p@ss:1 ");
        assert!(
            val["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject")
        );
        settings.routing_mode = RoutingMode::Whitelist;

        // Username-only omits empty password.
        settings.proxy_password = String::new();
        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let out = &val["outbounds"][1];
        assert_eq!(out["username"], "alice");
        assert!(out.get("password").is_none());

        // Password without username must fail validation.
        settings.proxy_username = "   ".into();
        settings.proxy_password = "secret".into();
        let err = generate_singbox_config(&settings).unwrap_err();
        assert!(err.contains("username"));
    }

    #[test]
    fn live_api_config_emits_experimental_clash_api_only_when_provided() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;

        let without: Value =
            serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        assert!(without.get("experimental").is_none());

        let api = LiveApiConfig {
            addr: "127.0.0.1:19090".into(),
            secret: "deadbeef".into(),
        };
        let with_api: Value = serde_json::from_str(
            &generate_singbox_config_with_api(&settings, Some(&api)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            with_api["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:19090"
        );
        assert_eq!(with_api["experimental"]["clash_api"]["secret"], "deadbeef");
    }

    #[test]
    fn tun_stack_mtu_ipv6_dns_strategy_and_log_level_emit_and_validate() {
        use crate::models::{CoreLogLevel, DnsStrategy, TunStack};
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.tun_stack = TunStack::Gvisor;
        settings.tun_mtu = 1400;
        settings.enable_ipv6 = true;
        settings.dns_strategy = DnsStrategy::PreferIpv6;
        settings.log_level = CoreLogLevel::Debug;

        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        assert_eq!(val["log"]["level"], "debug");
        assert_eq!(val["dns"]["strategy"], "prefer_ipv6");
        assert_eq!(val["inbounds"][0]["stack"], "gvisor");
        assert_eq!(val["inbounds"][0]["mtu"], 1400);
        assert_eq!(
            val["inbounds"][0]["address"],
            json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        );

        settings.tun_mtu = 1000;
        let err = generate_singbox_config(&settings).unwrap_err();
        assert!(err.contains("MTU") && err.contains("1280"));
        settings.tun_mtu = 9001;
        assert!(generate_singbox_config(&settings).is_err());
    }

    #[test]
    fn rule_sets_compile_remote_local_dns_and_priority_order() {
        use crate::models::{preset_block_ads, preset_iran_geoip, preset_iran_geosite};
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        settings.dns_mode = DnsMode::Proxy;
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Override IR site".into(),
            applications: String::new(),
            target_hosts: "special.ir".into(),
            target_ports: String::new(),
            protocol: RuleProtocol::Any,
            action: RuleAction::Proxy,
            ..Default::default()
        });
        settings.rule_sets.push(preset_iran_geosite());
        settings.rule_sets.push(preset_iran_geoip());
        settings.rule_sets.push(preset_block_ads());
        settings.rule_sets.push(RuleSetConfig {
            enabled: true,
            tag: "custom-local".into(),
            name: "Local Source".into(),
            source_type: RuleSetSourceType::Local,
            path_or_url: "C:\\rules\\custom.json".into(),
            action: RuleAction::Proxy,
            use_proxy_for_download: false,
            apply_to_dns: true,
            update_interval: String::new(),
            ..Default::default()
        });
        settings.rule_sets.push(RuleSetConfig {
            enabled: false,
            tag: "disabled-rs".into(),
            name: String::new(),
            source_type: RuleSetSourceType::Local,
            path_or_url: "C:\\rules\\off.srs".into(),
            action: RuleAction::Direct,
            use_proxy_for_download: false,
            apply_to_dns: false,
            update_interval: String::new(),
            ..Default::default()
        });

        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let rs_defs = val["route"]["rule_set"].as_array().unwrap();
        assert_eq!(rs_defs.len(), 4);
        assert_eq!(rs_defs[0]["tag"], "geosite-ir");
        assert_eq!(rs_defs[0]["type"], "remote");
        assert_eq!(rs_defs[0]["format"], "binary");
        assert_eq!(rs_defs[0]["download_detour"], "proxy-out");
        assert_eq!(rs_defs[0]["update_interval"], "1d");
        assert_eq!(rs_defs[3]["tag"], "custom-local");
        assert_eq!(rs_defs[3]["type"], "local");
        assert_eq!(rs_defs[3]["format"], "source");

        let route_rules = val["route"]["rules"].as_array().unwrap();
        let override_idx = route_rules
            .iter()
            .position(|r| r.get("domain") == Some(&json!(["special.ir"])))
            .unwrap();
        let ir_idx = route_rules
            .iter()
            .position(|r| r.get("rule_set") == Some(&json!(["geosite-ir"])))
            .unwrap();
        let ads_idx = route_rules
            .iter()
            .position(|r| r.get("rule_set") == Some(&json!(["geosite-ads"])))
            .unwrap();
        assert!(override_idx < ir_idx, "explicit Host & Port rules must run before rule_set");
        assert_eq!(route_rules[ads_idx]["action"], "reject");

        let dns_rules = val["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| r["rule_set"] == json!(["geosite-ir"]) && r["server"] == "direct-dns"));
        assert!(!dns_rules.iter().any(|r| r["rule_set"] == json!(["geoip-ir"])));
        assert!(dns_rules.iter().any(|r| r["rule_set"] == json!(["geosite-ads"]) && r["action"] == "reject"));
        assert!(dns_rules.iter().any(|r| r["rule_set"] == json!(["custom-local"]) && r["server"] == "proxy-dns"));
    }

    #[test]
    fn rule_set_validation_rejects_bad_tags_urls_and_duplicates() {
        assert!(validate_rule_set(&RuleSetConfig {
            tag: "bad tag!".into(),
            path_or_url: "https://example.com/a.srs".into(),
            ..Default::default()
        })
        .is_err());

        assert!(validate_rule_set(&RuleSetConfig {
            tag: "remote-bad".into(),
            source_type: RuleSetSourceType::Remote,
            path_or_url: "C:\\local\\a.srs".into(),
            ..Default::default()
        })
        .is_err());

        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10810;
        let dup = RuleSetConfig {
            enabled: true,
            tag: "geosite-ir".into(),
            source_type: RuleSetSourceType::Local,
            path_or_url: "a.srs".into(),
            ..Default::default()
        };
        settings.rule_sets.push(dup.clone());
        settings.rule_sets.push(dup);
        let err = generate_singbox_config(&settings).unwrap_err();
        assert!(err.contains("Duplicate"));
    }

    #[test]
    fn multi_proxy_failover_and_per_rule_outbound_routing() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10808;
        settings.enable_proxy_failover = true;
        settings.failover_test_url = "https://cp.cloudflare.com/generate_204".into();
        settings.extra_proxies.push(ProxyEndpoint {
            enabled: true,
            id: "proxy-de".into(),
            name: "Germany".into(),
            host: "10.0.0.2".into(),
            port: 10809,
            protocol: ProxyProtocol::Http,
            username: "u".into(),
            password: "p".into(),
        });
        settings.traffic_rules.push(TrafficRule {
            enabled: true,
            name: "Use DE".into(),
            target_hosts: "example.org".into(),
            action: RuleAction::Proxy,
            outbound_id: "proxy-de".into(),
            ..Default::default()
        });

        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let outs = val["outbounds"].as_array().unwrap();
        assert!(outs.iter().any(|o| o["tag"] == "proxy-primary"));
        assert!(outs.iter().any(|o| o["tag"] == "proxy-de" && o["username"] == "u"));
        let group = outs.iter().find(|o| o["tag"] == "proxy-out").unwrap();
        assert_eq!(group["type"], "urltest");
        assert_eq!(group["outbounds"], json!(["proxy-primary", "proxy-de"]));
        assert_eq!(group["url"], "https://cp.cloudflare.com/generate_204");

        let route_rules = val["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| r["domain"] == json!(["example.org"]) && r["outbound"] == "proxy-de"));

        // Unknown outbound_id must fail validation.
        settings.traffic_rules[0].outbound_id = "missing-proxy".into();
        assert!(generate_singbox_config(&settings).unwrap_err().contains("missing-proxy"));

        // Per-process outbound_id in Whitelist mode routes each process to its chosen proxy.
        settings.traffic_rules.clear();
        settings.rules.push(ProcessRule {
            enabled: true,
            name: "firefox.exe".into(),
            path: None,
            match_by: MatchBy::Name,
            outbound_id: "proxy-de".into(),
        });
        settings.rules.push(ProcessRule {
            enabled: true,
            name: "chrome.exe".into(),
            path: None,
            match_by: MatchBy::Name,
            outbound_id: String::new(),
        });
        let val_proc: Value =
            serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let proc_rules = val_proc["route"]["rules"].as_array().unwrap();
        assert!(
            proc_rules
                .iter()
                .any(|r| r["process_name"] == json!(["firefox.exe"]) && r["outbound"] == "proxy-de")
        );
        assert!(
            proc_rules
                .iter()
                .any(|r| r["process_name"] == json!(["chrome.exe"]) && r["outbound"] == "proxy-out")
        );

        settings.rules[0].outbound_id = "bad-proc-proxy".into();
        assert!(
            generate_singbox_config(&settings)
                .unwrap_err()
                .contains("bad-proc-proxy")
        );
    }

    #[test]
    fn manual_selector_uses_active_proxy_id_and_rejects_missing_target() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10808;
        settings.enable_proxy_failover = false;
        settings.active_proxy_id = "proxy-us".into();
        settings.extra_proxies.push(ProxyEndpoint {
            enabled: true,
            id: "proxy-us".into(),
            name: "USA".into(),
            host: "10.0.0.5".into(),
            port: 10810,
            protocol: ProxyProtocol::Socks5,
            username: String::new(),
            password: String::new(),
        });

        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let outs = val["outbounds"].as_array().unwrap();
        assert!(outs.iter().any(|o| o["tag"] == "proxy-primary"));
        assert!(outs.iter().any(|o| o["tag"] == "proxy-us"));
        let sel = outs.iter().find(|o| o["tag"] == "proxy-out").unwrap();
        assert_eq!(sel["type"], "selector");
        assert_eq!(sel["default"], "proxy-us");
        assert_eq!(sel["outbounds"], json!(["proxy-primary", "proxy-us"]));

        settings.extra_proxies[0].enabled = false;
        assert!(
            generate_singbox_config(&settings)
                .unwrap_err()
                .contains("proxy-us")
        );
    }

    #[test]
    fn kill_switch_rejects_unmatched_whitelist_and_forces_quic_reject_on_blacklist() {
        let mut settings = AppSettings::default();
        settings.proxy_host = "127.0.0.1".into();
        settings.proxy_port = 10808;
        settings.routing_mode = RoutingMode::Whitelist;
        settings.enable_kill_switch = true;

        let val: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        let rules = val["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap(), &json!({ "action": "reject" }));

        settings.routing_mode = RoutingMode::Blacklist;
        settings.proxy_protocol = ProxyProtocol::Http;
        settings.block_quic_on_http = false;
        let val2: Value = serde_json::from_str(&generate_singbox_config(&settings).unwrap()).unwrap();
        assert_eq!(val2["route"]["final"], "proxy-out");
        assert!(
            val2["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject")
        );
    }
}
