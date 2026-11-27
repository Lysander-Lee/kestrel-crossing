use crate::secrets::{LocalSecretStore, SecretRef};
use crate::workspace::read_json_optional;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;
use std::path::Path;

fn yaml_quote(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

fn percent_encode(input: &str) -> String {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn format_host(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeShareUri {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub uri: String,
}

pub fn render_proxy_uris(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
) -> Result<Vec<NodeShareUri>, String> {
    let nodes_dir = ws.join("nodes");
    if !nodes_dir.is_dir() {
        return Err("当前工作区尚无可用节点。".to_string());
    }
    let mut dirs: Vec<_> = std::fs::read_dir(&nodes_dir)
        .map_err(|e| format!("读取节点目录失败: {e}"))?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    let scope = group_filter.map(str::trim).filter(|s| !s.is_empty() && *s != "all");
    let mut uris = Vec::new();

    for entry in dirs {
        let Some(spec) = read_json_optional(&entry.path().join("spec.json")) else {
            continue;
        };
        let Some(node_id) = spec.get("node_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let node_group = spec.get("group").and_then(|v| v.as_str()).unwrap_or("未分组");
        if let Some(target_group) = scope {
            if node_group != target_group {
                continue;
            }
        }
        let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
        let endpoint = spec.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
        let host = format_host(endpoint);
        let name_enc = percent_encode(node_id);

        let uri = match protocol {
            "vless-reality" => {
                let ref_val = spec.get("client_key_ref").ok_or_else(|| format!("{node_id} 缺少 UUID 引用"))?;
                let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
                let secret = store.get(&secret_ref)?;
                let uuid_str = std::str::from_utf8(&secret).map_err(|_| "UUID 非法".to_string())?.trim();
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
                let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("www.apple.com");
                let pub_key = spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("");
                let short_id = spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or("");
                let flow = spec.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision");
                let flow_param = if flow.trim().is_empty() {
                    String::new()
                } else {
                    format!("&flow={}", percent_encode(flow.trim()))
                };
                let sid_param = if short_id.trim().is_empty() {
                    String::new()
                } else {
                    format!("&sid={}", percent_encode(short_id.trim()))
                };
                format!(
                    "vless://{}@{}:{port}?encryption=none{flow_param}&security=reality&sni={}&fp=chrome&pbk={}{sid_param}&type=tcp#{name_enc}",
                    percent_encode(uuid_str),
                    host,
                    percent_encode(sni),
                    percent_encode(pub_key),
                )
            }
            "hysteria2" => {
                let ref_val = spec.get("client_key_ref").ok_or_else(|| format!("{node_id} 缺少密码引用"))?;
                let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
                let secret = store.get(&secret_ref)?;
                let pw = std::str::from_utf8(&secret).map_err(|_| "密码非法".to_string())?.trim();
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(8443);
                let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("bing.com");
                let skip = spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true);
                format!(
                    "hysteria2://{}@{host}:{port}?sni={}&insecure={}#{name_enc}",
                    percent_encode(pw),
                    percent_encode(sni),
                    if skip { "1" } else { "0" },
                )
            }
            _ => {
                let ref_val = spec.get("secret_ref").ok_or_else(|| format!("{node_id} 缺少客户端私钥引用"))?;
                let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
                let secret = store.get(&secret_ref)?;
                let priv_b64 = STANDARD.encode(&*secret);
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
                let server_pub = spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
                let peer_ip = spec
                    .get("peer_address")
                    .and_then(|v| v.as_str())
                    .unwrap_or("10.0.0.2/32")
                    .split('/')
                    .next()
                    .unwrap_or("10.0.0.2");
                format!(
                    "wg://{host}:{port}?publicKey={}&privateKey={}&ip={}&dns=1.1.1.1&mtu=1420#{name_enc}",
                    percent_encode(server_pub),
                    percent_encode(&priv_b64),
                    percent_encode(peer_ip),
                )
            }
        };

        uris.push(NodeShareUri {
            id: node_id.to_string(),
            name: node_id.to_string(),
            protocol: protocol.to_string(),
            uri,
        });
    }

    if uris.is_empty() {
        return Err("没有可导出的节点配置。".to_string());
    }
    Ok(uris)
}

pub fn render_base64_subscription(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
) -> Result<(String, Vec<NodeShareUri>), String> {
    let uris = render_proxy_uris(ws, store, group_filter)?;
    let joined = uris.iter().map(|u| u.uri.as_str()).collect::<Vec<_>>().join("\n");
    Ok((STANDARD.encode(joined.as_bytes()), uris))
}

pub fn render_clash_profile(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    strategy: Option<&str>,
) -> Result<String, String> {
    let nodes_dir = ws.join("nodes");
    if !nodes_dir.is_dir() {
        return Err("当前工作区尚无可用节点。".to_string());
    }
    let mut dirs: Vec<_> = std::fs::read_dir(&nodes_dir)
        .map_err(|e| format!("读取节点目录失败: {e}"))?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    let scope = group_filter.map(str::trim).filter(|s| !s.is_empty() && *s != "all");
    let group_type = match strategy.unwrap_or("url-test") {
        "select" => "select",
        "fallback" => "fallback",
        _ => "url-test",
    };

    let mut proxy_blocks = Vec::new();
    let mut proxy_names = Vec::new();

    for entry in dirs {
        let Some(spec) = read_json_optional(&entry.path().join("spec.json")) else {
            continue;
        };
        let Some(node_id) = spec.get("node_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let node_group = spec.get("group").and_then(|v| v.as_str()).unwrap_or("未分组");
        if let Some(target_group) = scope {
            if node_group != target_group {
                continue;
            }
        }
        let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
        let endpoint = spec.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
        let quoted = yaml_quote(node_id);

        let block = match protocol {
            "vless-reality" => {
                let ref_val = spec.get("client_key_ref").ok_or_else(|| format!("{node_id} 缺少 UUID 引用"))?;
                let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
                let secret = store.get(&secret_ref)?;
                let uuid_str = std::str::from_utf8(&secret).map_err(|_| "UUID 非法".to_string())?.trim();
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
                let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("www.apple.com");
                let pub_key = spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("");
                let short_id = spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or("");
                let flow = spec.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision");
                format!(
                    "  - name: \"{quoted}\"\n    type: vless\n    server: {endpoint}\n    port: {port}\n    uuid: \"{uuid_str}\"\n    network: tcp\n    tls: true\n    udp: true\n    flow: {flow}\n    servername: {sni}\n    client-fingerprint: chrome\n    reality-opts:\n      public-key: \"{pub_key}\"\n      short-id: \"{short_id}\""
                )
            }
            "hysteria2" => {
                let ref_val = spec.get("client_key_ref").ok_or_else(|| format!("{node_id} 缺少密码引用"))?;
                let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
                let secret = store.get(&secret_ref)?;
                let pw = std::str::from_utf8(&secret).map_err(|_| "密码非法".to_string())?.trim();
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(8443);
                let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("bing.com");
                let skip = spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true);
                format!(
                    "  - name: \"{quoted}\"\n    type: hysteria2\n    server: {endpoint}\n    port: {port}\n    password: \"{}\"\n    sni: {sni}\n    skip-cert-verify: {skip}",
                    yaml_quote(pw)
                )
            }
            _ => {
                let ref_val = spec.get("secret_ref").ok_or_else(|| format!("{node_id} 缺少客户端私钥引用"))?;
                let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
                let secret = store.get(&secret_ref)?;
                let priv_b64 = STANDARD.encode(&*secret);
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
                let server_pub = spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
                let peer_ip = spec
                    .get("peer_address")
                    .and_then(|v| v.as_str())
                    .unwrap_or("10.0.0.2/32")
                    .split('/')
                    .next()
                    .unwrap_or("10.0.0.2");
                format!(
                    "  - name: \"{quoted}\"\n    type: wireguard\n    server: {endpoint}\n    port: {port}\n    ip: {peer_ip}\n    public-key: \"{server_pub}\"\n    private-key: \"{priv_b64}\"\n    mtu: 1420\n    udp: true\n    remote-dns-resolve: true\n    dns:\n      - 1.1.1.1\n      - 8.8.8.8"
                )
            }
        };
        proxy_blocks.push(block);
        proxy_names.push(format!("      - \"{quoted}\""));
    }

    if proxy_blocks.is_empty() {
        return Err("没有可导出的节点配置。".to_string());
    }

    let names_block = proxy_names.join("\n");
    let auto_block = if group_type == "select" {
        String::new()
    } else {
        format!(
            "  - name: \"自动测速\"\n    type: {group_type}\n    url: https://www.google.com/generate_204\n    interval: 300\n    tolerance: 50\n    proxies:\n{names_block}\n"
        )
    };
    let auto_ref = if group_type == "select" { "" } else { "      - \"自动测速\"\n" };
    Ok(format!(
        "mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: false\nproxies:\n{}\nproxy-groups:\n  - name: \"Personal VPN\"\n    type: select\n    proxies:\n{}{}\n{}rules:\n  - MATCH,Personal VPN\n",
        proxy_blocks.join("\n"),
        auto_ref,
        names_block,
        auto_block
    ))
}
