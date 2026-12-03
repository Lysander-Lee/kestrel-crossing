use crate::devices::{load_devices, DeviceRecord};
use crate::secrets::{LocalSecretStore, SecretRef};
use crate::workspace::read_json_optional;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

fn resolve_active_device(ws: &Path, device_id: Option<&str>) -> Result<Option<DeviceRecord>, String> {
    let Some(id) = device_id.map(str::trim).filter(|s| !s.is_empty() && *s != "all") else {
        return Ok(None);
    };
    let devices = load_devices(ws);
    let dev = devices
        .into_iter()
        .find(|d| d.id == id)
        .ok_or_else(|| format!("未找到设备 {id}。"))?;
    if dev.status == "revoked" {
        return Err(format!("设备「{}」已吊销，无法导出订阅配置。", dev.name));
    }
    Ok(Some(dev))
}

pub(crate) fn resolve_client_secret_for_node(
    store: &LocalSecretStore,
    spec: &Value,
    node_id: &str,
    protocol: &str,
    device: Option<&DeviceRecord>,
) -> Result<String, String> {
    if let Some(dev) = device {
        match protocol {
            "vless-reality" => {
                let raw = store.get(&dev.vless_uuid_ref)?;
                return Ok(std::str::from_utf8(&raw)
                    .map_err(|_| "设备 UUID 编码非法".to_string())?
                    .trim()
                    .to_string());
            }
            "hysteria2" => {
                let raw = store.get(&dev.hy2_password_ref)?;
                return Ok(std::str::from_utf8(&raw)
                    .map_err(|_| "设备密码编码非法".to_string())?
                    .trim()
                    .to_string());
            }
            _ => {
                // WireGuard private key stays sealed on client device (ADR-006)
                return Ok("<CLIENT_PRIVATE_KEY_SEALED_IN_DEVICE>".to_string());
            }
        }
    }
    match protocol {
        "vless-reality" => {
            let ref_val = spec.get("client_key_ref").ok_or_else(|| format!("{node_id} 缺少 UUID 引用"))?;
            let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
            let secret = store.get(&secret_ref)?;
            Ok(std::str::from_utf8(&secret)
                .map_err(|_| "UUID 非法".to_string())?
                .trim()
                .to_string())
        }
        "hysteria2" => {
            let ref_val = spec.get("client_key_ref").ok_or_else(|| format!("{node_id} 缺少密码引用"))?;
            let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
            let secret = store.get(&secret_ref)?;
            Ok(std::str::from_utf8(&secret)
                .map_err(|_| "密码非法".to_string())?
                .trim()
                .to_string())
        }
        _ => {
            let ref_val = spec
                .get("client_key_ref")
                .or_else(|| spec.get("secret_ref"))
                .ok_or_else(|| format!("{node_id} 缺少 WireGuard 客户端私钥引用"))?;
            let secret_ref: SecretRef = serde_json::from_value(ref_val.clone()).map_err(|e| e.to_string())?;
            let secret = store.get(&secret_ref)?;
            Ok(STANDARD.encode(&*secret))
        }
    }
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

pub fn render_proxy_uris_for_device(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    device_id: Option<&str>,
) -> Result<Vec<NodeShareUri>, String> {
    let device = resolve_active_device(ws, device_id)?;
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
        if let Some(dev) = device.as_ref() {
            if !dev.node_ids.iter().any(|n| n == node_id) {
                continue;
            }
        }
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
                let uuid_str = resolve_client_secret_for_node(store, &spec, node_id, protocol, device.as_ref())?;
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
                    percent_encode(&uuid_str),
                    host,
                    percent_encode(sni),
                    percent_encode(pub_key),
                )
            }
            "hysteria2" => {
                let pw = resolve_client_secret_for_node(store, &spec, node_id, protocol, device.as_ref())?;
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(8443);
                let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("bing.com");
                let skip = spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true);
                format!(
                    "hysteria2://{}@{host}:{port}?sni={}&insecure={}#{name_enc}",
                    percent_encode(&pw),
                    percent_encode(sni),
                    if skip { "1" } else { "0" },
                )
            }
            _ => {
                let priv_b64 = resolve_client_secret_for_node(store, &spec, node_id, protocol, device.as_ref())?;
                let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
                let server_pub = spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
                let raw_peer_ip = device
                    .as_ref()
                    .and_then(|d| d.wg_ips.get(node_id).map(String::as_str))
                    .or_else(|| spec.get("peer_address").and_then(|v| v.as_str()))
                    .unwrap_or("10.0.0.2/32");
                let peer_ip = raw_peer_ip.split('/').next().unwrap_or("10.0.0.2");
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

pub fn render_proxy_uris(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
) -> Result<Vec<NodeShareUri>, String> {
    render_proxy_uris_for_device(ws, store, group_filter, None)
}

pub fn render_base64_subscription_for_device(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    device_id: Option<&str>,
) -> Result<(String, Vec<NodeShareUri>), String> {
    let uris = render_proxy_uris_for_device(ws, store, group_filter, device_id)?;
    let joined = uris.iter().map(|u| u.uri.as_str()).collect::<Vec<_>>().join("\n");
    Ok((STANDARD.encode(joined.as_bytes()), uris))
}

pub fn render_base64_subscription(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
) -> Result<(String, Vec<NodeShareUri>), String> {
    render_base64_subscription_for_device(ws, store, group_filter, None)
}

pub fn render_clash_profile_for_device(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    strategy: Option<&str>,
    device_id: Option<&str>,
) -> Result<String, String> {
    crate::routing::render_clash_yaml(ws, store, group_filter, strategy, device_id, None)
}

pub fn render_clash_profile(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    strategy: Option<&str>,
) -> Result<String, String> {
    render_clash_profile_for_device(ws, store, group_filter, strategy, None)
}
