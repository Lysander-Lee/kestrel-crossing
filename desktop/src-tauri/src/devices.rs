use crate::secrets::{LocalSecretStore, SecretRef};
use crate::workspace::{atomic_write_json, canonical_json, read_json_optional, sha256_hex};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const DEVICES_FILE: &str = "devices.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub node_ids: Vec<String>,
    pub status: String, // "active" | "revoked"
    pub created_at: u64,
    pub updated_at: u64,
    pub key_version: u64,
    pub vless_uuid_ref: SecretRef,
    pub hy2_password_ref: SecretRef,
    pub wg_public_key: String,
    pub wg_custody: String, // "client" | "ephemeral-exported"
    pub wg_ips: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateDevicePayload {
    pub name: String,
    pub platform: Option<String>,
    pub node_ids: Vec<String>,
    pub wg_public_key: Option<String>,
    pub generate_ephemeral_wg: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDevicePayload {
    pub name: Option<String>,
    pub platform: Option<String>,
    pub node_ids: Option<Vec<String>>,
    pub wg_public_key: Option<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn validate_wg_key_b64(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let decoded = STANDARD
        .decode(trimmed)
        .map_err(|_| "WireGuard 公钥必须是合法的标准 Base64 编码。".to_string())?;
    if decoded.len() != 32 || !decoded.iter().any(|&b| b != 0) || STANDARD.encode(&decoded) != trimmed {
        return Err("WireGuard 公钥必须是 32 字节非零 Curve25519 公钥。".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn generate_ephemeral_wg_keypair() -> (Zeroizing<String>, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let priv_b64 = Zeroizing::new(STANDARD.encode(secret.to_bytes()));
    let pub_b64 = STANDARD.encode(public.as_bytes());
    (priv_b64, pub_b64)
}

pub fn load_devices(ws: &Path) -> Vec<DeviceRecord> {
    read_json_optional(&ws.join(DEVICES_FILE))
        .and_then(|v| serde_json::from_value::<Vec<DeviceRecord>>(v).ok())
        .unwrap_or_default()
}

fn save_devices(ws: &Path, devices: &[DeviceRecord]) -> Result<(), String> {
    let val = serde_json::to_value(devices).map_err(|e| format!("serialize devices failed: {e}"))?;
    atomic_write_json(&ws.join(DEVICES_FILE), &val)
}

pub fn collect_remote_used_wg_ips(ws: &Path, node_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let node_dir = ws.join("nodes").join(node_id);
    if let Some(spec) = read_json_optional(&node_dir.join("spec.json")) {
        if let Some(pa) = spec.get("peer_address").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            out.push(pa.to_string());
        }
        if let Some(arr) = spec.get("used_wg_ips").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str().filter(|s| !s.is_empty()) {
                    out.push(s.to_string());
                }
            }
        }
    }
    if let Some(obs) = read_json_optional(&node_dir.join("observation.json")) {
        let guest = obs.get("guest").unwrap_or(&Value::Null);
        if let Some(wg_peers) = guest.get("wg0_peers").and_then(|v| v.as_array()) {
            for row in wg_peers {
                if let Some(ip) = row.as_array().and_then(|a| a.get(1)).and_then(|v| v.as_str()) {
                    out.push(ip.to_string());
                }
            }
        }
        if let Some(owner) = guest.get("owner") {
            if let Some(peers) = owner.get("config").and_then(|c| c.get("peers")).and_then(|v| v.as_array()) {
                for p in peers {
                    if let Some(ip) = p.get("allowed_ips").and_then(|v| v.as_str()) {
                        out.push(ip.to_string());
                    }
                }
            }
            if let Some(ctrls) = owner.get("controllers").and_then(|v| v.as_object()) {
                for meta in ctrls.values() {
                    if let Some(creds) = meta.get("credentials").and_then(|v| v.as_array()) {
                        for c in creds {
                            if let Some(ip) = c.get("allowed_ips").and_then(|v| v.as_str()) {
                                out.push(ip.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn allocate_wg_ip_for_subnet(server_addr: &str, used_cidrs: &[String]) -> String {
    let server_ip_str = server_addr.split('/').next().unwrap_or("10.203.219.1");
    let parsed_server = server_ip_str.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::new(10, 203, 219, 1));
    let octets = parsed_server.octets();
    let prefix = format!("{}.{}.{}", octets[0], octets[1], octets[2]);

    let mut used: BTreeSet<u8> = BTreeSet::new();
    used.insert(0);
    used.insert(255);
    used.insert(octets[3]);

    for cidr in used_cidrs {
        if let Some(ip) = cidr.split('/').next().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
            let o = ip.octets();
            if o[0] == octets[0] && o[1] == octets[1] && o[2] == octets[2] {
                used.insert(o[3]);
            }
        }
    }

    for host in 10u8..=250u8 {
        if !used.contains(&host) {
            return format!("{prefix}.{host}/32");
        }
    }
    for host in 2u8..=9u8 {
        if !used.contains(&host) {
            return format!("{prefix}.{host}/32");
        }
    }
    format!("{prefix}.251/32")
}

fn allocate_wg_ip_for_node(ws: &Path, node_id: &str, existing_devices: &[DeviceRecord], exclude_device_id: Option<&str>) -> String {
    let spec = read_json_optional(&ws.join("nodes").join(node_id).join("spec.json"));
    let server_addr = spec
        .as_ref()
        .and_then(|s| s.get("server_address"))
        .and_then(|v| v.as_str())
        .unwrap_or("10.203.219.1/24");

    let mut used_cidrs = collect_remote_used_wg_ips(ws, node_id);
    for dev in existing_devices {
        if exclude_device_id == Some(dev.id.as_str()) || dev.status == "revoked" {
            continue;
        }
        if let Some(assigned) = dev.wg_ips.get(node_id) {
            used_cidrs.push(assigned.clone());
        }
    }
    allocate_wg_ip_for_subnet(server_addr, &used_cidrs)
}

pub fn compute_node_devices_digest(devices: &[DeviceRecord], node_id: &str) -> (String, usize) {
    let mut active: Vec<Value> = devices
        .iter()
        .filter(|d| d.status != "revoked" && d.node_ids.iter().any(|nid| nid == node_id))
        .map(|d| {
            json!({
                "id": d.id,
                "key_version": d.key_version,
                "wg_public_key": d.wg_public_key,
                "wg_ip": d.wg_ips.get(node_id).cloned().unwrap_or_default(),
            })
        })
        .collect();
    active.sort_by(|a, b| {
        a["id"]
            .as_str()
            .unwrap_or("")
            .cmp(b["id"].as_str().unwrap_or(""))
    });
    let count = active.len();
    if count == 0 {
        return (String::new(), 0);
    }
    let digest = sha256_hex(canonical_json(&Value::Array(active)).as_bytes());
    (digest, count)
}

pub fn sync_affected_nodes(ws: &Path, devices: &[DeviceRecord], affected_node_ids: &BTreeSet<String>) -> Result<(), String> {
    for node_id in affected_node_ids {
        let spec_path = ws.join("nodes").join(node_id).join("spec.json");
        let Some(mut spec) = read_json_optional(&spec_path) else {
            continue;
        };
        let (next_digest, count) = compute_node_devices_digest(devices, node_id);
        let prev_digest = spec
            .get("devices_digest")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if prev_digest == next_digest {
            continue;
        }
        if let Some(obj) = spec.as_object_mut() {
            obj.insert("devices_digest".to_string(), json!(next_digest));
            obj.insert("active_device_count".to_string(), json!(count));
            let current_rev = obj.get("revision").and_then(|v| v.as_str()).unwrap_or("");
            let next_num = current_rev
                .rsplit("-v")
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .map(|n| n + 1)
                .unwrap_or(2);
            obj.insert("revision".to_string(), json!(format!("{node_id}-v{next_num}")));
        }
        atomic_write_json(&spec_path, &spec)?;
    }
    Ok(())
}

pub fn create_device(
    ws: &Path,
    store: &LocalSecretStore,
    payload: &CreateDevicePayload,
) -> Result<(DeviceRecord, Option<Zeroizing<String>>), String> {
    let name = payload.name.trim();
    if name.is_empty() {
        return Err("请填写设备名称。".to_string());
    }
    let platform = match payload
        .platform
        .as_deref()
        .map(str::trim)
        .unwrap_or("mobile")
    {
        "desktop" => "desktop",
        "laptop" => "laptop",
        _ => "mobile",
    };

    let mut clean_nodes: Vec<String> = Vec::new();
    for nid in &payload.node_ids {
        let trimmed = nid.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !ws.join("nodes").join(trimmed).join("spec.json").is_file() {
            return Err(format!("所选绑定节点不存在：{trimmed}"));
        }
        if !clean_nodes.iter().any(|x| x == trimmed) {
            clean_nodes.push(trimmed.to_string());
        }
    }
    if clean_nodes.is_empty() {
        return Err("请至少勾选一个绑定节点。".to_string());
    }

    let mut devices = load_devices(ws);
    let dev_id = format!("dev-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let now = unix_now();

    let vless_uuid = Uuid::new_v4().to_string();
    let hy2_pw = Uuid::new_v4().simple().to_string();
    let vless_uuid_ref = SecretRef {
        logical_key_id: format!("{dev_id}-vless-uuid"),
        version: 1,
        kind: "device-vless-uuid".to_string(),
        fingerprint: None,
        custody: "local".to_string(),
    };
    let hy2_password_ref = SecretRef {
        logical_key_id: format!("{dev_id}-hy2-password"),
        version: 1,
        kind: "device-hy2-password".to_string(),
        fingerprint: None,
        custody: "local".to_string(),
    };
    store.put_active(&vless_uuid_ref, vless_uuid.as_bytes())?;
    store.put_active(&hy2_password_ref, hy2_pw.as_bytes())?;

    let (wg_public_key, wg_custody, ephemeral_wg_priv) =
        if let Some(raw_pk) = payload.wg_public_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            (validate_wg_key_b64(raw_pk)?, "client".to_string(), None)
        } else if payload.generate_ephemeral_wg.unwrap_or(false) {
            let (priv_b64, pub_b64) = generate_ephemeral_wg_keypair();
            (pub_b64, "ephemeral-exported".to_string(), Some(priv_b64))
        } else {
            let (priv_b64, pub_b64) = generate_ephemeral_wg_keypair();
            (pub_b64, "ephemeral-exported".to_string(), Some(priv_b64))
        };

    let mut wg_ips = BTreeMap::new();
    for nid in &clean_nodes {
        let ip = allocate_wg_ip_for_node(ws, nid, &devices, None);
        wg_ips.insert(nid.clone(), ip);
    }

    let record = DeviceRecord {
        id: dev_id,
        name: name.to_string(),
        platform: platform.to_string(),
        node_ids: clean_nodes.clone(),
        status: "active".to_string(),
        created_at: now,
        updated_at: now,
        key_version: 1,
        vless_uuid_ref,
        hy2_password_ref,
        wg_public_key,
        wg_custody,
        wg_ips,
    };

    devices.push(record.clone());
    save_devices(ws, &devices)?;
    let affected: BTreeSet<String> = clean_nodes.into_iter().collect();
    sync_affected_nodes(ws, &devices, &affected)?;
    Ok((record, ephemeral_wg_priv))
}

pub fn update_device(
    ws: &Path,
    device_id: &str,
    payload: &UpdateDevicePayload,
) -> Result<DeviceRecord, String> {
    let mut devices = load_devices(ws);
    let idx = devices
        .iter()
        .position(|d| d.id == device_id)
        .ok_or_else(|| format!("未找到设备 {device_id}。"))?;
    if devices[idx].status == "revoked" {
        return Err("已吊销的设备不支持修改。".to_string());
    }

    let mut affected: BTreeSet<String> = devices[idx].node_ids.iter().cloned().collect();

    if let Some(n) = payload.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        devices[idx].name = n.to_string();
    }
    if let Some(p) = payload.platform.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if matches!(p, "desktop" | "laptop" | "mobile") {
            devices[idx].platform = p.to_string();
        }
    }
    if let Some(raw_pk) = payload.wg_public_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let valid = validate_wg_key_b64(raw_pk)?;
        if valid != devices[idx].wg_public_key {
            devices[idx].wg_public_key = valid;
            devices[idx].wg_custody = "client".to_string();
            devices[idx].key_version += 1;
        }
    }
    if let Some(next_nodes) = &payload.node_ids {
        let mut clean = Vec::new();
        for nid in next_nodes {
            let trimmed = nid.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !ws.join("nodes").join(trimmed).join("spec.json").is_file() {
                return Err(format!("所选绑定节点不存在：{trimmed}"));
            }
            if !clean.iter().any(|x| x == trimmed) {
                clean.push(trimmed.to_string());
            }
        }
        if clean.is_empty() {
            return Err("设备至少需要绑定一个节点。".to_string());
        }
        for nid in &clean {
            affected.insert(nid.clone());
            if !devices[idx].wg_ips.contains_key(nid) {
                let ip = allocate_wg_ip_for_node(ws, nid, &devices, Some(device_id));
                devices[idx].wg_ips.insert(nid.clone(), ip);
            }
        }
        devices[idx].wg_ips.retain(|k, _| clean.iter().any(|n| n == k));
        devices[idx].node_ids = clean;
    }

    devices[idx].updated_at = unix_now();
    let updated = devices[idx].clone();
    save_devices(ws, &devices)?;
    sync_affected_nodes(ws, &devices, &affected)?;
    Ok(updated)
}

pub fn rotate_device_credentials(
    ws: &Path,
    store: &LocalSecretStore,
    device_id: &str,
    new_wg_pubkey: Option<&str>,
) -> Result<(DeviceRecord, Option<Zeroizing<String>>), String> {
    let mut devices = load_devices(ws);
    let idx = devices
        .iter()
        .position(|d| d.id == device_id)
        .ok_or_else(|| format!("未找到设备 {device_id}。"))?;
    if devices[idx].status == "revoked" {
        return Err("已吊销的设备无法轮换密钥。".to_string());
    }

    let next_ver = devices[idx].key_version + 1;
    let _ = store.revoke(&devices[idx].vless_uuid_ref);
    let _ = store.revoke(&devices[idx].hy2_password_ref);

    let new_uuid = Uuid::new_v4().to_string();
    let new_pw = Uuid::new_v4().simple().to_string();
    let new_vless_ref = SecretRef {
        logical_key_id: format!("{device_id}-vless-uuid"),
        version: next_ver,
        kind: "device-vless-uuid".to_string(),
        fingerprint: None,
        custody: "local".to_string(),
    };
    let new_hy2_ref = SecretRef {
        logical_key_id: format!("{device_id}-hy2-password"),
        version: next_ver,
        kind: "device-hy2-password".to_string(),
        fingerprint: None,
        custody: "local".to_string(),
    };
    store.put_active(&new_vless_ref, new_uuid.as_bytes())?;
    store.put_active(&new_hy2_ref, new_pw.as_bytes())?;

    let mut ephemeral_wg_priv = None;
    if let Some(raw_pk) = new_wg_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        devices[idx].wg_public_key = validate_wg_key_b64(raw_pk)?;
        devices[idx].wg_custody = "client".to_string();
    } else {
        let (priv_b64, pub_b64) = generate_ephemeral_wg_keypair();
        devices[idx].wg_public_key = pub_b64;
        devices[idx].wg_custody = "ephemeral-exported".to_string();
        ephemeral_wg_priv = Some(priv_b64);
    }

    devices[idx].vless_uuid_ref = new_vless_ref;
    devices[idx].hy2_password_ref = new_hy2_ref;
    devices[idx].key_version = next_ver;
    devices[idx].updated_at = unix_now();

    let affected: BTreeSet<String> = devices[idx].node_ids.iter().cloned().collect();
    let rotated = devices[idx].clone();
    save_devices(ws, &devices)?;
    sync_affected_nodes(ws, &devices, &affected)?;
    Ok((rotated, ephemeral_wg_priv))
}

pub fn revoke_device(
    ws: &Path,
    store: &LocalSecretStore,
    device_id: &str,
) -> Result<DeviceRecord, String> {
    let mut devices = load_devices(ws);
    let idx = devices
        .iter()
        .position(|d| d.id == device_id)
        .ok_or_else(|| format!("未找到设备 {device_id}。"))?;
    if devices[idx].status == "revoked" {
        return Ok(devices[idx].clone());
    }

    let _ = store.revoke(&devices[idx].vless_uuid_ref);
    let _ = store.revoke(&devices[idx].hy2_password_ref);
    devices[idx].status = "revoked".to_string();
    devices[idx].updated_at = unix_now();

    let affected: BTreeSet<String> = devices[idx].node_ids.iter().cloned().collect();
    let revoked = devices[idx].clone();
    save_devices(ws, &devices)?;
    sync_affected_nodes(ws, &devices, &affected)?;
    Ok(revoked)
}

pub fn remove_node_from_devices(ws: &Path, node_id: &str) {
    let mut devices = load_devices(ws);
    let mut changed = false;
    for d in &mut devices {
        let before = d.node_ids.len();
        d.node_ids.retain(|n| n != node_id);
        if d.wg_ips.remove(node_id).is_some() || d.node_ids.len() != before {
            changed = true;
        }
    }
    if changed {
        let _ = save_devices(ws, &devices);
    }
}

pub struct NodeRemoteCredentials {
    pub singbox_users: Vec<Value>,
    pub wg_peers: Vec<Value>,
    pub devices_digest: String,
    pub controller_users: Vec<Value>,
    pub controller_peers: Vec<Value>,
}

/// Resolves active per-device credentials for remote convergence on a specific node.
/// Returns empty vectors when no active devices are bound so agents fall back to backward-compatible defaults.
pub fn resolve_node_remote_credentials(
    ws: &Path,
    store: &LocalSecretStore,
    node_id: &str,
    protocol: &str,
) -> Result<NodeRemoteCredentials, String> {
    let devices = load_devices(ws);
    let (digest, _) = compute_node_devices_digest(&devices, node_id);
    let mut bound: Vec<&DeviceRecord> = devices
        .iter()
        .filter(|d| d.status != "revoked" && d.node_ids.iter().any(|n| n == node_id))
        .collect();
    bound.sort_by(|a, b| a.id.cmp(&b.id));

    let mut singbox_users = Vec::new();
    let mut wg_peers = Vec::new();

    for dev in bound {
        match protocol {
            "vless-reality" => {
                let raw = store.get(&dev.vless_uuid_ref)?;
                let uuid_str = std::str::from_utf8(&raw)
                    .map_err(|_| format!("设备 {} 的 VLESS UUID 编码异常", dev.name))?
                    .trim()
                    .to_string();
                singbox_users.push(json!({
                    "name": dev.id,
                    "uuid": uuid_str,
                }));
            }
            "hysteria2" => {
                let raw = store.get(&dev.hy2_password_ref)?;
                let pw = std::str::from_utf8(&raw)
                    .map_err(|_| format!("设备 {} 的 Hysteria2 密码编码异常", dev.name))?
                    .trim()
                    .to_string();
                singbox_users.push(json!({
                    "name": dev.id,
                    "password": pw,
                }));
            }
            _ => {
                if let Some(ip) = dev.wg_ips.get(node_id) {
                    wg_peers.push(json!({
                        "public_key": dev.wg_public_key,
                        "allowed_ips": ip,
                    }));
                }
            }
        }
    }

    Ok(NodeRemoteCredentials {
        singbox_users,
        wg_peers,
        devices_digest: digest,
        controller_users: Vec::new(),
        controller_peers: Vec::new(),
    })
}

/// Resolves controller-partitioned credentials (this controller's own desktop credential + active bound devices)
/// so each controller maintains an isolated partition on the VPS without overwriting other controllers.
pub fn resolve_controller_remote_credentials(
    ws: &Path,
    store: &LocalSecretStore,
    node_id: &str,
    spec: &Value,
    controller_id: &str,
    controller_label: &str,
) -> Result<NodeRemoteCredentials, String> {
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let mut base = resolve_node_remote_credentials(ws, store, node_id, protocol)?;
    let ctrl_cred_id = format!("ctrl-{controller_id}");
    let ctrl_cred_name = format!("{controller_label} (本机)");

    let devices = load_devices(ws);
    let mut bound: Vec<&DeviceRecord> = devices
        .iter()
        .filter(|d| d.status != "revoked" && d.node_ids.iter().any(|n| n == node_id))
        .collect();
    bound.sort_by(|a, b| a.id.cmp(&b.id));

    let mut controller_users = Vec::new();
    let mut controller_peers = Vec::new();

    match protocol {
        "vless-reality" => {
            let cref: SecretRef = serde_json::from_value(
                spec.get("client_key_ref")
                    .cloned()
                    .ok_or_else(|| format!("节点 {node_id} 缺少本地客户端 UUID 引用。"))?,
            )
            .map_err(|_| "节点客户端 UUID 引用无效。".to_string())?;
            let raw = store.get(&cref)?;
            let uuid_str = std::str::from_utf8(&raw)
                .map_err(|_| "本机 VLESS UUID 编码异常。".to_string())?
                .trim()
                .to_string();
            controller_users.push(json!({
                "id": ctrl_cred_id,
                "name": ctrl_cred_name,
                "kind": "controller",
                "uuid": uuid_str,
            }));
            for dev in bound {
                let d_raw = store.get(&dev.vless_uuid_ref)?;
                let d_uuid = std::str::from_utf8(&d_raw)
                    .map_err(|_| format!("设备 {} 的 VLESS UUID 编码异常", dev.name))?
                    .trim()
                    .to_string();
                controller_users.push(json!({
                    "id": dev.id,
                    "name": dev.name,
                    "kind": "device",
                    "uuid": d_uuid,
                }));
            }
        }
        "hysteria2" => {
            let cref: SecretRef = serde_json::from_value(
                spec.get("client_key_ref")
                    .cloned()
                    .ok_or_else(|| format!("节点 {node_id} 缺少本地客户端密码引用。"))?,
            )
            .map_err(|_| "节点客户端密码引用无效。".to_string())?;
            let raw = store.get(&cref)?;
            let pw = std::str::from_utf8(&raw)
                .map_err(|_| "本机 Hysteria2 密码编码异常。".to_string())?
                .trim()
                .to_string();
            controller_users.push(json!({
                "id": ctrl_cred_id,
                "name": ctrl_cred_name,
                "kind": "controller",
                "password": pw,
            }));
            for dev in bound {
                let d_raw = store.get(&dev.hy2_password_ref)?;
                let d_pw = std::str::from_utf8(&d_raw)
                    .map_err(|_| format!("设备 {} 的 Hysteria2 密码编码异常", dev.name))?
                    .trim()
                    .to_string();
                controller_users.push(json!({
                    "id": dev.id,
                    "name": dev.name,
                    "kind": "device",
                    "password": d_pw,
                }));
            }
        }
        _ => {
            let peer_pk = spec
                .get("peer_public_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("节点 {node_id} 缺少本机 WireGuard 公钥。"))?;
            let peer_ip = spec
                .get("peer_address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("节点 {node_id} 缺少本机 WireGuard 隧道地址。"))?;
            controller_peers.push(json!({
                "id": ctrl_cred_id,
                "name": ctrl_cred_name,
                "kind": "controller",
                "public_key": peer_pk,
                "allowed_ips": peer_ip,
            }));
            for dev in bound {
                if let Some(ip) = dev.wg_ips.get(node_id) {
                    controller_peers.push(json!({
                        "id": dev.id,
                        "name": dev.name,
                        "kind": "device",
                        "public_key": dev.wg_public_key,
                        "allowed_ips": ip,
                    }));
                }
            }
        }
    }

    base.controller_users = controller_users;
    base.controller_peers = controller_peers;
    Ok(base)
}

pub fn load_devices_view(ws: &Path) -> Vec<Value> {
    let devices = load_devices(ws);
    if devices.is_empty() {
        return Vec::new();
    }
    let now = unix_now();

    let local_cid = crate::backup::load_authority(ws).map(|a| a.device_id);
    // Preload node specs & observations to compute real convergence status & WG handshake times.
    let mut node_needs_converge: BTreeMap<String, bool> = BTreeMap::new();
    let mut wg_handshakes: BTreeMap<String, u64> = BTreeMap::new();
    let nodes_dir = ws.join("nodes");
    if let Ok(entries) = std::fs::read_dir(&nodes_dir) {
        for entry in entries.filter_map(Result::ok) {
            if !entry.path().is_dir() {
                continue;
            }
            let nid = entry.file_name().to_string_lossy().to_string();
            let spec = read_json_optional(&entry.path().join("spec.json"));
            let obs = read_json_optional(&entry.path().join("observation.json"));
            let desired_digest = spec
                .as_ref()
                .and_then(|s| s.get("devices_digest"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let obs_owner = obs
                .as_ref()
                .and_then(|o| o.get("guest"))
                .and_then(|g| g.get("owner"));
            let obs_schema = obs_owner
                .and_then(|ow| ow.get("schema"))
                .and_then(|v| v.as_u64())
                .unwrap_or(1);
            let obs_cfg = obs_owner.and_then(|ow| ow.get("config"));
            let needs = if obs_schema == 2 {
                if let Some(cid) = local_cid.as_deref() {
                    let remote_ids: BTreeSet<String> = obs_owner
                        .and_then(|ow| ow.get("controllers"))
                        .and_then(|c| c.get(cid))
                        .and_then(|m| m.get("credentials"))
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter(|c| c.get("kind").and_then(|k| k.as_str()) == Some("device"))
                                .filter_map(|c| c.get("id").and_then(|v| v.as_str()).map(ToOwned::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    let local_ids: BTreeSet<String> = devices
                        .iter()
                        .filter(|d| d.status != "revoked" && d.node_ids.iter().any(|n| n == &nid))
                        .map(|d| d.id.clone())
                        .collect();
                    let spec_rev = spec
                        .as_ref()
                        .and_then(|s| s.get("revision"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let obs_rev = obs_cfg
                        .and_then(|c| c.get("revision"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    !local_ids.is_empty() && (remote_ids != local_ids || (!spec_rev.is_empty() && obs_rev != spec_rev))
                } else {
                    !desired_digest.is_empty()
                }
            } else {
                let obs_digest = obs_cfg
                    .and_then(|c| c.get("users_hash").or_else(|| c.get("peers_hash")))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                !desired_digest.is_empty() && obs_digest != desired_digest
            };
            node_needs_converge.insert(nid, needs);

            if let Some(hs_map) = obs
                .as_ref()
                .and_then(|o| o.get("telemetry"))
                .and_then(|t| t.get("wg0_handshakes"))
                .and_then(|v| v.as_object())
            {
                for (pk, ts_val) in hs_map {
                    if let Some(ts) = ts_val.as_u64() {
                        wg_handshakes
                            .entry(pk.clone())
                            .and_modify(|prev| {
                                if ts > *prev {
                                    *prev = ts;
                                }
                            })
                            .or_insert(ts);
                    }
                }
            }
        }
    }

    devices
        .into_iter()
        .map(|d| {
            let primary_node = d.node_ids.first().cloned().unwrap_or_default();
            let primary_ip = d
                .wg_ips
                .get(&primary_node)
                .or_else(|| d.wg_ips.values().next())
                .cloned()
                .unwrap_or_else(|| "--".to_string());
            let pending_nodes: Vec<String> = d
                .node_ids
                .iter()
                .filter(|nid| *node_needs_converge.get(*nid).unwrap_or(&false))
                .cloned()
                .collect();

            let (status, last_handshake) = if d.status == "revoked" {
                ("revoked".to_string(), "已吊销".to_string())
            } else if let Some(&hs_ts) = wg_handshakes.get(&d.wg_public_key).filter(|&&t| t > 0) {
                let age = now.saturating_sub(hs_ts);
                let st = if age <= 180 { "online" } else { "offline" };
                let label = if age < 60 {
                    format!("{age}s 前")
                } else if age < 3600 {
                    format!("{}m 前", age / 60)
                } else {
                    crate::workspace::format_unix_short(hs_ts)
                };
                (st.to_string(), label)
            } else {
                ("online".to_string(), "已签发独立凭据".to_string())
            };

            json!({
                "id": d.id,
                "name": d.name,
                "platform": d.platform,
                "nodeId": primary_node,
                "nodeIds": d.node_ids,
                "tunnelIp": primary_ip,
                "wgIps": d.wg_ips,
                "status": status,
                "lastHandshake": last_handshake,
                "pubKey": d.wg_public_key,
                "wgCustody": d.wg_custody,
                "keyVersion": d.key_version,
                "pendingNodes": pending_nodes,
            })
        })
        .collect()
}

pub fn render_device_wg_conf(
    ws: &Path,
    device_id: &str,
    node_id: &str,
    ephemeral_priv: Option<&str>,
) -> Result<String, String> {
    let devices = load_devices(ws);
    let dev = devices
        .iter()
        .find(|d| d.id == device_id)
        .ok_or_else(|| format!("未找到设备 {device_id}。"))?;
    if dev.status == "revoked" {
        return Err("已吊销的设备不能导出配置。".to_string());
    }
    let spec = read_json_optional(&ws.join("nodes").join(node_id).join("spec.json"))
        .ok_or_else(|| format!("未找到节点 {node_id}。"))?;
    let endpoint = spec.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
    let server_pub = spec
        .get("server_public_key")
        .and_then(|v| v.as_str())
        .unwrap_or("<SERVER_PUBLIC_KEY>");
    let tunnel_ip = dev
        .wg_ips
        .get(node_id)
        .map(String::as_str)
        .unwrap_or("10.203.219.10/32");
    let priv_line = ephemeral_priv
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("<CLIENT_PRIVATE_KEY_SEALED_IN_DEVICE>");

    Ok(format!(
        "[Interface]\n# Device: {} ({})\n# KeyVersion: v{}\nPrivateKey = {priv_line}\nAddress = {tunnel_ip}\nDNS = 1.1.1.1\nMTU = 1420\n\n[Peer]\nPublicKey = {server_pub}\nEndpoint = {endpoint}:{port}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
        dev.name, dev.id, dev.key_version
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{create_node_in_workspace, CreateNodePayload};
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pvm-dev-test-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[cfg(windows)]
    #[test]
    fn test_device_multi_node_lifecycle_rotate_revoke_and_node_revision_bump() {
        let ws = temp_dir("ws");
        let sec = temp_dir("sec");
        let store = LocalSecretStore::new(&sec);

        for (name, proto, ip) in [
            ("us-vless", "vless-reality", "198.51.100.11"),
            ("jp-hy2", "hysteria2", "198.51.100.12"),
            ("sg-wg", "wireguard", "198.51.100.13"),
        ] {
            let p = CreateNodePayload {
                name: name.to_string(),
                protocol: proto.to_string(),
                ip: ip.to_string(),
                provider: Some("manual".to_string()),
                group: Some("日常".to_string()),
                ..Default::default()
            };
            create_node_in_workspace(&ws, &store, &p).expect("create node");
        }

        // Create two devices bound to all three nodes
        let (dev1, priv1) = create_device(
            &ws,
            &store,
            &CreateDevicePayload {
                name: "iPhone 16 Pro".to_string(),
                platform: Some("mobile".to_string()),
                node_ids: vec!["us-vless".into(), "jp-hy2".into(), "sg-wg".into()],
                wg_public_key: None,
                generate_ephemeral_wg: Some(true),
            },
        )
        .expect("create dev1");
        assert!(priv1.is_some());
        assert_eq!(dev1.node_ids.len(), 3);

        let (_priv2, pub2) = generate_ephemeral_wg_keypair();
        let (dev2, priv2_ret) = create_device(
            &ws,
            &store,
            &CreateDevicePayload {
                name: "MacBook Pro".to_string(),
                platform: Some("laptop".to_string()),
                node_ids: vec!["us-vless".into(), "jp-hy2".into(), "sg-wg".into()],
                wg_public_key: Some(pub2.clone()),
                generate_ephemeral_wg: Some(false),
            },
        )
        .expect("create dev2 with client pubkey");
        assert!(priv2_ret.is_none());
        assert_eq!(dev2.wg_custody, "client");
        assert_ne!(dev1.wg_ips["sg-wg"], dev2.wg_ips["sg-wg"]);

        // Remote credentials resolve 2 distinct users for each protocol
        let vless_creds = resolve_node_remote_credentials(&ws, &store, "us-vless", "vless-reality").unwrap();
        assert_eq!(vless_creds.singbox_users.len(), 2);
        assert_ne!(vless_creds.singbox_users[0]["uuid"], vless_creds.singbox_users[1]["uuid"]);

        let hy2_creds = resolve_node_remote_credentials(&ws, &store, "jp-hy2", "hysteria2").unwrap();
        assert_eq!(hy2_creds.singbox_users.len(), 2);
        assert_ne!(hy2_creds.singbox_users[0]["password"], hy2_creds.singbox_users[1]["password"]);

        let wg_creds = resolve_node_remote_credentials(&ws, &store, "sg-wg", "wireguard").unwrap();
        assert_eq!(wg_creds.wg_peers.len(), 2);

        // Rotate dev1 -> key_version bumps and old secret ref is revoked
        let old_uuid_ref = dev1.vless_uuid_ref.clone();
        let (rotated, _) = rotate_device_credentials(&ws, &store, &dev1.id, None).expect("rotate dev1");
        assert_eq!(rotated.key_version, 2);
        assert!(store.get(&old_uuid_ref).is_err());

        // Revoke dev2 -> dev1 remains active & untouched!
        revoke_device(&ws, &store, &dev2.id).expect("revoke dev2");
        let after_vless = resolve_node_remote_credentials(&ws, &store, "us-vless", "vless-reality").unwrap();
        assert_eq!(after_vless.singbox_users.len(), 1);
        assert_eq!(after_vless.singbox_users[0]["name"].as_str(), Some(dev1.id.as_str()));

        let spec_us = read_json_optional(&ws.join("nodes/us-vless/spec.json")).unwrap();
        assert_ne!(spec_us["revision"].as_str(), Some("us-vless-v1"));

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&sec);
    }
}
