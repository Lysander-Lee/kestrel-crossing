use crate::journal::NodeJournal;
use crate::secrets::{LocalSecretStore, SecretRef};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const OBSERVATION_TTL: u64 = 900;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateNodePayload {
    pub name: String,
    pub protocol: String,
    pub ip: String,
    pub port: Option<u16>,
    pub sni: Option<String>,
    pub provider: Option<String>,
    pub region: Option<String>,
    pub group: Option<String>,
    pub ssh_user: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_auth_mode: Option<String>,
    pub ssh_key_path: Option<String>,
    pub ssh_password: Option<String>,
    pub host_key: Option<String>,
    pub join_existing: Option<bool>,
    pub force_replace: Option<bool>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub flow: Option<String>,
    pub server_public_key: Option<String>,
    pub server_address: Option<String>,
    pub used_wg_ips: Option<Vec<String>>,
    pub source_cidr: Option<String>,
    pub snat: Option<bool>,
    pub initial_observation: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateNodePayload {
    pub ip: Option<String>,
    pub sni: Option<String>,
    pub port: Option<u16>,
    pub ssh_user: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_auth_mode: Option<String>,
    pub ssh_key_path: Option<String>,
    pub ssh_password: Option<String>,
    pub group: Option<String>,
    pub provider: Option<String>,
    pub region: Option<String>,
    pub source_cidr: Option<String>,
    pub snat: Option<bool>,
    pub host_key: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceSnapshot {
    pub demo_mode: bool,
    pub workspace_path: String,
    pub workspace_kind: String,
    pub gate_blocked: bool,
    pub blocked_node_id: Option<String>,
    pub generation: u64,
    pub converged_count: usize,
    pub groups: Vec<Value>,
    pub nodes: Vec<Value>,
    pub devices: Vec<Value>,
    pub plans: Vec<Value>,
    pub migration: Value,
    pub backups: Vec<Value>,
    pub authority: Value,
    pub routing: Value,
    pub logs: Vec<Value>,
    pub settings: Value,
    pub warnings: Vec<String>,
    pub subscription: Value,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn canonical_json(value: &Value) -> String {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.clone(), sort_value(val));
                }
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_value(value)).expect("canonical JSON serialization failed")
}

pub fn sha256_hex(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

pub fn atomic_write_json(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir failed: {e}"))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
    let pretty = serde_json::to_string_pretty(value).map_err(|e| format!("serialize json failed: {e}"))?;
    std::fs::write(&tmp, format!("{pretty}\n")).map_err(|e| format!("write temp file failed: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("atomic rename failed: {e}"))?;
    Ok(())
}

pub fn read_json_optional(path: &Path) -> Option<Value> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn load_settings(ws: &Path) -> Value {
    let mut ssh_key = String::new();
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        for cand in ["pvm_ed25519", "id_ed25519", "google_compute_engine", "id_rsa"] {
            let p = Path::new(&home).join(".ssh").join(cand);
            if p.is_file() {
                ssh_key = p.to_string_lossy().to_string();
                break;
            }
        }
    }
    let mut sub_port: u64 = 54312;
    let mut sub_ttl: u64 = 180;
    let mut clash_mode = "url-test".to_string();
    let mut theme = "system".to_string();
    let mut language = "zh-CN".to_string();
    let mut auto_check_updates = true;
    let mut update_repo = crate::updater::DEFAULT_GITHUB_REPO.to_string();

    if let Some(saved) = read_json_optional(&ws.join("settings.json")) {
        if let Some(p) = saved.get("sshKeyPath").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            ssh_key = p.to_string();
        }
        if let Some(port) = saved.get("subPort").and_then(|v| v.as_u64()).filter(|p| (1024..=65535).contains(p)) {
            sub_port = port;
        }
        if let Some(ttl) = saved.get("subTtl").and_then(|v| v.as_u64()).filter(|t| (30..=3600).contains(t)) {
            sub_ttl = ttl;
        }
        if let Some(mode) = saved.get("clashMode").and_then(|v| v.as_str()) {
            if matches!(mode, "url-test" | "select" | "fallback") {
                clash_mode = mode.to_string();
            }
        }
        if let Some(th) = saved.get("theme").and_then(|v| v.as_str()) {
            if matches!(th, "system" | "light" | "dark") {
                theme = th.to_string();
            }
        }
        if let Some(lang) = saved.get("language").and_then(|v| v.as_str()) {
            if matches!(lang, "zh-CN" | "en-US") {
                language = lang.to_string();
            }
        }
        if let Some(auto) = saved.get("autoCheckUpdates").and_then(|v| v.as_bool()) {
            auto_check_updates = auto;
        }
        if let Some(repo) = saved.get("updateRepo").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            if repo.eq_ignore_ascii_case("Lysander-Lee/personal-vpn-manager") {
                update_repo = crate::updater::DEFAULT_GITHUB_REPO.to_string();
            } else if crate::updater::validate_repo(repo).is_ok() {
                update_repo = repo.to_string();
            }
        }
    }
    json!({
        "wsDir": ws.to_string_lossy(),
        "sshKeyPath": ssh_key,
        "subPort": sub_port,
        "subTtl": sub_ttl,
        "clashMode": clash_mode,
        "theme": theme,
        "language": language,
        "autoCheckUpdates": auto_check_updates,
        "updateRepo": update_repo,
        "appVersion": crate::updater::APP_VERSION,
    })
}

pub fn save_settings(ws: &Path, payload: &Value) -> Result<Value, String> {
    let current = load_settings(ws);
    let ssh_key = payload
        .get("sshKeyPath")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| current["sshKeyPath"].as_str().unwrap_or(""));
    let sub_port = payload
        .get("subPort")
        .and_then(|v| v.as_u64())
        .filter(|p| (1024..=65535).contains(p))
        .unwrap_or_else(|| current["subPort"].as_u64().unwrap_or(54312));
    let sub_ttl = payload
        .get("subTtl")
        .and_then(|v| v.as_u64())
        .filter(|t| (30..=3600).contains(t))
        .unwrap_or_else(|| current["subTtl"].as_u64().unwrap_or(180));
    let clash_mode = payload
        .get("clashMode")
        .and_then(|v| v.as_str())
        .filter(|m| matches!(*m, "url-test" | "select" | "fallback"))
        .unwrap_or_else(|| current["clashMode"].as_str().unwrap_or("url-test"));
    let theme = payload
        .get("theme")
        .and_then(|v| v.as_str())
        .filter(|t| matches!(*t, "system" | "light" | "dark"))
        .unwrap_or_else(|| current["theme"].as_str().unwrap_or("system"));
    let language = payload
        .get("language")
        .and_then(|v| v.as_str())
        .filter(|l| matches!(*l, "zh-CN" | "en-US"))
        .unwrap_or_else(|| current["language"].as_str().unwrap_or("zh-CN"));
    let auto_check_updates = payload
        .get("autoCheckUpdates")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| current["autoCheckUpdates"].as_bool().unwrap_or(true));
    let update_repo = match payload.get("updateRepo").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => crate::updater::validate_repo(raw)?,
        None => current["updateRepo"]
            .as_str()
            .unwrap_or(crate::updater::DEFAULT_GITHUB_REPO)
            .to_string(),
    };

    let next = json!({
        "sshKeyPath": ssh_key,
        "subPort": sub_port,
        "subTtl": sub_ttl,
        "clashMode": clash_mode,
        "theme": theme,
        "language": language,
        "autoCheckUpdates": auto_check_updates,
        "updateRepo": update_repo,
    });
    atomic_write_json(&ws.join("settings.json"), &next)?;
    Ok(load_settings(ws))
}

fn compute_groups(nodes: &[Value]) -> Vec<Value> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for node in nodes {
        let g = node
            .get("group")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("未分组");
        *counts.entry(g.to_string()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|(name, count)| json!({ "name": name, "count": count }))
        .collect()
}

pub async fn lookup_ip_metadata(ip: &str) -> Value {
    let trimmed = ip.trim();
    let is_reserved = trimmed.starts_with("10.")
        || trimmed.starts_with("127.")
        || trimmed.starts_with("192.168.")
        || trimmed.starts_with("192.0.2.")
        || trimmed.starts_with("198.51.100.")
        || trimmed.starts_with("203.0.113.");
    if is_reserved {
        let last = trimmed.split('.').next_back().unwrap_or("01");
        return json!({
            "ip": trimmed,
            "is_public": false,
            "provider": "manual",
            "region": "本地测试",
            "country_code": "XX",
            "asn": "",
            "org": "测试或保留网段",
            "suggested_name": format!("lab-node-{last}"),
        });
    }

    if let Ok(client) = reqwest::Client::builder().timeout(std::time::Duration::from_secs(4)).build() {
        let url = format!("https://ipwho.is/{trimmed}");
        if let Ok(resp) = client.get(&url).send().await {
            if let Ok(raw_body) = resp.text().await {
                if let Ok(data) = serde_json::from_str::<Value>(&raw_body) {
                    if data.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                        let cc = data.get("country_code").and_then(|v| v.as_str()).unwrap_or("US").to_string();
                        let country = data.get("country").and_then(|v| v.as_str()).unwrap_or("");
                        let city = data.get("city").and_then(|v| v.as_str()).unwrap_or("");
                        let org = data
                            .get("connection")
                            .and_then(|c| c.get("org").or_else(|| c.get("isp")))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let lower_org = org.to_ascii_lowercase();
                        let provider = if lower_org.contains("google") {
                            "gcp"
                        } else if lower_org.contains("amazon") || lower_org.contains("aws") {
                            "aws"
                        } else if lower_org.contains("vultr") || lower_org.contains("choopa") {
                            "vultr"
                        } else if lower_org.contains("digitalocean") {
                            "digitalocean"
                        } else if lower_org.contains("oracle") {
                            "oracle"
                        } else if lower_org.contains("alibaba") || lower_org.contains("aliyun") {
                            "aliyun"
                        } else {
                            "manual"
                        };
                        let region = if city.is_empty() {
                            country.to_string()
                        } else {
                            format!("{country} · {city}")
                        };
                        let suggested = format!("{}-{provider}-01", cc.to_ascii_lowercase());
                        return json!({
                            "ip": trimmed,
                            "is_public": true,
                            "provider": provider,
                            "region": region,
                            "country_code": cc,
                            "asn": "",
                            "org": org,
                            "suggested_name": suggested,
                        });
                    }
                }
            }
        }
    }

    json!({
        "ip": trimmed,
        "is_public": true,
        "provider": "manual",
        "region": "",
        "country_code": "UN",
        "asn": "",
        "org": "",
        "suggested_name": "edge-node-01",
    })
}

pub fn compute_remote_state(spec: &Value, obs: Option<&Value>, local_controller_id: Option<&str>) -> Value {
    let guest = obs.and_then(|o| o.get("guest")).unwrap_or(&Value::Null);
    let owner = guest.get("owner").filter(|v| v.is_object());
    let remote_schema = owner
        .and_then(|ow| ow.get("schema"))
        .and_then(|v| v.as_u64())
        .unwrap_or(if owner.is_some() { 1 } else { 0 });

    let mut remote_controllers: Vec<Value> = Vec::new();
    if let Some(ow) = owner {
        if remote_schema == 2 {
            if let Some(ctrls) = ow.get("controllers").and_then(|v| v.as_object()) {
                let mut keys: Vec<&String> = ctrls.keys().collect();
                keys.sort();
                for cid in keys {
                    let meta = &ctrls[cid];
                    let creds_raw = meta.get("credentials").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                    if creds_raw.is_empty() {
                        continue;
                    }
                    let creds: Vec<Value> = creds_raw
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                                "name": c.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                                "kind": c.get("kind").and_then(|v| v.as_str()).unwrap_or("device"),
                                "allowedIps": c.get("allowed_ips").and_then(|v| v.as_str()).unwrap_or(""),
                            })
                        })
                        .collect();
                    let is_self = local_controller_id == Some(cid.as_str());
                    remote_controllers.push(json!({
                        "id": cid,
                        "label": meta.get("label").and_then(|v| v.as_str()).unwrap_or(cid.as_str()),
                        "nodeId": meta.get("node_id").and_then(|v| v.as_str()).unwrap_or(""),
                        "updatedAt": meta.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0),
                        "isSelf": is_self,
                        "credentialCount": creds.len(),
                        "credentials": creds,
                    }));
                }
            }
        } else {
            remote_controllers.push(json!({
                "id": "legacy",
                "label": "Legacy",
                "nodeId": ow.get("node_id").and_then(|v| v.as_str()).unwrap_or(""),
                "updatedAt": 0,
                "isSelf": false,
                "credentialCount": 1,
                "credentials": [],
            }));
        }
    }

    let other_controller_count = remote_controllers
        .iter()
        .filter(|c| !c["isSelf"].as_bool().unwrap_or(false))
        .count();
    let local_controller_registered = remote_controllers
        .iter()
        .any(|c| c["isSelf"].as_bool().unwrap_or(false) && c["credentialCount"].as_u64().unwrap_or(0) > 0);

    let mut changes: Vec<Value> = Vec::new();
    let mut server_key_changed = false;

    if let Some(cfg) = owner.and_then(|ow| ow.get("config")).filter(|v| v.is_object()) {
        let local_proto = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
        let remote_proto = cfg.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
        if local_proto != remote_proto {
            changes.push(json!({
                "field": "transport.protocol",
                "local": local_proto,
                "remote": remote_proto,
            }));
        }

        let local_port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
        let remote_port = cfg.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
        if local_port != remote_port {
            changes.push(json!({
                "field": "transport.listen_port",
                "local": local_port.to_string(),
                "remote": remote_port.to_string(),
            }));
        }

        let local_cidr = spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0");
        let remote_cidr = cfg.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0");
        if local_cidr != remote_cidr {
            changes.push(json!({
                "field": "firewall.source_cidr",
                "local": local_cidr,
                "remote": remote_cidr,
            }));
        }

        if local_proto == remote_proto && remote_proto != "wireguard" {
            let local_sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("");
            let remote_sni = cfg.get("sni").and_then(|v| v.as_str()).unwrap_or("");
            if local_sni != remote_sni {
                changes.push(json!({
                    "field": "tls.sni",
                    "local": local_sni,
                    "remote": remote_sni,
                }));
            }
        }

        if local_proto == remote_proto && remote_proto == "vless-reality" {
            let local_pub = spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("");
            let remote_pub = cfg.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("");
            if !remote_pub.is_empty() && local_pub != remote_pub {
                if !local_pub.is_empty() {
                    server_key_changed = true;
                }
                changes.push(json!({
                    "field": "reality.public_key",
                    "local": if local_pub.is_empty() { "(unpinned)" } else { local_pub },
                    "remote": remote_pub,
                }));
            }
            let local_sid = spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or("");
            let remote_sid = cfg.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or("");
            if !remote_sid.is_empty() && local_sid != remote_sid {
                changes.push(json!({
                    "field": "reality.short_id",
                    "local": if local_sid.is_empty() { "(unpinned)" } else { local_sid },
                    "remote": remote_sid,
                }));
            }
            let local_flow = spec.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision");
            let remote_flow = cfg.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision");
            if local_flow != remote_flow {
                changes.push(json!({
                    "field": "vless.flow",
                    "local": local_flow,
                    "remote": remote_flow,
                }));
            }
        }

        if local_proto == remote_proto && remote_proto == "wireguard" {
            let local_pub = spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
            let remote_pub = cfg.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
            if !remote_pub.is_empty() && local_pub != remote_pub {
                if !local_pub.is_empty() {
                    server_key_changed = true;
                }
                changes.push(json!({
                    "field": "wireguard.server_public_key",
                    "local": if local_pub.is_empty() { "(unpinned)" } else { local_pub },
                    "remote": remote_pub,
                }));
            }
            let local_subnet = spec.get("server_address").and_then(|v| v.as_str()).unwrap_or("");
            let remote_subnet = cfg.get("server_address").and_then(|v| v.as_str()).unwrap_or("");
            if !remote_subnet.is_empty() && local_subnet != remote_subnet {
                changes.push(json!({
                    "field": "wireguard.server_address",
                    "local": local_subnet,
                    "remote": remote_subnet,
                }));
            }
            let local_snat = spec.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true);
            let remote_snat = cfg.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true);
            if local_snat != remote_snat {
                changes.push(json!({
                    "field": "firewall.ipv4_egress",
                    "local": if local_snat { "enabled" } else { "disabled" },
                    "remote": if remote_snat { "enabled" } else { "disabled" },
                }));
            }
        }
    }

    json!({
        "remoteSchema": remote_schema,
        "remoteControllers": remote_controllers,
        "otherControllerCount": other_controller_count,
        "localControllerRegistered": local_controller_registered,
        "remoteDrift": {
            "hasDrift": !changes.is_empty(),
            "serverKeyChanged": server_key_changed,
            "changes": changes,
        }
    })
}

pub fn load_workspace_snapshot(
    ws: &Path,
    logs: &[Value],
    subscription: Value,
) -> Result<WorkspaceSnapshot, String> {
    let journal_path = ws.join("nodes-attempts.sqlite3");
    let journal = NodeJournal::new(&journal_path);
    let attempts = if journal_path.exists() {
        journal.status(None)?
    } else {
        BTreeMap::new()
    };
    let blocked_node_id = if journal_path.exists() {
        journal.has_pending()?
    } else {
        None
    };
    let local_controller_id = crate::backup::load_authority(ws).map(|a| a.device_id);

    let mut nodes = Vec::new();
    let mut plans = Vec::new();
    let mut converged_count = 0usize;

    let nodes_dir = ws.join("nodes");
    if nodes_dir.is_dir() {
        let mut dirs: Vec<_> = std::fs::read_dir(&nodes_dir)
            .map_err(|e| format!("read nodes dir failed: {e}"))?
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .collect();
        dirs.sort_by_key(|e| e.file_name());

        for entry in dirs {
            let dir = entry.path();
            let Some(spec) = read_json_optional(&dir.join("spec.json")) else {
                continue;
            };
            let node_id = spec
                .get("node_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if node_id.is_empty() {
                continue;
            }
            let obs = read_json_optional(&dir.join("observation.json"));
            let probe = read_json_optional(&dir.join("probe.json"));

            let port_listening = obs
                .as_ref()
                .and_then(|o| o.get("guest"))
                .and_then(|g| g.get("port_listening").or_else(|| g.get("udp_port_listening")))
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let owner_obj = obs
                .as_ref()
                .and_then(|o| o.get("guest"))
                .and_then(|g| g.get("owner"))
                .filter(|v| v.is_object());
            let owner_cfg = owner_obj.and_then(|ow| ow.get("config"));
            let owner_node_id = owner_obj.and_then(|ow| ow.get("node_id")).and_then(|v| v.as_str());
            let owner_matches = owner_cfg.is_some()
                && (owner_node_id.is_none() || owner_node_id == Some(node_id.as_str()));
            let remote_owner = owner_node_id
                .filter(|id| !id.is_empty() && *id != node_id.as_str())
                .unwrap_or("");

            let remote_state = compute_remote_state(&spec, obs.as_ref(), local_controller_id.as_deref());
            let remote_schema = remote_state["remoteSchema"].as_u64().unwrap_or(0);
            let has_drift = remote_state["remoteDrift"]["hasDrift"].as_bool().unwrap_or(false);
            let local_registered = remote_state["localControllerRegistered"].as_bool().unwrap_or(false);

            let is_blocked = blocked_node_id.as_deref() == Some(node_id.as_str());
            let status = if is_blocked {
                "blocked"
            } else if port_listening {
                if remote_schema == 2 {
                    if !has_drift && local_registered {
                        "ok"
                    } else {
                        "partial"
                    }
                } else if owner_matches && !has_drift {
                    "ok"
                } else {
                    "partial"
                }
            } else {
                "pending"
            };

            let latency_ms = probe.as_ref().and_then(|p| p.get("latency_ms")).cloned().unwrap_or(Value::Null);
            let bandwidth_mbps = probe
                .as_ref()
                .and_then(|p| p.get("download_mbps"))
                .cloned()
                .unwrap_or(Value::Null);
            let exit_ip = probe
                .as_ref()
                .and_then(|p| p.get("egress_ip"))
                .and_then(|v| v.as_str())
                .unwrap_or("未测速")
                .to_string();
            let probe_error = probe
                .as_ref()
                .and_then(|p| p.get("error"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let ssh_auth_mode = spec
                .get("ssh_auth_mode")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if spec.get("ssh_password_ref").is_some_and(|v| !v.is_null()) {
                        "password"
                    } else if spec
                        .get("ssh_key_path")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                    {
                        "custom-key"
                    } else {
                        "managed-key"
                    }
                });

            nodes.push(json!({
                "id": node_id,
                "name": node_id,
                "protocol": spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard"),
                "sni": spec.get("sni").and_then(|v| v.as_str()).unwrap_or(""),
                "realityPub": spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or(""),
                "shortId": spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or(""),
                "provider": spec.get("provider").and_then(|v| v.as_str()).unwrap_or("manual"),
                "region": spec.get("region").and_then(|v| v.as_str()).unwrap_or(""),
                "group": spec.get("group").and_then(|v| v.as_str()).unwrap_or("未分组"),
                "ip": spec.get("endpoint").and_then(|v| v.as_str()).unwrap_or(""),
                "port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443),
                "sshUser": spec.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("admin"),
                "sshPort": spec.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22),
                "sshAuthMode": ssh_auth_mode,
                "sshKeyPath": spec.get("ssh_key_path").and_then(|v| v.as_str()).unwrap_or(""),
                "hasSshPassword": spec.get("ssh_password_ref").is_some_and(|v| !v.is_null()),
                "subnet": spec.get("server_address").and_then(|v| v.as_str()).unwrap_or(""),
                "sourceCidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
                "snat": spec.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true),
                "status": status,
                "latencyMs": latency_ms,
                "bandwidthMbps": bandwidth_mbps,
                "exitIp": exit_ip,
                "probeError": probe_error,
                "revision": spec.get("revision").and_then(|v| v.as_str()).unwrap_or(""),
                "hostKey": spec.get("host_key").and_then(|v| v.as_str()).unwrap_or(""),
                "hostFp": crate::ssh::fingerprint_for_host_key(spec.get("host_key").and_then(|v| v.as_str()).unwrap_or("")),
                "wgPub": spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or(""),
                "remoteOwner": remote_owner,
                "remoteSchema": remote_state["remoteSchema"],
                "remoteControllers": remote_state["remoteControllers"],
                "otherControllerCount": remote_state["otherControllerCount"],
                "remoteDrift": remote_state["remoteDrift"],
                "localControllerRegistered": remote_state["localControllerRegistered"],
                "lastProbe": probe.as_ref().and_then(|p| p.get("probed_at")).and_then(|v| v.as_u64()).map(|t| t.to_string()).unwrap_or_else(|| "未测速".to_string()),
                "lastObserved": obs.as_ref().and_then(|o| o.get("observed_at")).and_then(|v| v.as_u64()).map(|t| t.to_string()).unwrap_or_else(|| "尚未观测".to_string()),
            }));

            let mut plan_files: Vec<_> = std::fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .filter_map(Result::ok)
                .filter(|f| {
                    let n = f.file_name();
                    let s = n.to_string_lossy();
                    s.starts_with("plan-") && s.ends_with(".json")
                })
                .collect();
            plan_files.sort_by_key(|f| f.file_name());
            for pf in plan_files {
                let Some(plan_obj) = read_json_optional(&pf.path()) else {
                    continue;
                };
                let digest = plan_obj
                    .get("digest")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if digest.is_empty() {
                    continue;
                }
                let action = plan_obj
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("install")
                    .to_string();
                let plan_status = match attempts.get(&digest).map(String::as_str) {
                    Some("applied") => {
                        converged_count += 1;
                        "applied"
                    }
                    Some("cancelled") | Some("reconciled") | Some("expired") | Some("rolled_back") => "cancelled",
                    _ => "pending",
                };
                let proto = plan_obj
                    .get("spec")
                    .and_then(|s| s.get("protocol"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("vless-reality");
                let rev = plan_obj
                    .get("spec")
                    .and_then(|s| s.get("revision"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let force_replace = plan_obj
                    .get("force_replace")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let prev_owner = plan_obj
                    .get("observation")
                    .and_then(|o| o.get("guest"))
                    .and_then(|g| g.get("owner"))
                    .and_then(|ow| ow.get("node_id"))
                    .and_then(|v| v.as_str())
                    .filter(|id| !id.is_empty() && *id != node_id.as_str());
                let summary = match action.as_str() {
                    "uninstall" => match prev_owner {
                        Some(prev) => format!("卸载回收 {node_id}（清理远端 {prev}）"),
                        None if rev.is_empty() => format!("卸载回收 {node_id} ({proto})"),
                        None => format!("卸载回收 {node_id} ({proto} · r{rev})"),
                    },
                    "rotate-server-key" => format!("轮换服务端密钥 {node_id} ({proto})"),
                    "revoke-remote" => format!("吊销远端接入凭据 {node_id} ({proto})"),
                    _ if force_replace => match prev_owner {
                        Some(prev) => format!("强制覆盖重部署 {node_id}（替换 {prev} · {proto}）"),
                        None => format!("强制覆盖重部署 {node_id} ({proto})"),
                    },
                    _ => match prev_owner {
                        Some(prev) if rev.is_empty() => {
                            format!("增量接入/收敛 {node_id}（保留 {prev} · {proto}）")
                        }
                        Some(prev) => {
                            format!("增量接入/收敛 {node_id}（保留 {prev} · {proto} · r{rev}）")
                        }
                        None if rev.is_empty() => format!("部署收敛 {node_id} ({proto})"),
                        None => format!("部署收敛 {node_id} ({proto} · r{rev})"),
                    },
                };
                let created_ts = plan_obj
                    .get("created_at")
                    .and_then(|v| v.as_u64())
                    .or_else(|| {
                        plan_obj
                            .get("observation")
                            .and_then(|o| o.get("observed_at"))
                            .and_then(|v| v.as_u64())
                    })
                    .unwrap_or(0);
                let diffs = plan_obj
                    .get("diffs")
                    .and_then(|v| v.as_array())
                    .filter(|arr| !arr.is_empty())
                    .cloned()
                    .unwrap_or_else(|| {
                        compute_plan_diffs(
                            plan_obj.get("spec").unwrap_or(&Value::Null),
                            plan_obj.get("observation").unwrap_or(&Value::Null),
                            &action,
                        )
                    });
                let risk = plan_obj
                    .get("risk")
                    .and_then(|v| v.as_str())
                    .unwrap_or(if action == "uninstall" { "R3" } else { "R2" });
                let requires_r3 = plan_obj
                    .get("requires_r3_confirm")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let r3_warning = plan_obj
                    .get("r3_warning")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let affected_controllers = plan_obj
                    .get("affected_controllers")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                let affected_cred_count = plan_obj
                    .get("affected_credential_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);

                plans.push(json!({
                    "id": format!("{action}-{}", &digest[..8.min(digest.len())]),
                    "nodeId": node_id,
                    "nodeName": node_id,
                    "action": action,
                    "risk": risk,
                    "requiresR3Confirm": requires_r3,
                    "r3Warning": r3_warning,
                    "affectedControllers": affected_controllers,
                    "affectedCredentialCount": affected_cred_count,
                    "status": plan_status,
                    "createdAt": format_unix_short(created_ts),
                    "createdAtUnix": created_ts,
                    "summary": summary,
                    "digest": digest,
                    "diffs": diffs,
                }));
            }
        }
    }

    plans.sort_by(|a, b| {
        let ta = a.get("createdAtUnix").and_then(|v| v.as_u64()).unwrap_or(0);
        let tb = b.get("createdAtUnix").and_then(|v| v.as_u64()).unwrap_or(0);
        tb.cmp(&ta)
    });

    let groups = compute_groups(&nodes);
    let settings = load_settings(ws);
    let (generation, backups, authority) = crate::backup::load_backups_view(ws);
    let devices = crate::devices::load_devices_view(ws);
    let routing = serde_json::to_value(crate::routing::load_routing_config(ws)).unwrap_or(Value::Null);
    Ok(WorkspaceSnapshot {
        demo_mode: false,
        workspace_path: ws.to_string_lossy().to_string(),
        workspace_kind: "multi-node".to_string(),
        gate_blocked: blocked_node_id.is_some(),
        blocked_node_id,
        generation,
        converged_count,
        groups,
        nodes,
        devices,
        plans,
        migration: Value::Null,
        backups,
        authority,
        routing,
        logs: logs.to_vec(),
        settings,
        warnings: vec![],
        subscription,
    })
}

pub fn create_node_in_workspace(
    ws: &Path,
    store: &LocalSecretStore,
    payload: &CreateNodePayload,
) -> Result<Value, String> {
    let node_id = payload.name.trim();
    if node_id.is_empty() || node_id.contains('/') || node_id.contains('\\') || node_id.contains("..") {
        return Err("节点标识不合法。".to_string());
    }
    let node_dir = ws.join("nodes").join(node_id);
    if node_dir.exists() {
        return Err(format!("节点 {node_id} 已存在。"));
    }

    let protocol = payload.protocol.trim();
    let listen_port = payload.port.unwrap_or(match protocol {
        "vless-reality" => 443,
        "hysteria2" => 8443,
        _ => 51820,
    });
    let default_sni = match protocol {
        "vless-reality" => "www.apple.com",
        "hysteria2" => "bing.com",
        _ => "",
    };
    let sni = payload
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sni)
        .to_string();

    let auth_mode = match payload
        .ssh_auth_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("managed-key")
    {
        "managed-key" => "managed-key",
        "custom-key" => "custom-key",
        "password" => "password",
        other => return Err(format!("不支持的 SSH 登录方式：{other}")),
    };
    let default_ssh_user = if auth_mode == "managed-key" { "pvm" } else { "root" };
    let ssh_user = if auth_mode == "managed-key" {
        "pvm"
    } else {
        payload
            .ssh_user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_ssh_user)
    };
    let ssh_key_path = if auth_mode == "custom-key" {
        let p = payload.ssh_key_path.as_deref().map(str::trim).unwrap_or("");
        if p.is_empty() {
            return Err("独立私钥模式请填写 SSH 私钥文件路径。".to_string());
        }
        p
    } else {
        ""
    };

    let join_existing = payload.join_existing.unwrap_or(false) && !payload.force_replace.unwrap_or(false);
    let force_replace = payload.force_replace.unwrap_or(false);
    let source_cidr = payload
        .source_cidr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0.0/0");
    let ipv4_egress = payload.snat.unwrap_or(true);

    let mut spec = json!({
        "node_id": node_id,
        "protocol": protocol,
        "revision": format!("{node_id}-v1"),
        "endpoint": payload.ip.trim(),
        "ssh_user": ssh_user,
        "ssh_port": payload.ssh_port.unwrap_or(22),
        "ssh_auth_mode": auth_mode,
        "ssh_key_path": ssh_key_path,
        "host_key": payload.host_key.as_deref().unwrap_or(""),
        "listen_port": listen_port,
        "sni": sni,
        "source_cidr": source_cidr,
        "ipv4_egress": ipv4_egress,
        "provider": payload.provider.as_deref().unwrap_or("manual"),
        "region": payload.region.as_deref().unwrap_or(""),
        "group": payload.group.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("未分组"),
    });
    if force_replace {
        spec.as_object_mut()
            .expect("object")
            .insert("force_replace_pending".to_string(), json!(true));
    }

    if auth_mode == "password" {
        let pwd = payload
            .ssh_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "账号密码模式请填写 SSH 登录密码。".to_string())?;
        let pwd_ref = SecretRef {
            logical_key_id: format!("{node_id}-ssh-password"),
            version: 1,
            kind: "ssh-password".to_string(),
            fingerprint: None,
            custody: "local".to_string(),
        };
        store.put_active(&pwd_ref, pwd.as_bytes())?;
        spec.as_object_mut()
            .expect("object")
            .insert("ssh_password_ref".to_string(), serde_json::to_value(&pwd_ref).map_err(|e| e.to_string())?);
    }

    if protocol == "vless-reality" {
        let client_uuid = Uuid::new_v4().to_string();
        let client_ref = SecretRef {
            logical_key_id: format!("{node_id}-uuid"),
            version: 1,
            kind: "vless-uuid".to_string(),
            fingerprint: None,
            custody: "local".to_string(),
        };
        store.put_active(&client_ref, client_uuid.as_bytes())?;

        let reality_pub = if join_existing {
            payload.reality_public_key.as_deref().unwrap_or("").trim()
        } else {
            ""
        };
        let reality_sid = if join_existing {
            payload.reality_short_id.as_deref().unwrap_or("").trim()
        } else {
            ""
        };
        let flow = payload
            .flow
            .as_deref()
            .map(str::trim)
            .filter(|_| join_existing)
            .unwrap_or("xtls-rprx-vision");

        let map = spec.as_object_mut().expect("object");
        map.insert("flow".to_string(), json!(flow));
        map.insert("reality_public_key".to_string(), json!(reality_pub));
        map.insert("reality_short_id".to_string(), json!(reality_sid));
        map.insert("client_key_ref".to_string(), serde_json::to_value(&client_ref).map_err(|e| e.to_string())?);
    } else if protocol == "hysteria2" {
        let pw = Uuid::new_v4().simple().to_string();
        let client_ref = SecretRef {
            logical_key_id: format!("{node_id}-hy2pw"),
            version: 1,
            kind: "hysteria2-password".to_string(),
            fingerprint: None,
            custody: "local".to_string(),
        };
        store.put_active(&client_ref, pw.as_bytes())?;
        let map = spec.as_object_mut().expect("object");
        map.insert("skip_cert_verify".to_string(), json!(true));
        map.insert("client_key_ref".to_string(), serde_json::to_value(&client_ref).map_err(|e| e.to_string())?);
    } else if protocol == "wireguard" {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let (cli_priv_b64, cli_pub_b64) = crate::devices::generate_ephemeral_wg_keypair();
        let cli_priv_bytes = STANDARD
            .decode(cli_priv_b64.as_str())
            .map_err(|_| "生成 WireGuard 本机客户端私钥失败。".to_string())?;
        let client_ref = SecretRef {
            logical_key_id: format!("{node_id}-wg-client"),
            version: 1,
            kind: "wireguard-client-private-key".to_string(),
            fingerprint: Some(cli_pub_b64.clone()),
            custody: "local".to_string(),
        };
        store.put_active(&client_ref, &cli_priv_bytes)?;

        let server_address = if join_existing {
            payload
                .server_address
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        } else {
            None
        }
        .unwrap_or_else(|| {
            let mut octet_byte = [0u8; 1];
            rand::thread_rng().fill_bytes(&mut octet_byte);
            let subnet_octet = 10u8 + (octet_byte[0] % 220);
            format!("10.203.{subnet_octet}.1/24")
        });
        let server_pub = if join_existing {
            payload.server_public_key.as_deref().unwrap_or("").trim()
        } else {
            ""
        };
        let used_ips = payload.used_wg_ips.as_deref().unwrap_or(&[]);
        let peer_address = crate::devices::allocate_wg_ip_for_subnet(&server_address, used_ips);

        let map = spec.as_object_mut().expect("object");
        map.insert("server_address".to_string(), json!(server_address));
        map.insert("peer_address".to_string(), json!(peer_address));
        map.insert("server_public_key".to_string(), json!(server_pub));
        map.insert("peer_public_key".to_string(), json!(cli_pub_b64));
        map.insert("client_key_ref".to_string(), serde_json::to_value(&client_ref).map_err(|e| e.to_string())?);
        if !used_ips.is_empty() {
            map.insert("used_wg_ips".to_string(), json!(used_ips));
        }
    } else {
        return Err(format!("暂不支持协议 {protocol}。"));
    }

    atomic_write_json(&node_dir.join("spec.json"), &spec)?;
    if let Some(mut guest_obs) = payload.initial_observation.clone() {
        if let Some(obj) = guest_obs.as_object_mut() {
            obj.insert("node_id".to_string(), json!(node_id));
            let obs_doc = json!({
                "observed_at": unix_now(),
                "guest": guest_obs,
            });
            atomic_write_json(&node_dir.join("observation.json"), &obs_doc)?;
        }
    }
    Ok(spec)
}

/// Ensures a WireGuard node has a local desktop client keypair (`client_key_ref` + `peer_public_key`)
/// without altering its server public key or bound devices (safe auto-repair for v0.2.1 legacy nodes).
pub fn ensure_wg_desktop_client_key(
    ws: &Path,
    store: &LocalSecretStore,
    node_id: &str,
) -> Result<Value, String> {
    let spec_path = ws.join("nodes").join(node_id).join("spec.json");
    let mut spec = read_json_optional(&spec_path)
        .ok_or_else(|| format!("未找到节点 {node_id} 的规格文件。"))?;
    if spec.get("protocol").and_then(|v| v.as_str()) != Some("wireguard") {
        return Ok(spec);
    }
    if spec.get("client_key_ref").is_some_and(|v| !v.is_null()) {
        return Ok(spec);
    }

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let (cli_priv_b64, cli_pub_b64) = crate::devices::generate_ephemeral_wg_keypair();
    let cli_priv_bytes = STANDARD
        .decode(cli_priv_b64.as_str())
        .map_err(|_| "生成 WireGuard 本机客户端私钥失败。".to_string())?;
    let client_ref = SecretRef {
        logical_key_id: format!("{node_id}-wg-client"),
        version: 1,
        kind: "wireguard-client-private-key".to_string(),
        fingerprint: Some(cli_pub_b64.clone()),
        custody: "local".to_string(),
    };
    store.put_active(&client_ref, &cli_priv_bytes)?;

    let server_addr = spec
        .get("server_address")
        .and_then(|v| v.as_str())
        .unwrap_or("10.203.219.1/24")
        .to_string();
    let used = crate::devices::collect_remote_used_wg_ips(ws, node_id);
    let current_peer = spec.get("peer_address").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let need_new_ip = current_peer.is_empty() || used.iter().any(|u| u == &current_peer);
    let next_peer_ip = if need_new_ip {
        crate::devices::allocate_wg_ip_for_subnet(&server_addr, &used)
    } else {
        current_peer
    };

    if let Some(obj) = spec.as_object_mut() {
        obj.insert("peer_public_key".to_string(), json!(cli_pub_b64));
        obj.insert("peer_address".to_string(), json!(next_peer_ip));
        obj.insert("client_key_ref".to_string(), serde_json::to_value(&client_ref).map_err(|e| e.to_string())?);
    }
    atomic_write_json(&spec_path, &spec)?;
    Ok(spec)
}

pub fn sync_node_from_remote(
    ws: &Path,
    store: &LocalSecretStore,
    node_id: &str,
    accept_server_key_change: bool,
) -> Result<Value, String> {
    let node_dir = ws.join("nodes").join(node_id);
    let spec_path = node_dir.join("spec.json");
    let mut spec = read_json_optional(&spec_path)
        .ok_or_else(|| format!("未找到节点 {node_id} 规格文件。"))?;
    let obs = read_json_optional(&node_dir.join("observation.json"))
        .ok_or_else(|| "尚未获取远端只读观测基线，请先执行一次只读观测。".to_string())?;
    let owner = obs
        .get("guest")
        .and_then(|g| g.get("owner"))
        .filter(|v| v.is_object())
        .ok_or_else(|| "远端节点尚未部署或缺少配置信息，无法同步。".to_string())?;
    let remote_cfg = owner
        .get("config")
        .filter(|v| v.is_object())
        .ok_or_else(|| "远端节点缺少配置对象。".to_string())?;

    let local_cid = crate::backup::load_authority(ws).map(|a| a.device_id);
    let state_view = compute_remote_state(&spec, Some(&obs), local_cid.as_deref());
    let key_changed = state_view["remoteDrift"]["serverKeyChanged"].as_bool().unwrap_or(false);
    if key_changed && !accept_server_key_change {
        return Err("远端服务端公钥已发生变化，请勾选核实确认后再同步到本地。".to_string());
    }

    let remote_proto = remote_cfg
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("wireguard")
        .to_string();

    {
        let obj = spec.as_object_mut().ok_or_else(|| "spec.json 格式异常".to_string())?;
        obj.insert("protocol".to_string(), json!(remote_proto));
        if let Some(p) = remote_cfg.get("listen_port").and_then(|v| v.as_u64()) {
            obj.insert("listen_port".to_string(), json!(p));
        }
        if let Some(cidr) = remote_cfg.get("source_cidr").and_then(|v| v.as_str()) {
            obj.insert("source_cidr".to_string(), json!(cidr));
        }
        if remote_proto == "vless-reality" {
            if let Some(sni) = remote_cfg.get("sni").and_then(|v| v.as_str()) {
                obj.insert("sni".to_string(), json!(sni));
            }
            if let Some(pub_k) = remote_cfg.get("reality_public_key").and_then(|v| v.as_str()) {
                obj.insert("reality_public_key".to_string(), json!(pub_k));
            }
            if let Some(sid) = remote_cfg.get("reality_short_id").and_then(|v| v.as_str()) {
                obj.insert("reality_short_id".to_string(), json!(sid));
            }
            let flow = remote_cfg
                .get("flow")
                .and_then(|v| v.as_str())
                .unwrap_or("xtls-rprx-vision");
            obj.insert("flow".to_string(), json!(flow));
        } else if remote_proto == "hysteria2" {
            if let Some(sni) = remote_cfg.get("sni").and_then(|v| v.as_str()) {
                obj.insert("sni".to_string(), json!(sni));
            }
            if let Some(skip) = remote_cfg.get("skip_cert_verify").and_then(|v| v.as_bool()) {
                obj.insert("skip_cert_verify".to_string(), json!(skip));
            }
        } else if remote_proto == "wireguard" {
            if let Some(srv_pub) = remote_cfg.get("server_public_key").and_then(|v| v.as_str()) {
                obj.insert("server_public_key".to_string(), json!(srv_pub));
            }
            if let Some(srv_addr) = remote_cfg.get("server_address").and_then(|v| v.as_str()) {
                obj.insert("server_address".to_string(), json!(srv_addr));
            }
            if let Some(egress) = remote_cfg.get("ipv4_egress").and_then(|v| v.as_bool()) {
                obj.insert("ipv4_egress".to_string(), json!(egress));
            }
            obj.insert("sni".to_string(), json!(""));
        }
    }

    // Ensure local client credential matches target protocol
    if remote_proto == "vless-reality" {
        let need_uuid = spec
            .get("client_key_ref")
            .and_then(|v| v.get("kind"))
            .and_then(|v| v.as_str())
            != Some("vless-uuid");
        if need_uuid {
            let client_uuid = Uuid::new_v4().to_string();
            let client_ref = SecretRef {
                logical_key_id: format!("{node_id}-uuid"),
                version: 1,
                kind: "vless-uuid".to_string(),
                fingerprint: None,
                custody: "local".to_string(),
            };
            store.put_active(&client_ref, client_uuid.as_bytes())?;
            spec.as_object_mut()
                .expect("obj")
                .insert("client_key_ref".to_string(), serde_json::to_value(&client_ref).map_err(|e| e.to_string())?);
        }
    } else if remote_proto == "hysteria2" {
        let need_pw = spec
            .get("client_key_ref")
            .and_then(|v| v.get("kind"))
            .and_then(|v| v.as_str())
            != Some("hysteria2-password");
        if need_pw {
            let pw = Uuid::new_v4().simple().to_string();
            let client_ref = SecretRef {
                logical_key_id: format!("{node_id}-hy2pw"),
                version: 1,
                kind: "hysteria2-password".to_string(),
                fingerprint: None,
                custody: "local".to_string(),
            };
            store.put_active(&client_ref, pw.as_bytes())?;
            spec.as_object_mut()
                .expect("obj")
                .insert("client_key_ref".to_string(), serde_json::to_value(&client_ref).map_err(|e| e.to_string())?);
        }
    } else if remote_proto == "wireguard" {
        let need_wg = spec
            .get("client_key_ref")
            .and_then(|v| v.get("kind"))
            .and_then(|v| v.as_str())
            != Some("wireguard-client-private-key");
        if need_wg {
            spec.as_object_mut().expect("obj").remove("client_key_ref");
            atomic_write_json(&spec_path, &spec)?;
            spec = ensure_wg_desktop_client_key(ws, store, node_id)?;
        }
        let srv_addr = spec
            .get("server_address")
            .and_then(|v| v.as_str())
            .unwrap_or("10.203.219.1/24");
        let srv_prefix = srv_addr.split('.').take(3).collect::<Vec<_>>().join(".");
        let cur_peer = spec.get("peer_address").and_then(|v| v.as_str()).unwrap_or("");
        let my_pk = spec.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or("");
        let mut remote_other_ips: Vec<String> = Vec::new();
        if let Some(peers) = remote_cfg.get("peers").and_then(|v| v.as_array()) {
            for p in peers {
                if p.get("public_key").and_then(|v| v.as_str()) != Some(my_pk) {
                    if let Some(ip) = p.get("allowed_ips").and_then(|v| v.as_str()) {
                        remote_other_ips.push(ip.to_string());
                    }
                }
            }
        }
        let same_subnet = !srv_prefix.is_empty() && cur_peer.starts_with(&format!("{srv_prefix}."));
        let collides = remote_other_ips.iter().any(|ip| ip == cur_peer);
        if !same_subnet || collides {
            let next_ip = crate::devices::allocate_wg_ip_for_subnet(srv_addr, &remote_other_ips);
            spec.as_object_mut()
                .expect("obj")
                .insert("peer_address".to_string(), json!(next_ip));
        }
    }

    atomic_write_json(&spec_path, &spec)?;
    Ok(spec)
}

/// Pins server-generated public keys & tunnel addresses back into local `spec.json` after successful apply.
pub fn pin_applied_server_public_fields(ws: &Path, node_id: &str, observed_after: &Value, overwrite_existing: bool) -> Result<(), String> {
    let spec_path = ws.join("nodes").join(node_id).join("spec.json");
    let Some(mut spec) = read_json_optional(&spec_path) else {
        return Ok(());
    };
    let Some(remote_cfg) = observed_after
        .get("owner")
        .and_then(|ow| ow.get("config"))
        .filter(|v| v.is_object())
    else {
        return Ok(());
    };
    let mut changed = false;
    let proto = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard").to_string();
    if let Some(obj) = spec.as_object_mut() {
        if obj.remove("force_replace_pending").is_some() {
            changed = true;
        }
        if obj.remove("used_wg_ips").is_some() {
            changed = true;
        }
        if proto == "vless-reality" {
            for field in ["reality_public_key", "reality_short_id"] {
                let remote_val = remote_cfg.get(field).and_then(|v| v.as_str()).unwrap_or("");
                let local_val = obj.get(field).and_then(|v| v.as_str()).unwrap_or("");
                if !remote_val.is_empty() && (local_val.is_empty() || overwrite_existing) && local_val != remote_val {
                    obj.insert(field.to_string(), json!(remote_val));
                    changed = true;
                }
            }
        } else if proto == "wireguard" {
            let remote_srv_pub = remote_cfg.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
            let local_srv_pub = obj.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
            if !remote_srv_pub.is_empty() && (local_srv_pub.is_empty() || overwrite_existing) && local_srv_pub != remote_srv_pub {
                obj.insert("server_public_key".to_string(), json!(remote_srv_pub));
                changed = true;
            }
        }
    }
    if changed {
        atomic_write_json(&spec_path, &spec)?;
    }
    Ok(())
}

pub fn update_node_in_workspace(
    ws: &Path,
    store: &LocalSecretStore,
    node_id: &str,
    payload: &UpdateNodePayload,
) -> Result<(Value, bool), String> {
    let spec_path = ws.join("nodes").join(node_id).join("spec.json");
    let mut spec = read_json_optional(&spec_path)
        .ok_or_else(|| format!("未找到节点 {node_id} 的规格文件。"))?;
    let obj = spec.as_object_mut().ok_or_else(|| "spec.json 格式异常".to_string())?;

    let mut remote_changed = false;
    if let Some(ip) = payload.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if obj.get("endpoint").and_then(|v| v.as_str()) != Some(ip) {
            remote_changed = true;
        }
        obj.insert("endpoint".to_string(), json!(ip));
    }
    if let Some(sni) = payload.sni.as_deref() {
        let trimmed = sni.trim();
        if obj.get("sni").and_then(|v| v.as_str()).unwrap_or("") != trimmed {
            remote_changed = true;
        }
        obj.insert("sni".to_string(), json!(trimmed));
    }
    if let Some(port) = payload.port {
        if obj.get("listen_port").and_then(|v| v.as_u64()) != Some(port as u64) {
            remote_changed = true;
        }
        obj.insert("listen_port".to_string(), json!(port));
    }
    if let Some(ssh_user) = payload.ssh_user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("ssh_user".to_string(), json!(ssh_user));
    }
    if let Some(ssh_port) = payload.ssh_port {
        obj.insert("ssh_port".to_string(), json!(ssh_port));
    }
    if let Some(ssh_key_path) = payload.ssh_key_path.as_deref() {
        obj.insert("ssh_key_path".to_string(), json!(ssh_key_path.trim()));
    }
    if let Some(mode_raw) = payload.ssh_auth_mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let auth_mode = match mode_raw {
            "managed-key" => "managed-key",
            "custom-key" => "custom-key",
            "password" => "password",
            other => return Err(format!("不支持的 SSH 登录方式：{other}")),
        };
        obj.insert("ssh_auth_mode".to_string(), json!(auth_mode));
        match auth_mode {
            "managed-key" => {
                obj.insert("ssh_user".to_string(), json!("pvm"));
                obj.insert("ssh_key_path".to_string(), json!(""));
                if let Some(old_val) = obj.remove("ssh_password_ref") {
                    if let Ok(old_ref) = serde_json::from_value::<SecretRef>(old_val) {
                        let _ = store.revoke(&old_ref);
                    }
                }
            }
            "custom-key" => {
                let kp = obj.get("ssh_key_path").and_then(|v| v.as_str()).unwrap_or("").trim();
                if kp.is_empty() {
                    return Err("独立私钥模式请填写 SSH 私钥文件路径。".to_string());
                }
                if let Some(old_val) = obj.remove("ssh_password_ref") {
                    if let Ok(old_ref) = serde_json::from_value::<SecretRef>(old_val) {
                        let _ = store.revoke(&old_ref);
                    }
                }
            }
            "password" => {
                obj.insert("ssh_key_path".to_string(), json!(""));
                if let Some(pwd) = payload.ssh_password.as_deref().filter(|s| !s.is_empty()) {
                    let prev_ver = obj
                        .get("ssh_password_ref")
                        .and_then(|v| serde_json::from_value::<SecretRef>(v.clone()).ok())
                        .inspect(|r| {
                            let _ = store.revoke(r);
                        })
                        .map(|r| r.version)
                        .unwrap_or(0);
                    let pwd_ref = SecretRef {
                        logical_key_id: format!("{node_id}-ssh-password"),
                        version: prev_ver + 1,
                        kind: "ssh-password".to_string(),
                        fingerprint: None,
                        custody: "local".to_string(),
                    };
                    store.put_active(&pwd_ref, pwd.as_bytes())?;
                    obj.insert(
                        "ssh_password_ref".to_string(),
                        serde_json::to_value(&pwd_ref).map_err(|e| e.to_string())?,
                    );
                } else if !obj.get("ssh_password_ref").is_some_and(|v| !v.is_null()) {
                    return Err("账号密码模式请填写 SSH 登录密码。".to_string());
                }
            }
            _ => {}
        }
    } else if let Some(pwd) = payload.ssh_password.as_deref().filter(|s| !s.is_empty()) {
        let prev_ver = obj
            .get("ssh_password_ref")
            .and_then(|v| serde_json::from_value::<SecretRef>(v.clone()).ok())
            .inspect(|r| {
                let _ = store.revoke(r);
            })
            .map(|r| r.version)
            .unwrap_or(0);
        let pwd_ref = SecretRef {
            logical_key_id: format!("{node_id}-ssh-password"),
            version: prev_ver + 1,
            kind: "ssh-password".to_string(),
            fingerprint: None,
            custody: "local".to_string(),
        };
        store.put_active(&pwd_ref, pwd.as_bytes())?;
        obj.insert(
            "ssh_password_ref".to_string(),
            serde_json::to_value(&pwd_ref).map_err(|e| e.to_string())?,
        );
    }
    if let Some(group) = payload.group.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("group".to_string(), json!(group));
    }
    if let Some(provider) = payload.provider.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("provider".to_string(), json!(provider));
    }
    if let Some(region) = payload.region.as_deref().map(str::trim) {
        obj.insert("region".to_string(), json!(region));
    }
    if let Some(cidr) = payload.source_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if obj.get("source_cidr").and_then(|v| v.as_str()) != Some(cidr) {
            remote_changed = true;
        }
        obj.insert("source_cidr".to_string(), json!(cidr));
    }
    if let Some(snat) = payload.snat {
        if obj.get("ipv4_egress").and_then(|v| v.as_bool()) != Some(snat) {
            remote_changed = true;
        }
        obj.insert("ipv4_egress".to_string(), json!(snat));
    }
    if let Some(hk) = payload.host_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("host_key".to_string(), json!(hk));
    }

    if remote_changed {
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
    Ok((spec, remote_changed))
}

pub fn delete_node_in_workspace(
    ws: &Path,
    store: &LocalSecretStore,
    node_id: &str,
) -> Result<(), String> {
    let journal_path = ws.join("nodes-attempts.sqlite3");
    if journal_path.exists() {
        let status = NodeJournal::new(&journal_path).status(Some(node_id))?;
        if status.values().any(|s| s == "pending") {
            return Err("该节点存在未结清的执行记录，无法直接删除；请先完成只读观测并对账。".to_string());
        }
    }
    let node_dir = ws.join("nodes").join(node_id);
    if !node_dir.is_dir() {
        return Err(format!("未找到节点 {node_id}。"));
    }
    if let Some(spec) = read_json_optional(&node_dir.join("spec.json")) {
        for key_field in ["secret_ref", "client_key_ref", "ssh_password_ref"] {
            if let Some(val) = spec.get(key_field) {
                if let Ok(secret_ref) = serde_json::from_value::<SecretRef>(val.clone()) {
                    let _ = store.revoke(&secret_ref);
                }
            }
        }
    }
    crate::devices::remove_node_from_devices(ws, node_id);
    std::fs::remove_dir_all(&node_dir).map_err(|e| format!("删除节点目录失败: {e}"))
}

pub fn format_unix_short(ts: u64) -> String {
    if ts == 0 {
        return String::new();
    }
    // Pure std UTC YYYY-MM-DD HH:MM formatting (civil date from days since epoch).
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

pub fn compute_plan_diffs(spec: &Value, obs: &Value, action: &str) -> Vec<Value> {
    let mut diffs = Vec::new();
    let guest = obs.get("guest").unwrap_or(&Value::Null);
    let owner = guest.get("owner").filter(|v| v.is_object());
    let owner_cfg = owner.and_then(|o| o.get("config"));
    let owner_node_id = owner
        .and_then(|o| o.get("node_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let port_listening = guest
        .get("port_listening")
        .or_else(|| guest.get("udp_port_listening"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let desired_node = spec.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    let desired_proto = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let desired_port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
    let desired_sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("");
    let desired_cidr = spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0");
    let desired_snat = spec.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true);
    let desired_rev = spec.get("revision").and_then(|v| v.as_str()).unwrap_or("");
    let desired_devices_digest = spec.get("devices_digest").and_then(|v| v.as_str()).unwrap_or("");

    if action == "uninstall" {
        diffs.push(json!({
            "field": "remote.service",
            "before": if port_listening { format!("running ({desired_proto}:{desired_port})") } else if owner.is_some() { "installed (stopped)".to_string() } else { "not installed".to_string() },
            "after": "stopped & removed",
        }));
        diffs.push(json!({
            "field": "remote.firewall",
            "before": if owner.is_some() { format!("nftables ({desired_cidr})") } else { "(none)".to_string() },
            "after": "table purged",
        }));
        diffs.push(json!({
            "field": "remote.owner",
            "before": if owner_node_id.is_empty() { "(unmanaged)" } else { owner_node_id },
            "after": "(cleared)",
        }));
        return diffs;
    }

    if action == "rotate-server-key" {
        diffs.push(json!({
            "field": "server.identity_key",
            "before": "current VPS keypair",
            "after": "new VPS-generated keypair (R3)",
        }));
    }

    if action == "revoke-remote" {
        diffs.push(json!({
            "field": "remote.credentials",
            "before": "active remote partition/credential",
            "after": "revoked on VPS (R3)",
        }));
    }

    if owner_node_id != desired_node {
        diffs.push(json!({
            "field": "remote.owner",
            "before": if owner_node_id.is_empty() { "(unmanaged)" } else { owner_node_id },
            "after": desired_node,
        }));
    }

    let obs_rev = owner_cfg
        .and_then(|c| c.get("revision"))
        .or_else(|| owner.and_then(|o| o.get("revision")))
        .and_then(|v| v.as_str())
        .unwrap_or("(none)");
    if !desired_rev.is_empty() && obs_rev != desired_rev {
        diffs.push(json!({
            "field": "desired.revision",
            "before": obs_rev,
            "after": desired_rev,
        }));
    }

    let obs_proto = owner_cfg
        .and_then(|c| c.get("protocol"))
        .and_then(|v| v.as_str())
        .unwrap_or("(none)");
    if obs_proto != desired_proto {
        diffs.push(json!({
            "field": "transport.protocol",
            "before": obs_proto,
            "after": desired_proto,
        }));
    }

    let obs_port = owner_cfg
        .and_then(|c| c.get("listen_port"))
        .and_then(|v| v.as_u64())
        .map(|p| p.to_string())
        .unwrap_or_else(|| "(none)".to_string());
    if obs_port != desired_port.to_string() {
        diffs.push(json!({
            "field": "transport.listen_port",
            "before": obs_port,
            "after": desired_port.to_string(),
        }));
    }

    if desired_proto != "wireguard" {
        let obs_sni = owner_cfg
            .and_then(|c| c.get("sni"))
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        if obs_sni != desired_sni {
            diffs.push(json!({
                "field": "tls.sni",
                "before": obs_sni,
                "after": if desired_sni.is_empty() { "(none)" } else { desired_sni },
            }));
        }
    }

    let obs_cidr = owner_cfg
        .and_then(|c| c.get("source_cidr"))
        .and_then(|v| v.as_str())
        .unwrap_or("(none)");
    if obs_cidr != desired_cidr {
        diffs.push(json!({
            "field": "firewall.source_cidr",
            "before": obs_cidr,
            "after": desired_cidr,
        }));
    }

    if desired_proto == "wireguard" {
        let obs_snat = owner_cfg
            .and_then(|c| c.get("ipv4_egress"))
            .and_then(|v| v.as_bool())
            .map(|b| if b { "enabled" } else { "disabled" })
            .unwrap_or("(none)");
        let next_snat = if desired_snat { "enabled" } else { "disabled" };
        if obs_snat != next_snat {
            diffs.push(json!({
                "field": "firewall.ipv4_snat",
                "before": obs_snat,
                "after": next_snat,
            }));
        }
    }

    let obs_users_hash = owner_cfg
        .and_then(|c| c.get("users_hash").or_else(|| c.get("peers_hash")))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !desired_devices_digest.is_empty() && obs_users_hash != desired_devices_digest {
        diffs.push(json!({
            "field": "devices.credentials",
            "before": if obs_users_hash.is_empty() { "default" } else { &obs_users_hash[..12.min(obs_users_hash.len())] },
            "after": &desired_devices_digest[..12.min(desired_devices_digest.len())],
        }));
    }

    if !port_listening {
        diffs.push(json!({
            "field": "service.listening",
            "before": "inactive",
            "after": format!("active (:{desired_port})"),
        }));
    }

    if diffs.is_empty() {
        diffs.push(json!({
            "field": "reconcile.state",
            "before": "converged",
            "after": format!("re-verify ({desired_rev})"),
        }));
    }
    diffs
}

#[derive(Debug, Clone, Default)]
pub struct PlanRequestOptions {
    pub action: String,
    pub force_replace: bool,
    pub revoke_controllers: Vec<String>,
    pub revoke_credential_ids: Vec<String>,
}

pub fn build_immutable_plan(
    ws: &Path,
    node_id: &str,
    action: &str,
    impl_digest: &str,
) -> Result<Value, String> {
    build_immutable_plan_with_options(
        ws,
        node_id,
        PlanRequestOptions {
            action: action.to_string(),
            ..Default::default()
        },
        impl_digest,
    )
}

pub fn build_immutable_plan_with_options(
    ws: &Path,
    node_id: &str,
    opts: PlanRequestOptions,
    impl_digest: &str,
) -> Result<Value, String> {
    let action = opts.action.trim();
    if !matches!(action, "install" | "uninstall" | "rotate-server-key" | "revoke-remote") {
        return Err("不支持的计划操作类型。".to_string());
    }
    if action == "revoke-remote" && opts.revoke_controllers.is_empty() && opts.revoke_credential_ids.is_empty() {
        return Err("请指定要从远端吊销的控制端或设备凭据。".to_string());
    }
    let journal_path = ws.join("nodes-attempts.sqlite3");
    if journal_path.exists() {
        let status = NodeJournal::new(&journal_path).status(Some(node_id))?;
        if status.values().any(|s| s == "pending") {
            return Err("门禁处于锁定状态，请先完成只读复采对账。".to_string());
        }
    }
    let node_dir = ws.join("nodes").join(node_id);
    let spec = read_json_optional(&node_dir.join("spec.json"))
        .ok_or_else(|| format!("未找到节点 {node_id} 规格文件。"))?;
    let obs = read_json_optional(&node_dir.join("observation.json"))
        .ok_or_else(|| "请先执行一次只读观测后再生成计划。".to_string())?;
    let observed_at = obs
        .get("observed_at")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "观测时间戳缺失，请重新执行只读观测。".to_string())?;
    let now = unix_now();
    if now > observed_at + OBSERVATION_TTL {
        return Err("观测基线已过期（超过 15 分钟），请先执行只读观测。".to_string());
    }

    let local_cid = crate::backup::load_authority(ws).map(|a| a.device_id);
    let remote_state = compute_remote_state(&spec, Some(&obs), local_cid.as_deref());
    let other_controller_count = remote_state["otherControllerCount"].as_u64().unwrap_or(0);
    let mut affected_controllers: Vec<String> = Vec::new();
    let mut affected_credential_count: u64 = 0;
    if let Some(arr) = remote_state["remoteControllers"].as_array() {
        for c in arr {
            if !c["isSelf"].as_bool().unwrap_or(false) {
                let lbl = c["label"].as_str().unwrap_or("其他控制端").to_string();
                let cnt = c["credentialCount"].as_u64().unwrap_or(0);
                affected_controllers.push(lbl);
                affected_credential_count += cnt;
            }
        }
    }

    let remote_proto = obs
        .get("guest")
        .and_then(|g| g.get("owner"))
        .and_then(|ow| ow.get("config"))
        .and_then(|c| c.get("protocol"))
        .and_then(|v| v.as_str());
    let desired_proto = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let is_protocol_switch = remote_proto.is_some_and(|rp| rp != desired_proto);
    let effective_force_replace =
        opts.force_replace || spec.get("force_replace_pending").and_then(|v| v.as_bool()).unwrap_or(false);
    let rotate_server_key = action == "rotate-server-key";
    let is_destructive = action == "uninstall"
        || rotate_server_key
        || action == "revoke-remote"
        || effective_force_replace
        || is_protocol_switch;

    let risk = if is_destructive { "R3" } else { "R2" };
    let requires_r3_confirm = is_destructive
        && (other_controller_count > 0 || rotate_server_key || action == "revoke-remote" || effective_force_replace);

    let r3_warning = if !requires_r3_confirm {
        String::new()
    } else if action == "uninstall" {
        format!(
            "远端 VPS 仍有其他 {other_controller_count} 台控制端（{}，共 {affected_credential_count} 个凭据）在使用此服务，卸载将导致全部设备立即断连。",
            affected_controllers.join("、")
        )
    } else if rotate_server_key {
        if other_controller_count > 0 {
            format!(
                "轮换服务端身份密钥后，除本机外其余 {other_controller_count} 台控制端（{}）及旧手机配置将需要重新同步或重导配置。",
                affected_controllers.join("、")
            )
        } else {
            "轮换服务端身份密钥后，已签发的手机/第三方客户端配置需要重新导出或扫码导入。".to_string()
        }
    } else if action == "revoke-remote" {
        format!(
            "将从远端 VPS 永久吊销指定的外部控制端/设备凭据（涉及：{}），被吊销端将立即无法连通。",
            if opts.revoke_controllers.is_empty() {
                opts.revoke_credential_ids.join(", ")
            } else {
                opts.revoke_controllers.join(", ")
            }
        )
    } else if effective_force_replace {
        format!(
            "强制覆盖重部署将清空远端现有配置与密钥（当前存在 {other_controller_count} 台其他控制端：{}），对方将全部断连。",
            if affected_controllers.is_empty() { "存量部署".to_string() } else { affected_controllers.join("、") }
        )
    } else {
        format!(
            "切换协议将重建远端服务并中断其他 {other_controller_count} 台控制端（{}）及 {affected_credential_count} 个凭据的连接。",
            affected_controllers.join("、")
        )
    };

    let payload = json!({
        "schema": 1,
        "action": action,
        "spec": spec,
        "observation": obs,
        "expires_at": observed_at + OBSERVATION_TTL,
        "implementation_digest": impl_digest,
        "risk": risk,
        "requires_r3_confirm": requires_r3_confirm,
        "r3_warning": r3_warning,
        "affected_controllers": affected_controllers,
        "affected_credential_count": affected_credential_count,
        "force_replace": effective_force_replace,
        "rotate_server_key": rotate_server_key,
        "revoke_controllers": opts.revoke_controllers,
        "revoke_credential_ids": opts.revoke_credential_ids,
    });
    let digest = sha256_hex(canonical_json(&payload).as_bytes());
    let mut diffs = compute_plan_diffs(&payload["spec"], &payload["observation"], action);
    if effective_force_replace {
        diffs.push(json!({
            "field": "remote.mode",
            "before": "preserve existing partitions",
            "after": "force replace (R3 purge & redeploy)",
        }));
    }
    if other_controller_count > 0 && action == "install" && !effective_force_replace && !is_protocol_switch {
        diffs.push(json!({
            "field": "remote.partitions",
            "before": format!("{other_controller_count} other controller(s) active"),
            "after": "preserved (controller-partitioned merge)",
        }));
    }
    if !opts.revoke_controllers.is_empty() || !opts.revoke_credential_ids.is_empty() {
        diffs.push(json!({
            "field": "remote.revoke",
            "before": "active",
            "after": format!(
                "controllers=[{}], creds=[{}]",
                opts.revoke_controllers.join(","),
                opts.revoke_credential_ids.join(",")
            ),
        }));
    }

    let mut plan = payload;
    let obj = plan.as_object_mut().expect("object");
    obj.insert("digest".to_string(), json!(digest));
    obj.insert("created_at".to_string(), json!(now));
    obj.insert("diffs".to_string(), json!(diffs));
    atomic_write_json(&node_dir.join(format!("plan-{digest}.json")), &plan)?;
    Ok(plan)
}
