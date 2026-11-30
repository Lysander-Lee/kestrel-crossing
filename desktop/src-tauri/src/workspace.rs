use crate::journal::NodeJournal;
use crate::secrets::{generate_reality_keypair, LocalSecretStore, SecretRef};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const OBSERVATION_TTL: u64 = 900;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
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
                .and_then(|g| g.get("port_listening"))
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

            let is_blocked = blocked_node_id.as_deref() == Some(node_id.as_str());
            let status = if is_blocked {
                "blocked"
            } else if port_listening && owner_matches {
                "ok"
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
                let prev_owner = plan_obj
                    .get("observation")
                    .and_then(|o| o.get("guest"))
                    .and_then(|g| g.get("owner"))
                    .and_then(|ow| ow.get("node_id"))
                    .and_then(|v| v.as_str())
                    .filter(|id| !id.is_empty() && *id != node_id.as_str());
                let summary = if action == "uninstall" {
                    match prev_owner {
                        Some(prev) => format!("卸载回收 {node_id}（清理远端 {prev}）"),
                        None if rev.is_empty() => format!("卸载回收 {node_id} ({proto})"),
                        None => format!("卸载回收 {node_id} ({proto} · r{rev})"),
                    }
                } else {
                    match prev_owner {
                        Some(prev) if rev.is_empty() => {
                            format!("接管部署 {node_id}（替换远端 {prev} · {proto}）")
                        }
                        Some(prev) => {
                            format!("接管部署 {node_id}（替换远端 {prev} · {proto} · r{rev}）")
                        }
                        None if rev.is_empty() => format!("部署收敛 {node_id} ({proto})"),
                        None => format!("部署收敛 {node_id} ({proto} · r{rev})"),
                    }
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
                plans.push(json!({
                    "id": format!("{action}-{}", &digest[..8.min(digest.len())]),
                    "nodeId": node_id,
                    "nodeName": node_id,
                    "action": action,
                    "risk": if action == "uninstall" { "R3" } else { "R2" },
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
        "source_cidr": "0.0.0.0/0",
        "ipv4_egress": true,
        "provider": payload.provider.as_deref().unwrap_or("manual"),
        "region": payload.region.as_deref().unwrap_or(""),
        "group": payload.group.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("未分组"),
    });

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
        let (priv_bytes, pub_b64u) = generate_reality_keypair();
        let mut sid = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut sid);
        let short_id = hex::encode(sid);
        let client_uuid = Uuid::new_v4().to_string();

        let reality_ref = SecretRef {
            logical_key_id: format!("{node_id}-reality"),
            version: 1,
            kind: "reality-private-key".to_string(),
            fingerprint: None,
            custody: "local".to_string(),
        };
        let client_ref = SecretRef {
            logical_key_id: format!("{node_id}-uuid"),
            version: 1,
            kind: "vless-uuid".to_string(),
            fingerprint: None,
            custody: "local".to_string(),
        };
        store.put_active(&reality_ref, &*priv_bytes)?;
        store.put_active(&client_ref, client_uuid.as_bytes())?;

        let map = spec.as_object_mut().expect("object");
        map.insert("flow".to_string(), json!("xtls-rprx-vision"));
        map.insert("reality_public_key".to_string(), json!(pub_b64u));
        map.insert("reality_short_id".to_string(), json!(short_id));
        map.insert("secret_ref".to_string(), serde_json::to_value(&reality_ref).map_err(|e| e.to_string())?);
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
        let (srv_priv_b64, srv_pub_b64) = crate::devices::generate_ephemeral_wg_keypair();
        let (_def_peer_priv, def_peer_pub) = crate::devices::generate_ephemeral_wg_keypair();
        let srv_priv_bytes = STANDARD
            .decode(srv_priv_b64.as_str())
            .map_err(|_| "生成 WireGuard 服务端私钥失败。".to_string())?;
        let srv_ref = SecretRef {
            logical_key_id: format!("{node_id}-wg-server"),
            version: 1,
            kind: "wireguard-server-private-key".to_string(),
            fingerprint: Some(srv_pub_b64.clone()),
            custody: "local".to_string(),
        };
        store.put_active(&srv_ref, &srv_priv_bytes)?;
        let mut octet_byte = [0u8; 1];
        rand::thread_rng().fill_bytes(&mut octet_byte);
        let subnet_octet = 10u8 + (octet_byte[0] % 220);
        let map = spec.as_object_mut().expect("object");
        map.insert("server_address".to_string(), json!(format!("10.203.{subnet_octet}.1/24")));
        map.insert("peer_address".to_string(), json!(format!("10.203.{subnet_octet}.2/32")));
        map.insert("server_public_key".to_string(), json!(srv_pub_b64));
        map.insert("peer_public_key".to_string(), json!(def_peer_pub));
        map.insert("secret_ref".to_string(), serde_json::to_value(&srv_ref).map_err(|e| e.to_string())?);
    } else {
        return Err(format!("暂不支持协议 {protocol}。"));
    }

    atomic_write_json(&node_dir.join("spec.json"), &spec)?;
    Ok(spec)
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

    if owner_node_id != desired_node {
        diffs.push(json!({
            "field": "remote.owner",
            "before": if owner_node_id.is_empty() { "(unmanaged)" } else { owner_node_id },
            "after": desired_node,
        }));
    }

    let obs_rev = owner
        .and_then(|o| o.get("revision"))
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

pub fn build_immutable_plan(
    ws: &Path,
    node_id: &str,
    action: &str,
    impl_digest: &str,
) -> Result<Value, String> {
    if action != "install" && action != "uninstall" {
        return Err("不支持的计划操作类型。".to_string());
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

    let payload = json!({
        "schema": 1,
        "action": action,
        "spec": spec,
        "observation": obs,
        "expires_at": observed_at + OBSERVATION_TTL,
        "implementation_digest": impl_digest,
    });
    let digest = sha256_hex(canonical_json(&payload).as_bytes());
    let diffs = compute_plan_diffs(&payload["spec"], &payload["observation"], action);
    let mut plan = payload;
    let obj = plan.as_object_mut().expect("object");
    obj.insert("digest".to_string(), json!(digest));
    obj.insert("created_at".to_string(), json!(now));
    obj.insert("diffs".to_string(), json!(diffs));
    atomic_write_json(&node_dir.join(format!("plan-{digest}.json")), &plan)?;
    Ok(plan)
}
