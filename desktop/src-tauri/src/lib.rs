pub mod clash;
pub mod journal;
pub mod probe;
pub mod remote_scripts;
pub mod secrets;
pub mod ssh;
pub mod sub_server;
pub mod updater;
pub mod workspace;

use clash::render_clash_profile;
use journal::NodeJournal;
use probe::{probe_node_async, save_probe_result};
use secrets::{LocalSecretStore, SecretRef};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use sub_server::SubscriptionManager;
use tauri::State;
use workspace::{
    atomic_write_json, build_immutable_plan, canonical_json, create_node_in_workspace,
    delete_node_in_workspace, load_settings, load_workspace_snapshot, lookup_ip_metadata,
    read_json_optional, save_settings, update_node_in_workspace, CreateNodePayload,
    UpdateNodePayload, WorkspaceSnapshot,
};

pub struct AppState {
    workspace: PathBuf,
    logs: Mutex<Vec<Value>>,
    sub: SubscriptionManager,
}

impl AppState {
    fn new(workspace: PathBuf) -> Self {
        Self {
            workspace,
            logs: Mutex::new(vec![json!({
                "ts": "--:--:--",
                "level": "INFO",
                "source": "tauri",
                "msg": "Tauri 2 Rust 控制面已就绪，正在管理本地工作区与系统安全存储"
            })]),
            sub: SubscriptionManager::new(),
        }
    }

    fn append_log(&self, level: &str, source: &str, msg: impl Into<String>) {
        if let Ok(mut guard) = self.logs.lock() {
            guard.insert(
                0,
                json!({
                    "ts": "刚刚",
                    "level": level,
                    "source": source,
                    "msg": msg.into()
                }),
            );
            guard.truncate(80);
        }
    }

    fn snapshot(&self) -> Result<WorkspaceSnapshot, String> {
        let guard = self.logs.lock().map_err(|_| "logs lock poisoned".to_string())?;
        load_workspace_snapshot(&self.workspace, &guard, self.sub.status())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn default_workspace_path() -> PathBuf {
    if let Ok(custom) = std::env::var("PVM_WORKSPACE") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home).join(".pvm-workspace");
    }
    PathBuf::from(".pvm-workspace")
}

fn find_plan_path(ws: &Path, digest: &str) -> Result<PathBuf, String> {
    if digest.is_empty() || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("计划摘要格式非法。".to_string());
    }
    let nodes_dir = ws.join("nodes");
    if let Ok(entries) = std::fs::read_dir(nodes_dir) {
        for entry in entries.filter_map(Result::ok) {
            let candidate = entry.path().join(format!("plan-{digest}.json"));
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!("未找到计划摘要 {digest} 对应的不可变计划文件。"))
}

fn url_decode(raw: &str) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query_params(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn build_client_links(sub_url: &str) -> Value {
    let encoded: String = sub_url
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let clash_uri = format!("clash://install-config?url={encoded}&name=Personal%20VPN%20Manager");
    let singbox_uri = format!("sing-box://import-remote-profile?url={encoded}#Personal%20VPN%20Manager");
    json!({
        "clash-verge": clash_uri,
        "flclash": clash_uri,
        "clash-mi": clash_uri,
        "hiddify": singbox_uri,
        "sing-box": singbox_uri,
    })
}

async fn handle_create_node(state: &AppState, body: Value) -> Result<Value, String> {
    let mut payload: CreateNodePayload =
        serde_json::from_value(body.clone()).map_err(|e| format!("节点参数格式有误: {e}"))?;
    let fetch_hk = body.get("fetch_host_key").and_then(|v| v.as_bool()).unwrap_or(false);
    if fetch_hk && payload.host_key.as_deref().map(str::trim).unwrap_or("").is_empty() {
        let port = payload.ssh_port.unwrap_or(22);
        if let Ok(res) = ssh::scan_host_key(&payload.ip, port).await {
            payload.host_key = res.get("host_key").and_then(|v| v.as_str()).map(ToOwned::to_owned);
        }
    }
    let store = LocalSecretStore::open_default()?;
    let spec = create_node_in_workspace(&state.workspace, &store, &payload)?;
    let node_id = spec["node_id"].as_str().unwrap_or(&payload.name).to_string();
    state.append_log("OK", "nodes", format!("新增节点 {node_id}（{}）", payload.protocol));
    Ok(json!({ "ok": true, "node": { "id": node_id, "spec": spec }, "workspace": state.snapshot()? }))
}

async fn handle_update_node(state: &AppState, node_id: String, body: Value) -> Result<Value, String> {
    let payload: UpdateNodePayload =
        serde_json::from_value(body).map_err(|e| format!("更新参数格式有误: {e}"))?;
    let store = LocalSecretStore::open_default()?;
    let (spec, remote_changed) = update_node_in_workspace(&state.workspace, &store, &node_id, &payload)?;
    state.append_log(
        "INFO",
        "nodes",
        if remote_changed {
            format!("已原地更新节点 {node_id} 期望配置（{}）", spec["revision"].as_str().unwrap_or(""))
        } else {
            format!("已更新节点 {node_id} 分组或本地信息")
        },
    );
    Ok(json!({ "ok": true, "remote_changed": remote_changed, "node": spec, "workspace": state.snapshot()? }))
}

async fn handle_delete_node(state: &AppState, node_id: String) -> Result<Value, String> {
    let store = LocalSecretStore::open_default()?;
    delete_node_in_workspace(&state.workspace, &store, &node_id)?;
    state.append_log("WARN", "nodes", format!("已移除节点 {node_id} 并吊销本地秘密版本"));
    Ok(json!({ "ok": true, "deleted": node_id, "workspace": state.snapshot()? }))
}

async fn handle_observe_node(state: &AppState, node_id: String) -> Result<Value, String> {
    let node_dir = state.workspace.join("nodes").join(&node_id);
    let spec = read_json_optional(&node_dir.join("spec.json"))
        .ok_or_else(|| format!("未找到节点 {node_id} 规格文件。"))?;
    let store = LocalSecretStore::open_default()?;
    let ssh_auth = ssh::resolve_node_ssh_auth(&state.workspace, &store, &spec)?;

    let guest = match ssh::observe_remote(&spec, &ssh_auth).await {
        Ok(g) => g,
        Err(e) => {
            state.append_log("ERROR", "ssh", format!("{node_id} 只读观测失败：{e}"));
            return Err(e);
        }
    };

    let observation = json!({
        "observed_at": unix_now(),
        "guest": guest,
    });
    atomic_write_json(&node_dir.join("observation.json"), &observation)?;

    let journal = NodeJournal::new(state.workspace.join("nodes-attempts.sqlite3"));
    let reconciled = journal.reconcile_pending(&node_id, &guest)?;
    if reconciled > 0 {
        state.append_log(
            "OK",
            "gate",
            format!("{node_id} 只读复采完成：已核验远端实际状态，安全门禁恢复正常"),
        );
    }
    let port_up = guest.get("port_listening").and_then(|v| v.as_bool()).unwrap_or(false);
    let proto = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
    let remote_owner = guest
        .get("owner")
        .and_then(|ow| ow.get("node_id"))
        .and_then(|v| v.as_str())
        .filter(|id| !id.is_empty() && *id != node_id.as_str());
    let observe_msg = match remote_owner {
        Some(prev) => format!(
            "{node_id} ({proto}) 只读观测完成：检测到远端现有部署归属于 {prev}，生成并执行部署计划即可自动接管替换"
        ),
        None => format!(
            "{node_id} ({proto}) 只读观测完成：{}",
            if port_up {
                format!("端口 {port} 已监听")
            } else {
                format!("端口 {port} 待部署/未监听")
            }
        ),
    };
    state.append_log("OK", "ssh", observe_msg);
    Ok(json!({ "ok": true, "observation": observation, "workspace": state.snapshot()? }))
}

async fn handle_create_plan(state: &AppState, node_id: String, action: String) -> Result<Value, String> {
    let spec_path = state.workspace.join("nodes").join(&node_id).join("spec.json");
    let spec = read_json_optional(&spec_path).ok_or_else(|| format!("未找到节点 {node_id}。"))?;
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let impl_digest = ssh::implementation_digest_for(protocol);
    let plan = build_immutable_plan(&state.workspace, &node_id, &action, &impl_digest)?;
    let digest = plan.get("digest").and_then(|v| v.as_str()).unwrap_or("");
    state.append_log(
        "INFO",
        "reconcile",
        format!("已为 {node_id} ({protocol}) 生成不可变计划 {action}-{}", &digest[..8.min(digest.len())]),
    );
    Ok(json!({ "ok": true, "plan": plan, "workspace": state.snapshot()? }))
}

async fn handle_approve_execute(state: &AppState, plan_digest: String) -> Result<Value, String> {
    let plan_path = find_plan_path(&state.workspace, &plan_digest)?;
    let plan = read_json_optional(&plan_path).ok_or_else(|| "无法读取不可变计划文件。".to_string())?;
    let spec = plan.get("spec").cloned().ok_or_else(|| "计划缺少节点规格。".to_string())?;
    let node_id = spec
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "计划缺少 node_id。".to_string())?
        .to_string();
    let protocol = spec
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("wireguard")
        .to_string();
    let expires_at = plan.get("expires_at").and_then(|v| v.as_u64()).unwrap_or(0);
    let now = unix_now();
    if now >= expires_at {
        return Err("节点观测基线或计划已过期，请先重新执行只读观测。".to_string());
    }

    let expected_impl = plan
        .get("implementation_digest")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if ssh::implementation_digest_for(&protocol) != expected_impl {
        return Err("远端代理实现已变更，请重新生成计划。".to_string());
    }

    let journal = NodeJournal::new(state.workspace.join("nodes-attempts.sqlite3"));
    let approval = json!({
        "plan_digest": plan_digest,
        "node_id": node_id,
        "approved_at": now,
        "expires_at": (now + 300).min(expires_at),
    });
    journal.record_approval(&plan_digest, &node_id, &approval)?;

    let store = LocalSecretStore::open_default()?;
    let ssh_auth = ssh::resolve_node_ssh_auth(&state.workspace, &store, &spec)?;
    let actual_guest = ssh::observe_remote(&spec, &ssh_auth)
        .await
        .map_err(|e| format!("核验观测异常：{e}"))?;
    let baseline_guest = &plan["observation"]["guest"];
    if canonical_json(&actual_guest) != canonical_json(baseline_guest) {
        return Err("远端节点状态自上次观测后发生漂移，请重新生成计划。".to_string());
    }

    let action = plan.get("action").and_then(|v| v.as_str()).unwrap_or("install");
    let mut priv_key = None;
    let mut client_sec = None;
    if action == "install" {
        if protocol == "wireguard" || protocol == "vless-reality" {
            let sref: SecretRef = serde_json::from_value(spec["secret_ref"].clone())
                .map_err(|_| "节点缺少有效的服务端私钥引用。".to_string())?;
            priv_key = Some(store.get(&sref)?);
        }
        if protocol == "vless-reality" || protocol == "hysteria2" {
            let cref: SecretRef = serde_json::from_value(spec["client_key_ref"].clone())
                .map_err(|_| "节点缺少有效的客户端凭据引用。".to_string())?;
            client_sec = Some(store.get(&cref)?);
        }
    }

    journal.begin(&plan_digest, &node_id)?;
    let mutate_res: Result<(String, Value), String> = async {
        let outcome = ssh::mutate_remote(
            &plan,
            priv_key.as_deref().map(Vec::as_slice),
            client_sec.as_deref().map(Vec::as_slice),
            &ssh_auth,
        )
        .await?;
        let status = outcome
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if status != "applied" && status != "rolled_back" {
            return Err("远端返回了未确认的执行状态。".to_string());
        }
        let observed_after = ssh::observe_remote(&spec, &ssh_auth).await?;
        if canonical_json(&observed_after) != canonical_json(&outcome["baseline"]) {
            return Err("部署后只读观测与回执基线不一致。".to_string());
        }
        Ok((status, observed_after))
    }
    .await;

    match mutate_res {
        Ok((status, observed_after)) => {
            let _ = atomic_write_json(
                &state.workspace.join("nodes").join(&node_id).join("observation.json"),
                &json!({ "observed_at": unix_now(), "guest": observed_after }),
            );
            journal.finish(&plan_digest, &status)?;
            state.append_log(
                if status == "applied" { "OK" } else { "WARN" },
                "reconcile",
                format!("节点 {node_id} 计划 {} 执行结果：{status}", &plan_digest[..12.min(plan_digest.len())]),
            );
            Ok(json!({ "ok": true, "status": status, "workspace": state.snapshot()? }))
        }
        Err(err) => {
            state.append_log(
                "ERROR",
                "reconcile",
                format!("计划 {} 执行中止：{err}（已暂停写入，请只读复采）", &plan_digest[..12.min(plan_digest.len())]),
            );
            Err("Node outcome is unknown. Writes paused; obtain a fresh read-only observation.".to_string())
        }
    }
}

async fn handle_probe_nodes(state: &AppState, body: Value) -> Result<Value, String> {
    let single_node = body.get("node_id").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    let group_filter = body.get("group").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    let speed_test = body.get("speed_test").and_then(|v| v.as_bool()).unwrap_or(true);

    let store = LocalSecretStore::open_default()?;
    let target_ids: Vec<String> = if let Some(id) = single_node {
        vec![id.to_string()]
    } else {
        let mut list = Vec::new();
        let nodes_dir = state.workspace.join("nodes");
        for entry in std::fs::read_dir(nodes_dir).into_iter().flatten().filter_map(Result::ok) {
            if !entry.path().is_dir() {
                continue;
            }
            if let Some(target_g) = group_filter {
                if let Some(spec) = read_json_optional(&entry.path().join("spec.json")) {
                    let g = spec.get("group").and_then(|v| v.as_str()).unwrap_or("未分组");
                    if g != target_g {
                        continue;
                    }
                }
            }
            list.push(entry.file_name().to_string_lossy().to_string());
        }
        list.sort();
        list
    };

    let mut ok_count = 0usize;
    let mut failed_count = 0usize;
    let mut results = Vec::new();

    for nid in target_ids {
        let spec_path = state.workspace.join("nodes").join(&nid).join("spec.json");
        let raw = std::fs::read_to_string(&spec_path).map_err(|_| format!("未找到节点 {nid}。"))?;
        let spec: Value = serde_json::from_str(&raw).map_err(|e| format!("解析规格失败: {e}"))?;
        let ref_field = if spec.get("protocol").and_then(|v| v.as_str()) == Some("wireguard") {
            "secret_ref"
        } else {
            "client_key_ref"
        };
        let ref_val = spec
            .get(ref_field)
            .ok_or_else(|| format!("节点 {nid} 缺少本地凭据引用 {ref_field}。"))?;
        let secret_ref: SecretRef =
            serde_json::from_value(ref_val.clone()).map_err(|e| format!("凭据引用无效: {e}"))?;
        let client_secret = store.get(&secret_ref)?;

        let res = probe_node_async(&spec, &client_secret, speed_test).await?;
        save_probe_result(&state.workspace, &nid, &res)?;
        if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            ok_count += 1;
            let lat = res.get("latency_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let mbps = res.get("download_mbps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            state.append_log("OK", "probe", format!("{nid} 隔离测速通过：{lat} ms · {mbps:.2} Mbps"));
        } else {
            failed_count += 1;
            let err_msg = res.get("error").and_then(|v| v.as_str()).unwrap_or("未知错误");
            state.append_log("WARN", "probe", format!("{nid} 隔离测速失败：{err_msg}"));
        }
        results.push(res);
    }

    Ok(json!({
        "ok": failed_count == 0,
        "ok_count": ok_count,
        "failed_count": failed_count,
        "results": results,
        "workspace": state.snapshot()?,
    }))
}

#[tauri::command]
async fn api_dispatch(
    state: State<'_, AppState>,
    method: String,
    path: String,
    body: Option<Value>,
) -> Result<Value, String> {
    let m = method.trim().to_ascii_uppercase();
    let (route, query_str) = path.split_once('?').unwrap_or((&path, ""));
    let params = parse_query_params(query_str);
    let body_val = body.unwrap_or_else(|| json!({}));

    match (m.as_str(), route) {
        ("GET", "/api/v1/workspace") => serde_json::to_value(state.snapshot()?).map_err(|e| e.to_string()),
        ("GET", "/api/v1/subscription/status") => Ok(state.sub.status()),
        ("GET", "/api/v1/export/clash") => {
            let store = LocalSecretStore::open_default()?;
            let group = params.get("group").map(String::as_str);
            let strategy = params.get("strategy").map(String::as_str);
            let yaml = render_clash_profile(&state.workspace, &store, group, strategy)?;
            Ok(json!({ "ok": true, "yaml": yaml }))
        }
        ("POST", "/api/v1/nodes") => handle_create_node(&state, body_val).await,
        ("POST", "/api/v1/nodes/probe") => handle_probe_nodes(&state, body_val).await,
        ("POST", "/api/v1/nodes/lookup-ip") => {
            let ip = body_val.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            Ok(lookup_ip_metadata(ip).await)
        }
        ("POST", "/api/v1/nodes/scan-host-key") => {
            let ip = body_val.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            let port = body_val.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            ssh::scan_host_key(ip, port).await
        }
        ("POST", "/api/v1/nodes/probe-ssh") => {
            let ip = body_val.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            let port = body_val.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22) as u16;
            let pref = body_val.get("ssh_user").and_then(|v| v.as_str());
            let hk = body_val.get("host_key").and_then(|v| v.as_str());
            let auth_mode = body_val
                .get("ssh_auth_mode")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("managed-key");

            let ssh_auth = match auth_mode {
                "password" => {
                    let typed_pwd = body_val
                        .get("ssh_password")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| zeroize::Zeroizing::new(s.to_string()));
                    match typed_pwd {
                        Some(p) => ssh::SshAuth::Password(p),
                        None => {
                            let node_id = body_val
                                .get("node_id")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| "请输入 SSH 密码以测试连接。".to_string())?;
                            let spec = read_json_optional(&state.workspace.join("nodes").join(node_id).join("spec.json"))
                                .ok_or_else(|| format!("未找到节点 {node_id}。"))?;
                            let store = LocalSecretStore::open_default()?;
                            ssh::resolve_node_ssh_auth(&state.workspace, &store, &spec)?
                        }
                    }
                }
                "custom-key" => {
                    let raw = body_val
                        .get("identity_file")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| "请填写 SSH 私钥路径以测试连接。".to_string())?;
                    let expanded = ssh::expand_tilde_path(raw);
                    if !expanded.is_file() {
                        return Err(format!("指定的 SSH 私钥文件不存在：{raw}"));
                    }
                    ssh::SshAuth::Key(expanded)
                }
                _ => {
                    let id_path = match ssh::resolve_ssh_key_path(&state.workspace) {
                        Ok(p) => p,
                        Err(_) => {
                            let res = ssh::generate_operator_ssh_key(&state.workspace)?;
                            let kp = res
                                .get("private_key_path")
                                .and_then(|v| v.as_str())
                                .ok_or_else(|| "自动生成专用 SSH 私钥失败。".to_string())?;
                            PathBuf::from(kp)
                        }
                    };
                    ssh::SshAuth::Key(id_path)
                }
            };
            ssh::probe_ssh_login(ip, port, pref, hk, &ssh_auth).await
        }
        ("POST", "/api/v1/settings") => {
            let saved = save_settings(&state.workspace, &body_val)?;
            state.append_log("OK", "settings", "已保存本地控制面配置");
            Ok(json!({ "ok": true, "settings": saved, "workspace": state.snapshot()? }))
        }
        ("GET", "/api/v1/updates/check") => {
            let settings = load_settings(&state.workspace);
            let repo = params
                .get("repo")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| settings["updateRepo"].as_str().unwrap_or(updater::DEFAULT_GITHUB_REPO));
            updater::check_for_updates(repo).await
        }
        ("POST", "/api/v1/updates/download") => {
            let url = body_val.get("asset_url").and_then(|v| v.as_str()).unwrap_or("");
            let sha_url = body_val.get("sha256_url").and_then(|v| v.as_str());
            let file_name = body_val.get("file_name").and_then(|v| v.as_str()).unwrap_or("");
            let res = updater::download_update_asset(url, sha_url, file_name).await?;
            state.append_log(
                "OK",
                "updater",
                format!("已下载更新安装包：{}", res["file_path"].as_str().unwrap_or(file_name)),
            );
            Ok(res)
        }
        ("POST", "/api/v1/updates/open-url") => {
            let url = body_val.get("url").and_then(|v| v.as_str()).unwrap_or("");
            updater::open_external_url(url)?;
            Ok(json!({ "ok": true }))
        }
        ("POST", "/api/v1/updates/open-file") => {
            let file_path = body_val.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            updater::open_downloaded_installer(file_path)?;
            Ok(json!({ "ok": true }))
        }
        ("POST", "/api/v1/settings/generate-ssh-key") => {
            let ws = state.workspace.clone();
            let res = tokio::task::spawn_blocking(move || ssh::generate_operator_ssh_key(&ws))
                .await
                .map_err(|e| e.to_string())??;
            if let Some(key_path) = res.get("private_key_path").and_then(|v| v.as_str()) {
                let _ = save_settings(&state.workspace, &json!({ "sshKeyPath": key_path }));
            }
            state.append_log("OK", "settings", "SSH 专用运维密钥已就绪");
            let mut obj = res.as_object().cloned().unwrap_or_default();
            obj.insert("workspace".to_string(), serde_json::to_value(state.snapshot()?).map_err(|e| e.to_string())?);
            Ok(Value::Object(obj))
        }
        ("POST", "/api/v1/subscription/start") => {
            let settings = load_settings(&state.workspace);
            let group = body_val.get("group").and_then(|v| v.as_str()).unwrap_or("all").to_string();
            let strategy = body_val
                .get("strategy")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| settings["clashMode"].as_str().unwrap_or("url-test"))
                .to_string();
            let ttl = body_val
                .get("ttl")
                .and_then(|v| v.as_u64())
                .unwrap_or_else(|| settings["subTtl"].as_u64().unwrap_or(180));
            let allow_lan = body_val.get("lan").and_then(|v| v.as_bool()).unwrap_or(false);
            let port = settings["subPort"].as_u64().unwrap_or(54312) as u16;
            let store = LocalSecretStore::open_default()?;
            let yaml = render_clash_profile(&state.workspace, &store, Some(&group), Some(&strategy))?;
            let (uri_b64, node_uris) =
                clash::render_base64_subscription(&state.workspace, &store, Some(&group))?;
            let sub = state
                .sub
                .start(yaml, uri_b64, port, ttl, group, strategy, allow_lan)
                .await?;
            let url = sub["url"].as_str().unwrap_or("");
            let lan_url = sub["lan_url"].as_str().unwrap_or("");
            let shadowrocket_sub_uri = sub["shadowrocket_sub_uri"].as_str().unwrap_or("");
            let links = build_client_links(url);
            let port_num = sub["port"].as_u64().unwrap_or(0);
            if allow_lan {
                if lan_url.is_empty() {
                    state.append_log(
                        "WARN",
                        "mihomo",
                        format!("局域网订阅端口 {port_num} 已启动，但未检测到可用局域网 IPv4（可改用单节点二维码直扫）"),
                    );
                } else {
                    state.append_log(
                        "INFO",
                        "mihomo",
                        format!("本机与局域网临时订阅已启动（端口 {port_num}，已启用令牌校验）"),
                    );
                }
            } else {
                state.append_log(
                    "INFO",
                    "mihomo",
                    format!("本机临时订阅已启动（127.0.0.1:{port_num}，已启用令牌校验）"),
                );
            }
            Ok(json!({
                "ok": true,
                "url": url,
                "lan_url": lan_url,
                "shadowrocket_sub_uri": shadowrocket_sub_uri,
                "node_uris": node_uris,
                "client_links": links,
                "remaining_seconds": sub["remaining_seconds"],
                "remaining_hits": sub["remaining_hits"],
                "subscription": sub,
                "workspace": state.snapshot()?,
            }))
        }
        ("POST", "/api/v1/subscription/stop") => {
            let sub = state.sub.stop();
            state.append_log("INFO", "mihomo", "本机临时订阅已关闭");
            Ok(json!({ "ok": true, "subscription": sub, "workspace": state.snapshot()? }))
        }
        ("POST", "/api/v1/subscription/launch") => {
            let uri = body_val.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            updater::open_client_protocol_uri(uri)?;
            Ok(json!({ "ok": true }))
        }
        _ => {
            if m == "POST" && route.starts_with("/api/v1/nodes/") && route.ends_with("/observe") {
                let raw_id = &route["/api/v1/nodes/".len()..route.len() - "/observe".len()];
                return handle_observe_node(&state, url_decode(raw_id)).await;
            }
            if m == "POST" && route.starts_with("/api/v1/nodes/") && route.ends_with("/plan") {
                let raw_id = &route["/api/v1/nodes/".len()..route.len() - "/plan".len()];
                let action = body_val.get("action").and_then(|v| v.as_str()).unwrap_or("install").to_string();
                return handle_create_plan(&state, url_decode(raw_id), action).await;
            }
            if m == "POST" && route.starts_with("/api/v1/plans/") && route.ends_with("/approve-execute") {
                let raw_digest = &route["/api/v1/plans/".len()..route.len() - "/approve-execute".len()];
                return handle_approve_execute(&state, url_decode(raw_digest)).await;
            }
            if m == "PATCH" && route.starts_with("/api/v1/nodes/") {
                let raw_id = &route["/api/v1/nodes/".len()..];
                return handle_update_node(&state, url_decode(raw_id), body_val).await;
            }
            if m == "DELETE" && route.starts_with("/api/v1/nodes/") {
                let raw_id = &route["/api/v1/nodes/".len()..];
                return handle_delete_node(&state, url_decode(raw_id)).await;
            }
            Err(format!("未知的桌面端 API 路由：{m} {route}"))
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::new(default_workspace_path());
    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![api_dispatch])
        .run(tauri::generate_context!())
        .expect("error while running Kestrel Crossing desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::select_physical_interface;
    use crate::secrets::generate_reality_keypair;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pvm-rust-test-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_journal_approval_begin_and_reconcile_pending() {
        let dir = temp_dir("journal");
        let db = dir.join("nodes-attempts.sqlite3");
        let journal = NodeJournal::new(&db);

        let digest = "a".repeat(64);
        let auth = json!({"approved_at": 1000, "expires_at": 1300, "node_id": "us-lab-01", "plan_digest": digest});
        journal.record_approval(&digest, "us-lab-01", &auth).expect("record approval");
        journal.begin(&digest, "us-lab-01").expect("begin pending attempt");
        assert_eq!(journal.has_pending().expect("has_pending"), Some("us-lab-01".to_string()));

        let guest = json!({
            "node_id": "us-lab-01",
            "pending": false,
            "owner": {"plan_digest": digest}
        });
        let reconciled = journal.reconcile_pending("us-lab-01", &guest).expect("reconcile");
        assert_eq!(reconciled, 1);
        assert_eq!(journal.has_pending().expect("cleared"), None);
        assert_eq!(journal.status(Some("us-lab-01")).expect("status")[&digest], "applied");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_generate_reality_keypair_unpadded_b64url() {
        let (priv_bytes, pub_b64u) = generate_reality_keypair();
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_b64u.len(), 43);
        assert!(!pub_b64u.contains('='));
        assert!(!pub_b64u.contains('+'));
        assert!(!pub_b64u.contains('/'));
    }

    #[test]
    fn test_select_physical_interface_skips_tun_and_picks_physical_nic() {
        let candidates = vec![
            json!({"Alias": "Meta", "NextHop": "198.18.0.2", "Metric": 0, "Desc": "Meta Tunnel", "Virtual": true, "Status": "Up"}),
            json!({"Alias": "MyTun", "NextHop": "10.0.0.1", "Metric": 1, "Desc": "Wintun Userspace", "Virtual": false, "Status": "Up"}),
            json!({"Alias": "WLAN", "NextHop": "192.168.1.1", "Metric": 5, "Desc": "Wi-Fi", "Virtual": false, "Status": "Disconnected"}),
            json!({"Alias": "以太网", "NextHop": "10.0.30.1", "Metric": 25, "Desc": "Realtek PCIe", "Virtual": false, "Status": "Up"}),
        ];
        assert_eq!(select_physical_interface(&candidates).as_deref(), Some("以太网"));
    }

    #[test]
    fn test_ssh_implementation_digest_is_valid_sha256() {
        let d_vless = ssh::implementation_digest_for("vless-reality");
        let d_wg = ssh::implementation_digest_for("wireguard");
        assert_eq!(d_vless.len(), 64);
        assert_eq!(d_wg.len(), 64);
        assert!(d_vless.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(d_vless, d_wg);
    }

    #[test]
    fn test_settings_persistence_and_sub_status() {
        let ws = temp_dir("settings");
        let saved = save_settings(&ws, &json!({ "subPort": 55111, "subTtl": 300, "clashMode": "select" }))
            .expect("save settings");
        assert_eq!(saved["subPort"].as_u64(), Some(55111));
        assert_eq!(saved["subTtl"].as_u64(), Some(300));
        assert_eq!(saved["clashMode"].as_str(), Some("select"));

        let sub = SubscriptionManager::new();
        assert_eq!(sub.status()["active"].as_bool(), Some(false));
        assert_eq!(sub.status()["served_count"].as_u64(), Some(0));
        let _ = std::fs::remove_dir_all(&ws);
    }

    #[cfg(windows)]
    #[test]
    fn test_create_plan_clash_and_dpapi_secret_roundtrip() {
        let ws = temp_dir("ws");
        let secrets_dir = temp_dir("dpapi");
        let store = LocalSecretStore::new(&secrets_dir);
        let payload = CreateNodePayload {
            name: "us-rust-01".to_string(),
            protocol: "vless-reality".to_string(),
            ip: "198.51.100.42".to_string(),
            port: None,
            sni: None,
            provider: Some("gcp".to_string()),
            region: Some("美国".to_string()),
            group: None,
            ssh_user: None,
            ssh_port: None,
            ssh_auth_mode: None,
            ssh_key_path: None,
            ssh_password: None,
            host_key: None,
        };
        let spec = create_node_in_workspace(&ws, &store, &payload).expect("create node");
        assert_eq!(spec.get("sni").and_then(|v| v.as_str()), Some("www.apple.com"));
        assert_eq!(spec.get("listen_port").and_then(|v| v.as_u64()), Some(443));

        let obs = json!({
            "observed_at": unix_now(),
            "guest": { "node_id": "us-rust-01", "pending": false, "port_listening": false }
        });
        atomic_write_json(&ws.join("nodes").join("us-rust-01").join("observation.json"), &obs)
            .expect("write observation");
        let plan = build_immutable_plan(
            &ws,
            "us-rust-01",
            "install",
            &ssh::implementation_digest_for("vless-reality"),
        )
        .expect("build immutable plan");
        assert_eq!(plan["digest"].as_str().map(str::len), Some(64));

        let yaml = render_clash_profile(&ws, &store, None, None).expect("render clash yaml");
        assert!(yaml.contains("type: vless"));
        assert!(yaml.contains("servername: www.apple.com"));

        use base64::Engine;
        let (b64_sub, node_uris) =
            clash::render_base64_subscription(&ws, &store, None).expect("render base64 sub");
        assert_eq!(node_uris.len(), 1);
        assert!(node_uris[0].uri.starts_with("vless://"));
        assert!(node_uris[0].uri.contains("security=reality"));
        assert!(node_uris[0].uri.contains("sni=www.apple.com"));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&b64_sub)
            .expect("decode base64 sub");
        assert_eq!(String::from_utf8(decoded).expect("utf8"), node_uris[0].uri);

        let snap = load_workspace_snapshot(&ws, &[], json!({"active": false})).expect("load snapshot");
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.plans.len(), 1);

        let client_ref: SecretRef = serde_json::from_value(spec["client_key_ref"].clone()).expect("client ref");
        delete_node_in_workspace(&ws, &store, "us-rust-01").expect("delete node");
        assert!(store.get(&client_ref).is_err());

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&secrets_dir);
    }

    #[cfg(windows)]
    #[test]
    fn test_render_proxy_uris_hysteria2() {
        let ws = temp_dir("ws-hy2");
        let secrets_dir = temp_dir("dpapi-hy2");
        let store = LocalSecretStore::new(&secrets_dir);
        let payload = CreateNodePayload {
            name: "jp-hy2-01".to_string(),
            protocol: "hysteria2".to_string(),
            ip: "203.0.113.10".to_string(),
            port: Some(8443),
            sni: Some("bing.com".to_string()),
            provider: Some("vultr".to_string()),
            region: Some("日本".to_string()),
            group: None,
            ssh_user: None,
            ssh_port: None,
            ssh_auth_mode: None,
            ssh_key_path: None,
            ssh_password: None,
            host_key: None,
        };
        create_node_in_workspace(&ws, &store, &payload).expect("create hy2 node");
        let uris = clash::render_proxy_uris(&ws, &store, None).expect("render proxy uris");
        assert_eq!(uris.len(), 1);
        assert!(uris[0].uri.starts_with("hysteria2://"));
        assert!(uris[0].uri.contains("@203.0.113.10:8443?sni=bing.com&insecure=1#jp-hy2-01"));

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&secrets_dir);
    }

    #[tokio::test]
    async fn test_sub_server_format_negotiation_and_head() {
        use base64::Engine;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let sub = SubscriptionManager::new();
        let yaml = "proxies:\n  - name: test\n".to_string();
        let uri_plain = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality#test";
        let uri_b64 = base64::engine::general_purpose::STANDARD.encode(uri_plain.as_bytes());

        let status = sub
            .start(
                yaml.clone(),
                uri_b64.clone(),
                0,
                120,
                "all".to_string(),
                "url-test".to_string(),
                false,
            )
            .await
            .expect("start sub");
        let url = status["url"].as_str().expect("url");
        let port = status["port"].as_u64().expect("port") as u16;
        let path_and_query = url.split_once(&format!(":{port}")).expect("path").1;

        async fn send_req(port: u16, req: &str) -> String {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect");
            stream.write_all(req.as_bytes()).await.expect("write");
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.expect("read");
            String::from_utf8_lossy(&buf).to_string()
        }

        // 1. HEAD must succeed without consuming remaining_hits
        let head_resp = send_req(
            port,
            &format!("HEAD {path_and_query}&format=uri HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(head_resp.starts_with("HTTP/1.1 200 OK"));
        let (_, head_body) = head_resp.split_once("\r\n\r\n").expect("http split");
        assert!(head_body.is_empty());
        assert_eq!(sub.status()["remaining_hits"].as_u64(), Some(10));
        assert_eq!(sub.status()["served_count"].as_u64(), Some(0));

        // 2. Explicit format=uri returns base64 URI list
        let uri_resp = send_req(
            port,
            &format!("GET {path_and_query}&format=uri HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(uri_resp.contains("Content-Type: text/plain; charset=utf-8"));
        assert_eq!(uri_resp.split_once("\r\n\r\n").expect("split").1, uri_b64);

        // 3. Shadowrocket User-Agent automatically gets base64 URI list
        let sr_resp = send_req(
            port,
            &format!("GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: Shadowrocket/2024 CFNetwork/1490\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(sr_resp.contains("Content-Type: text/plain; charset=utf-8"));
        assert_eq!(sr_resp.split_once("\r\n\r\n").expect("split").1, uri_b64);

        // 4. Clash client gets YAML
        let clash_resp = send_req(
            port,
            &format!("GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: clash-verge/v2.0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(clash_resp.contains("Content-Type: text/yaml; charset=utf-8"));
        assert_eq!(clash_resp.split_once("\r\n\r\n").expect("split").1, yaml);
        assert_eq!(sub.status()["remaining_hits"].as_u64(), Some(7));

        let _ = sub.stop();
    }

    #[ignore]
    #[tokio::test]
    async fn live_verify_authorized_workspace_node() {
        let ws = default_workspace_path();
        assert!(ws.is_dir(), "workspace missing: {}", ws.display());
        let state = AppState::new(ws.clone());
        let _store = LocalSecretStore::open_default().expect("open DPAPI store");

        let spec_path = ws.join("nodes").join("us-gcp-01").join("spec.json");
        let spec = read_json_optional(&spec_path).expect("us-gcp-01 spec.json missing");
        let endpoint = spec["endpoint"].as_str().expect("endpoint");
        let ssh_port = spec["ssh_port"].as_u64().unwrap_or(22) as u16;
        println!("NODE us-gcp-01 endpoint={endpoint} ssh_port={ssh_port} mode={}", spec["ssh_auth_mode"]);

        // 1. Verify host key scan + fingerprint match
        let scanned = ssh::scan_host_key("203.0.113.55", 22)
            .await
            .expect("scan_host_key failed");
        println!("SCAN_HOST_KEY ok fp={}", scanned["fingerprint"]);
        assert_eq!(scanned["host_key"].as_str(), spec["host_key"].as_str());

        // 2. Execute read-only SSH observation via handle_observe_node
        let obs_res = handle_observe_node(&state, "us-gcp-01".to_string())
            .await
            .expect("handle_observe_node failed");
        println!("OBSERVE ok guest={}", obs_res["observation"]["guest"]);

        // 3. Execute live probe (latency/bandwidth) if port is listening, otherwise test latency check cleanly
        let probe_res = handle_probe_nodes(&state, json!({ "node_id": "us-gcp-01", "speed_test": true })).await;
        println!("PROBE result={:?}", probe_res);
    }
}
