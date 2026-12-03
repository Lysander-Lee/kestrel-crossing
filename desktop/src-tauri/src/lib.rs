pub mod backup;
pub mod clash;
pub mod devices;
pub mod journal;
pub mod probe;
pub mod proxy;
pub mod remote_scripts;
pub mod routing;
pub mod secrets;
pub mod ssh;
pub mod sub_server;
pub mod updater;
pub mod workspace;

use journal::NodeJournal;
use probe::{probe_node_async, save_probe_result};
use secrets::{LocalSecretStore, SecretRef};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use sub_server::SubscriptionManager;
use tauri::{Manager, State};
use workspace::{
    atomic_write_json, build_immutable_plan_with_options, canonical_json,
    compute_remote_state, create_node_in_workspace, delete_node_in_workspace,
    ensure_wg_desktop_client_key, load_settings, load_workspace_snapshot, lookup_ip_metadata,
    pin_applied_server_public_fields, read_json_optional, save_settings, sync_node_from_remote,
    update_node_in_workspace, CreateNodePayload, PlanRequestOptions, UpdateNodePayload,
    WorkspaceSnapshot,
};

pub struct AppState {
    pub(crate) workspace: PathBuf,
    logs: Mutex<Vec<Value>>,
    sub: SubscriptionManager,
    pub(crate) proxy: proxy::ProxyRuntimeManager,
}

impl AppState {
    fn new(workspace: PathBuf) -> Self {
        let mut initial_logs = vec![json!({
            "ts": "--:--:--",
            "level": "INFO",
            "source": "tauri",
            "msg": "Tauri 2 Rust 控制面已就绪，正在管理本地工作区与系统安全存储"
        })];
        if let Some(recovered_msg) = proxy::sysproxy::recover_stale_guard_on_startup() {
            initial_logs.insert(
                0,
                json!({
                    "ts": "启动自愈",
                    "level": "WARN",
                    "source": "proxy",
                    "msg": recovered_msg
                }),
            );
        }
        Self {
            workspace,
            logs: Mutex::new(initial_logs),
            sub: SubscriptionManager::new(),
            proxy: proxy::ProxyRuntimeManager::new(),
        }
    }

    pub(crate) fn append_log(&self, level: &str, source: &str, msg: impl Into<String>) {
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
    let encode = |raw: &str| -> String {
        raw.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let encoded_clash = encode(sub_url);
    let encoded_sb = encode(&format!("{sub_url}&format=singbox"));
    let clash_uri = format!("clash://install-config?url={encoded_clash}&name=Personal%20VPN%20Manager");
    let singbox_uri = format!("sing-box://import-remote-profile?url={encoded_sb}#Personal%20VPN%20Manager");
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

    let (guest, telemetry) = match ssh::observe_remote_with_telemetry(&spec, &ssh_auth).await {
        Ok(res) => res,
        Err(e) => {
            state.append_log("ERROR", "ssh", format!("{node_id} 只读观测失败：{e}"));
            return Err(e);
        }
    };

    let observation = json!({
        "observed_at": unix_now(),
        "guest": guest,
        "telemetry": telemetry,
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

async fn handle_observe_all_nodes(state: &AppState) -> Result<Value, String> {
    let nodes_dir = state.workspace.join("nodes");
    let mut specs: Vec<(String, Value, ssh::SshAuth)> = Vec::new();
    let store = LocalSecretStore::open_default()?;
    if nodes_dir.is_dir() {
        for entry in std::fs::read_dir(&nodes_dir).into_iter().flatten().filter_map(Result::ok) {
            if !entry.path().is_dir() {
                continue;
            }
            let Some(spec) = read_json_optional(&entry.path().join("spec.json")) else {
                continue;
            };
            let nid = spec
                .get("node_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let hk = spec.get("host_key").and_then(|v| v.as_str()).unwrap_or("").trim();
            if nid.is_empty() || hk.is_empty() {
                continue;
            }
            if let Ok(auth) = ssh::resolve_node_ssh_auth(&state.workspace, &store, &spec) {
                specs.push((nid, spec, auth));
            }
        }
    }

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();
    for (nid, spec, auth) in specs {
        let permit_sem = std::sync::Arc::clone(&sem);
        set.spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok();
            let res = ssh::observe_remote_with_telemetry(&spec, &auth).await;
            (nid, spec, res)
        });
    }

    let local_cid = backup::load_authority(&state.workspace).map(|a| a.device_id);
    let journal = NodeJournal::new(state.workspace.join("nodes-attempts.sqlite3"));
    let mut observed_count = 0usize;
    let mut failed_count = 0usize;
    let mut drifted_nodes: Vec<String> = Vec::new();

    while let Some(joined) = set.join_next().await {
        let Ok((nid, spec, res)) = joined else {
            failed_count += 1;
            continue;
        };
        match res {
            Ok((guest, telemetry)) => {
                observed_count += 1;
                let observation = json!({
                    "observed_at": unix_now(),
                    "guest": guest,
                    "telemetry": telemetry,
                });
                let _ = atomic_write_json(
                    &state.workspace.join("nodes").join(&nid).join("observation.json"),
                    &observation,
                );
                let _ = journal.reconcile_pending(&nid, &guest);
                let remote_state = compute_remote_state(&spec, Some(&observation), local_cid.as_deref());
                if remote_state["remoteDrift"]["hasDrift"].as_bool().unwrap_or(false) {
                    drifted_nodes.push(nid);
                }
            }
            Err(_) => {
                failed_count += 1;
            }
        }
    }

    if !drifted_nodes.is_empty() {
        state.append_log(
            "WARN",
            "sync",
            format!(
                "启动同步检查：发现 {} 个节点远端配置与本地不一致（{}），请在节点详情中核对并同步",
                drifted_nodes.len(),
                drifted_nodes.join("、")
            ),
        );
    }

    Ok(json!({
        "ok": true,
        "observed_count": observed_count,
        "failed_count": failed_count,
        "drifted_nodes": drifted_nodes,
        "workspace": state.snapshot()?,
    }))
}

async fn handle_sync_remote(state: &AppState, node_id: String, body: Value) -> Result<Value, String> {
    let accept_key = body
        .get("accept_server_key_change")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let store = LocalSecretStore::open_default()?;
    sync_node_from_remote(&state.workspace, &store, &node_id, accept_key)?;
    let proxy_reloaded = try_hot_reload_proxy(state).await;
    state.append_log(
        "OK",
        "sync",
        format!("已从远端同步节点 {node_id} 共享配置到本地"),
    );
    Ok(json!({
        "ok": true,
        "proxy_reloaded": proxy_reloaded,
        "workspace": state.snapshot()?,
    }))
}

async fn handle_create_plan(state: &AppState, node_id: String, body: Value) -> Result<Value, String> {
    let action = body
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("install")
        .to_string();
    let force_replace = body
        .get("force_replace")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let revoke_controllers: Vec<String> = body
        .get("revoke_controllers")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();
    let revoke_credential_ids: Vec<String> = body
        .get("revoke_credential_ids")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();

    let store = LocalSecretStore::open_default()?;
    let spec_path = state.workspace.join("nodes").join(&node_id).join("spec.json");
    let mut spec = read_json_optional(&spec_path).ok_or_else(|| format!("未找到节点 {node_id}。"))?;
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard").to_string();
    if protocol == "wireguard" && action != "uninstall" {
        spec = ensure_wg_desktop_client_key(&state.workspace, &store, &node_id)?;
    }
    let impl_digest = ssh::implementation_digest_for(spec.get("protocol").and_then(|v| v.as_str()).unwrap_or(&protocol));
    let opts = PlanRequestOptions {
        action: action.clone(),
        force_replace,
        revoke_controllers,
        revoke_credential_ids,
    };
    let plan = build_immutable_plan_with_options(&state.workspace, &node_id, opts, &impl_digest)?;
    let digest = plan.get("digest").and_then(|v| v.as_str()).unwrap_or("");
    let short_id = format!("{action}-{}", &digest[..8.min(digest.len())]);
    state.append_log(
        "INFO",
        "reconcile",
        format!("已为 {node_id} ({protocol}) 生成不可变计划 {short_id}"),
    );
    Ok(json!({ "ok": true, "id": short_id, "plan": plan, "workspace": state.snapshot()? }))
}

async fn handle_cancel_plan(state: &AppState, plan_digest: String) -> Result<Value, String> {
    let plan_path = find_plan_path(&state.workspace, &plan_digest)?;
    let plan = read_json_optional(&plan_path).ok_or_else(|| "无法读取不可变计划文件。".to_string())?;
    let node_id = plan
        .get("spec")
        .and_then(|s| s.get("node_id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| "计划缺少 node_id。".to_string())?
        .to_string();
    let journal = NodeJournal::new(state.workspace.join("nodes-attempts.sqlite3"));
    journal.cancel(&plan_digest, &node_id)?;
    state.append_log(
        "WARN",
        "reconcile",
        format!("已取消节点 {node_id} 待审批计划 {}", &plan_digest[..12.min(plan_digest.len())]),
    );
    Ok(json!({ "ok": true, "cancelled": plan_digest, "workspace": state.snapshot()? }))
}

async fn handle_approve_execute(state: &AppState, plan_digest: String, body: Value) -> Result<Value, String> {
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

    let requires_r3 = plan
        .get("requires_r3_confirm")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let confirm_r3 = body
        .get("confirm_r3")
        .or_else(|| body.get("confirmR3"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let confirm_node_id = body
        .get("confirm_node_id")
        .or_else(|| body.get("confirmNodeId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if requires_r3 && (!confirm_r3 || confirm_node_id != node_id) {
        return Err(format!("该操作属于 R3 高危变更，请先勾选风险确认并输入节点名「{node_id}」后再执行。"));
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
    let (controller_id, controller_label) = backup::get_controller_identity(&state.workspace, &store)?;
    let ssh_auth = ssh::resolve_node_ssh_auth(&state.workspace, &store, &spec)?;
    let actual_guest = ssh::observe_remote(&spec, &ssh_auth)
        .await
        .map_err(|e| format!("核验观测异常：{e}"))?;
    let baseline_guest = &plan["observation"]["guest"];
    if canonical_json(&actual_guest) != canonical_json(baseline_guest) {
        return Err("远端节点状态自上次观测后发生漂移，请重新生成计划。".to_string());
    }

    let action = plan.get("action").and_then(|v| v.as_str()).unwrap_or("install");
    let was_fresh_install = actual_guest.get("owner").map(Value::is_null).unwrap_or(true);
    let force_replace = plan.get("force_replace").and_then(|v| v.as_bool()).unwrap_or(false);
    let rotate_server_key =
        plan.get("rotate_server_key").and_then(|v| v.as_bool()).unwrap_or(false) || action == "rotate-server-key";
    let revoke_controllers: Vec<String> = plan
        .get("revoke_controllers")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();
    let revoke_credential_ids: Vec<String> = plan
        .get("revoke_credential_ids")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();

    let mut mutate_opts = ssh::MutateOptions {
        controller_id: Some(controller_id.clone()),
        controller_label: Some(controller_label.clone()),
        controller_users: None,
        controller_peers: None,
        confirm_r3: confirm_r3 || plan.get("risk").and_then(|v| v.as_str()) == Some("R3"),
        rotate_server_key,
        force_replace,
        revoke_controllers,
        revoke_credential_ids,
    };

    let mut extra_creds = None;
    if action != "uninstall" {
        let eff_spec = if protocol == "wireguard" {
            ensure_wg_desktop_client_key(&state.workspace, &store, &node_id)?
        } else {
            spec.clone()
        };
        let resolved = devices::resolve_controller_remote_credentials(
            &state.workspace,
            &store,
            &node_id,
            &eff_spec,
            &controller_id,
            &controller_label,
        )?;
        if protocol == "wireguard" {
            mutate_opts.controller_peers = Some(resolved.controller_peers.clone());
        } else {
            mutate_opts.controller_users = Some(resolved.controller_users.clone());
        }
        if !resolved.devices_digest.is_empty() {
            extra_creds = Some(resolved);
        }
    }

    journal.begin(&plan_digest, &node_id)?;
    let mutate_res: Result<(String, Value), String> = async {
        let outcome = ssh::mutate_remote(
            &plan,
            None,
            None,
            extra_creds.as_ref(),
            &mutate_opts,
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
            if status == "applied" && action != "uninstall" {
                let _ = pin_applied_server_public_fields(
                    &state.workspace,
                    &node_id,
                    &observed_after,
                    rotate_server_key || force_replace || was_fresh_install,
                );
            }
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
    let group_filter = body
        .get("group")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all");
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
            let Some(spec) = read_json_optional(&entry.path().join("spec.json")) else {
                continue;
            };
            if let Some(target_g) = group_filter {
                let g = spec
                    .get("group")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("未分组");
                if g != target_g {
                    continue;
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
        let mut spec: Value = serde_json::from_str(&raw).map_err(|e| format!("解析规格失败: {e}"))?;
        if spec.get("protocol").and_then(|v| v.as_str()) == Some("wireguard") {
            spec = ensure_wg_desktop_client_key(&state.workspace, &store, &nid)?;
        }
        let ref_val = spec
            .get("client_key_ref")
            .or_else(|| spec.get("secret_ref"))
            .ok_or_else(|| format!("节点 {nid} 缺少本地客户端凭据引用 client_key_ref。"))?;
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

async fn try_hot_reload_proxy(state: &AppState) -> bool {
    if !state.proxy.is_running() {
        return false;
    }
    match LocalSecretStore::open_default() {
        Ok(store) => match state.proxy.reload_if_running(&state.workspace, &store).await {
            Ok(true) => {
                state.append_log("OK", "proxy", "内置 Mihomo 代理已热重载最新配置");
                true
            }
            Ok(false) => false,
            Err(e) => {
                state.append_log("WARN", "proxy", format!("内置代理自动热重载失败：{e}"));
                false
            }
        },
        Err(_) => false,
    }
}

#[tauri::command]
fn tray_show_main(app: tauri::AppHandle, view: Option<String>) {
    proxy::tray::hide_tray_popover(&app);
    proxy::tray::show_main_window(&app, view.as_deref());
}

#[tauri::command]
fn tray_hide_popover(app: tauri::AppHandle) {
    proxy::tray::hide_tray_popover(&app);
}

#[tauri::command]
fn tray_quit_app(app: tauri::AppHandle) {
    proxy::tray::quit_app(&app);
}

#[tauri::command]
async fn api_dispatch(
    app: tauri::AppHandle,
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
        ("GET", "/api/v1/proxy/status") => state.proxy.status(&state.workspace).await,
        ("POST", "/api/v1/proxy/start") => {
            let store = LocalSecretStore::open_default()?;
            let status = state.proxy.start(&state.workspace, &store).await?;
            let port = status["mixed_port"].as_u64().unwrap_or(7897);
            let sys_on = status["system_proxy_active"].as_bool().unwrap_or(false);
            state.append_log(
                "OK",
                "proxy",
                if sys_on {
                    format!("内置 Mihomo 代理已启动（127.0.0.1:{port}，已接管系统代理）")
                } else {
                    format!("内置 Mihomo 代理已启动（仅本机端口 127.0.0.1:{port}）")
                },
            );
            proxy::tray::sync_tray_from_status(&app, &status);
            Ok(status)
        }
        ("POST", "/api/v1/proxy/stop") => {
            let status = state.proxy.stop(&state.workspace).await?;
            state.append_log("INFO", "proxy", "内置 Mihomo 代理已停止并还原系统代理");
            proxy::tray::sync_tray_from_status(&app, &status);
            Ok(status)
        }
        ("POST", "/api/v1/proxy/reload") => {
            let store = LocalSecretStore::open_default()?;
            let reloaded = state.proxy.reload_if_running(&state.workspace, &store).await?;
            let status = state.proxy.status(&state.workspace).await?;
            if reloaded {
                state.append_log("OK", "proxy", "内置 Mihomo 代理已完成配置热重载");
                proxy::tray::sync_tray_from_status(&app, &status);
            }
            Ok(json!({ "ok": true, "reloaded": reloaded, "proxy": status }))
        }
        ("PATCH", "/api/v1/proxy/settings") => {
            let patch: proxy::ProxySettingsPatch =
                serde_json::from_value(body_val).map_err(|e| format!("代理配置格式有误: {e}"))?;
            let store = LocalSecretStore::open_default()?;
            let status = state.proxy.update_settings(&state.workspace, &store, patch).await?;
            state.append_log("INFO", "proxy", "已更新内置代理运行配置");
            proxy::tray::sync_tray_from_status(&app, &status);
            Ok(status)
        }
        ("POST", "/api/v1/proxy/takeover") => {
            let target = body_val
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "缺少流量接管类型。".to_string())?;
            let enabled = body_val
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let store = LocalSecretStore::open_default()?;
            let status = state
                .proxy
                .set_takeover(&state.workspace, &store, target, enabled)
                .await?;
            let label = if target == "tun" { "TUN 虚拟网卡" } else { "系统代理" };
            state.append_log(
                "OK",
                "proxy",
                format!("已{}{label}", if enabled { "开启" } else { "关闭" }),
            );
            proxy::tray::sync_tray_from_status(&app, &status);
            Ok(status)
        }
        ("POST", "/api/v1/proxy/relaunch-elevated") => {
            let was_running = state.proxy.is_running();
            let mut settings = proxy::ProxyRuntimeManager::load_settings(&state.workspace);
            settings.tun_enabled = true;
            if !was_running {
                settings.system_proxy = false;
            }
            proxy::ProxyRuntimeManager::save_settings(&state.workspace, &settings)?;
            let _ = state.proxy.stop_sync();
            proxy::core::relaunch_elevated()?;
            let app_clone = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                app_clone.exit(0);
            });
            Ok(json!({ "ok": true, "relaunching": true }))
        }
        ("POST", "/api/v1/proxy/select") => {
            let group = body_val
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("Personal VPN");
            let name = body_val
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "缺少目标节点名称。".to_string())?;
            let mut status = state.proxy.select_proxy(&state.workspace, group, name).await?;
            if group != "Personal VPN" {
                let mut rcfg = routing::load_routing_config(&state.workspace);
                if let Some(sg) = rcfg.service_groups.iter_mut().find(|sg| sg.name == group) {
                    sg.target = proxy::runtime::proxy_choice_to_routing_target(name);
                    rcfg.preset = "custom".to_string();
                    let saved_routing = routing::save_routing_config(&state.workspace, &rcfg)?;
                    if let Some(obj) = status.as_object_mut() {
                        obj.insert("routing".to_string(), serde_json::to_value(&saved_routing).unwrap_or(Value::Null));
                    }
                }
            }
            state.append_log("INFO", "proxy", format!("已切换出站「{group}」→ {name}"));
            proxy::tray::sync_tray_from_status(&app, &status);
            Ok(status)
        }
        ("POST", "/api/v1/proxy/delay") => {
            let group = body_val
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("Personal VPN");
            let url = body_val.get("url").and_then(|v| v.as_str());
            let timeout_ms = body_val
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(4500);
            let res = state.proxy.test_group_delay(group, url, timeout_ms).await?;
            let tested = res["tested_count"].as_u64().unwrap_or(0);
            let ok_cnt = res["ok_count"].as_u64().unwrap_or(0);
            let timeout_cnt = res["timeout_count"].as_u64().unwrap_or(0);
            let timeout_list: Vec<&str> = res["timeout_nodes"]
                .as_array()
                .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            if tested > 0 && ok_cnt == 0 {
                state.append_log(
                    "WARN",
                    "proxy",
                    format!(
                        "策略组「{group}」延迟测试：全部 {tested} 个节点超时未连通（{}），请检查节点服务、云防火墙或执行隔离测速排查",
                        timeout_list.join("、")
                    ),
                );
            } else if timeout_cnt > 0 {
                state.append_log(
                    "WARN",
                    "proxy",
                    format!(
                        "策略组「{group}」延迟测试完成：{ok_cnt}/{tested} 连通，{timeout_cnt} 超时（{}）",
                        timeout_list.join("、")
                    ),
                );
            } else if tested > 0 {
                state.append_log(
                    "OK",
                    "proxy",
                    format!("策略组「{group}」延迟测试完成：{ok_cnt}/{tested} 个节点连通"),
                );
            }
            Ok(res)
        }
        ("GET", "/api/v1/proxy/connections") => state.proxy.connections().await,
        ("POST", "/api/v1/proxy/connections/close") => {
            let id = body_val.get("id").and_then(|v| v.as_str());
            state.proxy.close_connections(id).await
        }
        ("POST", "/api/v1/proxy/core/install") => {
            state.append_log("INFO", "proxy", "正在从官方 Release 下载并校验开源 Mihomo 内核...");
            let core = proxy::core::install_or_update_mihomo_core().await?;
            state.append_log(
                "OK",
                "proxy",
                format!(
                    "Mihomo 内核已就绪（{}）",
                    core.version.as_deref().unwrap_or("unknown")
                ),
            );
            let status = state.proxy.status(&state.workspace).await?;
            Ok(json!({ "ok": true, "core": core, "proxy": status }))
        }
        ("GET", "/api/v1/subscription/status") => Ok(state.sub.status()),
        ("GET", "/api/v1/export/clash") => {
            let store = LocalSecretStore::open_default()?;
            let group = params.get("group").map(String::as_str);
            let strategy = params.get("strategy").map(String::as_str);
            let device_id = params.get("device_id").map(String::as_str);
            let yaml = clash::render_clash_profile_for_device(&state.workspace, &store, group, strategy, device_id)?;
            Ok(json!({ "ok": true, "yaml": yaml }))
        }
        ("GET", "/api/v1/export/singbox") => {
            let store = LocalSecretStore::open_default()?;
            let group = params.get("group").map(String::as_str);
            let strategy = params.get("strategy").map(String::as_str);
            let device_id = params.get("device_id").map(String::as_str);
            let json_cfg = routing::render_singbox_json(&state.workspace, &store, group, strategy, device_id, None)?;
            Ok(json!({ "ok": true, "json": json_cfg }))
        }
        ("GET", "/api/v1/export/shadowrocket-conf") => {
            let conf = routing::render_shadowrocket_conf(&state.workspace, None)?;
            Ok(json!({ "ok": true, "conf": conf }))
        }
        ("GET", "/api/v1/routing") => {
            let cfg = routing::load_routing_config(&state.workspace);
            Ok(json!({ "ok": true, "routing": cfg }))
        }
        ("POST", "/api/v1/routing") => {
            let cfg: routing::RoutingConfig =
                serde_json::from_value(body_val).map_err(|e| format!("分流规则格式有误: {e}"))?;
            let saved = routing::save_routing_config(&state.workspace, &cfg)?;
            let sg_names: Vec<String> = saved.service_groups.iter().map(|sg| sg.name.clone()).collect();
            proxy::ProxyRuntimeManager::clear_service_group_choices(&state.workspace, &sg_names)?;
            state.append_log(
                "OK",
                "routing",
                format!(
                    "已保存分流规则（预设：{} · {} 条自定义规则）",
                    saved.preset,
                    saved.custom_rules.len()
                ),
            );
            let proxy_reloaded = try_hot_reload_proxy(&state).await;
            Ok(json!({
                "ok": true,
                "routing": saved,
                "proxy_reloaded": proxy_reloaded,
                "workspace": state.snapshot()?,
            }))
        }
        ("POST", "/api/v1/routing/preview") => {
            let cfg: routing::RoutingConfig = body_val
                .get("routing")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("分流规则格式有误: {e}"))?
                .unwrap_or_else(|| routing::load_routing_config(&state.workspace));
            let group = body_val.get("group").and_then(|v| v.as_str());
            let strategy = body_val.get("strategy").and_then(|v| v.as_str());
            let device_id = body_val.get("device_id").and_then(|v| v.as_str());
            let store = LocalSecretStore::open_default()?;
            let shadowrocket_conf = routing::render_shadowrocket_conf(&state.workspace, Some(&cfg))?;
            let clash_yaml =
                routing::render_clash_yaml(&state.workspace, &store, group, strategy, device_id, Some(&cfg))
                    .unwrap_or_else(|e| format!("# {e}\n"));
            let singbox_json =
                routing::render_singbox_json(&state.workspace, &store, group, strategy, device_id, Some(&cfg))
                    .unwrap_or_else(|e| json!({ "note": e }).to_string());
            Ok(json!({
                "ok": true,
                "clash_yaml": clash_yaml,
                "singbox_json": singbox_json,
                "shadowrocket_conf": shadowrocket_conf,
            }))
        }
        ("POST", "/api/v1/devices") => {
            let payload: devices::CreateDevicePayload =
                serde_json::from_value(body_val).map_err(|e| format!("设备参数格式有误: {e}"))?;
            let store = LocalSecretStore::open_default()?;
            let (dev, ephemeral_wg_priv) = devices::create_device(&state.workspace, &store, &payload)?;
            state.append_log(
                "OK",
                "devices",
                format!(
                    "已新增设备「{}」并绑定 {} 个节点（请为受影响节点生成并执行部署计划）",
                    dev.name,
                    dev.node_ids.len()
                ),
            );
            Ok(json!({
                "ok": true,
                "device": dev,
                "ephemeral_wg_private_key": ephemeral_wg_priv.as_deref().map(String::as_str),
                "workspace": state.snapshot()?,
            }))
        }
        ("POST", "/api/v1/nodes") => {
            let res = handle_create_node(&state, body_val).await?;
            let _ = try_hot_reload_proxy(&state).await;
            Ok(res)
        }
        ("POST", "/api/v1/nodes/probe") => handle_probe_nodes(&state, body_val).await,
        ("POST", "/api/v1/nodes/observe-all") => handle_observe_all_nodes(&state).await,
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
            let _ = state.proxy.stop_sync();
            let exiting = updater::open_downloaded_installer(file_path)?;
            if exiting {
                let app_clone = app.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    app_clone.exit(0);
                });
            }
            Ok(json!({ "ok": true, "exiting": exiting }))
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
            let device_id = body_val
                .get("device_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "all")
                .map(ToOwned::to_owned);
            let port = settings["subPort"].as_u64().unwrap_or(54312) as u16;
            let store = LocalSecretStore::open_default()?;
            let yaml = clash::render_clash_profile_for_device(
                &state.workspace,
                &store,
                Some(&group),
                Some(&strategy),
                device_id.as_deref(),
            )?;
            let singbox_json = routing::render_singbox_json(
                &state.workspace,
                &store,
                Some(&group),
                Some(&strategy),
                device_id.as_deref(),
                None,
            )?;
            let shadowrocket_conf = routing::render_shadowrocket_conf(&state.workspace, None)?;
            let (uri_b64, node_uris) = clash::render_base64_subscription_for_device(
                &state.workspace,
                &store,
                Some(&group),
                device_id.as_deref(),
            )?;
            let sub = state
                .sub
                .start(
                    yaml,
                    singbox_json,
                    shadowrocket_conf,
                    uri_b64,
                    port,
                    ttl,
                    group,
                    strategy,
                    allow_lan,
                )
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
        ("POST", "/api/v1/backups/create") => {
            let passphrase = body_val
                .get("passphrase")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let ws = state.workspace.clone();
            let entry = tokio::task::spawn_blocking(move || {
                let store = LocalSecretStore::open_default()?;
                backup::create_backup(&ws, &store, passphrase.as_deref())
            })
            .await
            .map_err(|e| e.to_string())??;
            state.append_log(
                "OK",
                "backup",
                format!(
                    "已生成 age ({}) 加密归档并完成 Ed25519 独立签名：{} (G{})",
                    entry.encryption_mode, entry.filename, entry.generation
                ),
            );
            Ok(json!({ "ok": true, "backup": entry, "workspace": state.snapshot()? }))
        }
        ("POST", "/api/v1/backups/export-recovery-kit") => {
            let ws = state.workspace.clone();
            let kit = tokio::task::spawn_blocking(move || {
                let store = LocalSecretStore::open_default()?;
                backup::export_recovery_kit(&ws, &store)
            })
            .await
            .map_err(|e| e.to_string())??;
            state.append_log("WARN", "backup", "已导出离线恢复密钥包（请与归档文件分开离线保存）");
            Ok(json!({ "ok": true, "kit": kit, "workspace": state.snapshot()? }))
        }
        ("POST", "/api/v1/backups/restore") => {
            let target = body_val
                .get("id_or_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let secret = body_val
                .get("secret")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let trusted_pk = body_val
                .get("trusted_pubkey")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let allow_downgrade = body_val
                .get("allow_downgrade")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let dry_run = body_val
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ws = state.workspace.clone();
            let res = tokio::task::spawn_blocking(move || {
                let store = LocalSecretStore::open_default()?;
                if dry_run {
                    backup::dry_run_restore(&ws, &store, &target, secret.as_deref(), trusted_pk.as_deref())
                } else {
                    backup::apply_restore(
                        &ws,
                        &store,
                        &target,
                        secret.as_deref(),
                        trusted_pk.as_deref(),
                        allow_downgrade,
                    )
                }
            })
            .await
            .map_err(|e| e.to_string())??;
            if dry_run {
                state.append_log("INFO", "recovery", "沙箱恢复演练通过（隔离校验，未修改当前工作区）");
                Ok(json!({ "ok": true, "preview": res }))
            } else {
                state.append_log(
                    "OK",
                    "recovery",
                    format!(
                        "跨设备恢复完成：已重封 {} 项密钥并激活代际 G{}（旧待审批计划已作废，请重新只读观测）",
                        res["secrets_restored"].as_u64().unwrap_or(0),
                        res["new_generation"].as_u64().unwrap_or(1)
                    ),
                );
                Ok(json!({ "ok": true, "restored": res, "workspace": state.snapshot()? }))
            }
        }
        _ => {
            if m == "POST" && route.starts_with("/api/v1/backups/") && route.ends_with("/verify") {
                let raw_id = &route["/api/v1/backups/".len()..route.len() - "/verify".len()];
                let id = url_decode(raw_id);
                let trusted_pk = body_val
                    .get("trusted_pubkey")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let ws = state.workspace.clone();
                let report = tokio::task::spawn_blocking(move || {
                    backup::verify_backup_in_workspace(&ws, &id, trusted_pk.as_deref())
                })
                .await
                .map_err(|e| e.to_string())??;
                state.append_log(
                    "OK",
                    "backup",
                    format!(
                        "隔离校验通过：归档 G{} Ed25519 签名与全部密文 SHA-256 一致",
                        report["generation"].as_u64().unwrap_or(0)
                    ),
                );
                return Ok(json!({ "ok": true, "report": report, "workspace": state.snapshot()? }));
            }
            if m == "POST" && route.starts_with("/api/v1/backups/") && route.ends_with("/dry-run") {
                let raw_id = &route["/api/v1/backups/".len()..route.len() - "/dry-run".len()];
                let id = url_decode(raw_id);
                let secret = body_val
                    .get("secret")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let trusted_pk = body_val
                    .get("trusted_pubkey")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let ws = state.workspace.clone();
                let preview = tokio::task::spawn_blocking(move || {
                    let store = LocalSecretStore::open_default()?;
                    backup::dry_run_restore(&ws, &store, &id, secret.as_deref(), trusted_pk.as_deref())
                })
                .await
                .map_err(|e| e.to_string())??;
                state.append_log(
                    "INFO",
                    "recovery",
                    format!(
                        "沙箱恢复演练通过：G{}（{} 节点 · {} 设备 · {} 密钥，未修改当前工作区）",
                        preview["generation"].as_u64().unwrap_or(0),
                        preview["nodes_count"].as_u64().unwrap_or(0),
                        preview["devices_count"].as_u64().unwrap_or(0),
                        preview["secrets_count"].as_u64().unwrap_or(0)
                    ),
                );
                return Ok(json!({ "ok": true, "preview": preview }));
            }
            if m == "PATCH" && route.starts_with("/api/v1/devices/") {
                let raw_id = &route["/api/v1/devices/".len()..];
                let dev_id = url_decode(raw_id);
                let payload: devices::UpdateDevicePayload =
                    serde_json::from_value(body_val).map_err(|e| format!("更新设备参数格式有误: {e}"))?;
                let updated = devices::update_device(&state.workspace, &dev_id, &payload)?;
                state.append_log("INFO", "devices", format!("已更新设备「{}」绑定关系与配置", updated.name));
                return Ok(json!({ "ok": true, "device": updated, "workspace": state.snapshot()? }));
            }
            if m == "POST" && route.starts_with("/api/v1/devices/") && route.ends_with("/rotate") {
                let raw_id = &route["/api/v1/devices/".len()..route.len() - "/rotate".len()];
                let dev_id = url_decode(raw_id);
                let new_wg_pk = body_val
                    .get("wg_public_key")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let store = LocalSecretStore::open_default()?;
                let (rotated, ephemeral_priv) =
                    devices::rotate_device_credentials(&state.workspace, &store, &dev_id, new_wg_pk.as_deref())?;
                state.append_log(
                    "OK",
                    "keys",
                    format!(
                        "已轮换设备「{}」凭据至 v{}（请对受影响节点执行部署计划收敛）",
                        rotated.name, rotated.key_version
                    ),
                );
                return Ok(json!({
                    "ok": true,
                    "device": rotated,
                    "ephemeral_wg_private_key": ephemeral_priv.as_deref().map(String::as_str),
                    "workspace": state.snapshot()?,
                }));
            }
            if m == "POST" && route.starts_with("/api/v1/devices/") && route.ends_with("/revoke") {
                let raw_id = &route["/api/v1/devices/".len()..route.len() - "/revoke".len()];
                let dev_id = url_decode(raw_id);
                let store = LocalSecretStore::open_default()?;
                let revoked = devices::revoke_device(&state.workspace, &store, &dev_id)?;
                state.append_log(
                    "WARN",
                    "devices",
                    format!(
                        "已吊销设备「{}」本地凭据（请对绑定节点生成并执行收敛计划以从远端移除授权）",
                        revoked.name
                    ),
                );
                return Ok(json!({ "ok": true, "device": revoked, "workspace": state.snapshot()? }));
            }
            if m == "GET" && route.starts_with("/api/v1/devices/") && route.ends_with("/wg-conf") {
                let raw_id = &route["/api/v1/devices/".len()..route.len() - "/wg-conf".len()];
                let dev_id = url_decode(raw_id);
                let node_id = params
                    .get("node_id")
                    .map(String::as_str)
                    .unwrap_or("");
                let conf = devices::render_device_wg_conf(&state.workspace, &dev_id, node_id, None)?;
                return Ok(json!({ "ok": true, "conf": conf }));
            }
            if m == "POST" && route.starts_with("/api/v1/nodes/") && route.ends_with("/observe") {
                let raw_id = &route["/api/v1/nodes/".len()..route.len() - "/observe".len()];
                return handle_observe_node(&state, url_decode(raw_id)).await;
            }
            if m == "POST" && route.starts_with("/api/v1/nodes/") && route.ends_with("/sync-remote") {
                let raw_id = &route["/api/v1/nodes/".len()..route.len() - "/sync-remote".len()];
                return handle_sync_remote(&state, url_decode(raw_id), body_val).await;
            }
            if m == "POST" && route.starts_with("/api/v1/nodes/") && route.ends_with("/plan") {
                let raw_id = &route["/api/v1/nodes/".len()..route.len() - "/plan".len()];
                return handle_create_plan(&state, url_decode(raw_id), body_val).await;
            }
            if m == "POST" && route.starts_with("/api/v1/plans/") && route.ends_with("/approve-execute") {
                let raw_digest = &route["/api/v1/plans/".len()..route.len() - "/approve-execute".len()];
                let res = handle_approve_execute(&state, url_decode(raw_digest), body_val).await?;
                if res.get("status").and_then(|v| v.as_str()) == Some("applied") {
                    let _ = try_hot_reload_proxy(&state).await;
                }
                return Ok(res);
            }
            if m == "POST" && route.starts_with("/api/v1/plans/") && route.ends_with("/cancel") {
                let raw_digest = &route["/api/v1/plans/".len()..route.len() - "/cancel".len()];
                return handle_cancel_plan(&state, url_decode(raw_digest)).await;
            }
            if m == "PATCH" && route.starts_with("/api/v1/nodes/") {
                let raw_id = &route["/api/v1/nodes/".len()..];
                let res = handle_update_node(&state, url_decode(raw_id), body_val).await?;
                let _ = try_hot_reload_proxy(&state).await;
                return Ok(res);
            }
            if m == "DELETE" && route.starts_with("/api/v1/nodes/") {
                let raw_id = &route["/api/v1/nodes/".len()..];
                let res = handle_delete_node(&state, url_decode(raw_id)).await?;
                let _ = try_hot_reload_proxy(&state).await;
                return Ok(res);
            }
            Err(format!("未知的桌面端 API 路由：{m} {route}"))
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::new(default_workspace_path());
    let app = tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            proxy::tray::setup_tray(app)?;
            let flag = proxy::core::pending_auto_tun_flag_path();
            if flag.is_file() {
                let _ = std::fs::remove_file(&flag);
                if proxy::core::is_elevated() {
                    let handle = app.handle().clone();
                    tauri::async_runtime::spawn(async move {
                        let state = handle.state::<AppState>();
                        let mut settings = proxy::ProxyRuntimeManager::load_settings(&state.workspace);
                        settings.tun_enabled = true;
                        let _ = proxy::ProxyRuntimeManager::save_settings(&state.workspace, &settings);
                        if let Ok(store) = LocalSecretStore::open_default() {
                            match state.proxy.start(&state.workspace, &store).await {
                                Ok(status) => {
                                    state.append_log("OK", "proxy", "已以管理员身份自动启动内置代理并开启 TUN 模式");
                                    proxy::tray::sync_tray_from_status(&handle, &status);
                                    use tauri::Emitter;
                                    let _ = handle.emit("proxy-state-changed", &status);
                                }
                                Err(e) => {
                                    state.append_log("ERROR", "proxy", format!("提权后自动开启 TUN 失败：{e}"));
                                }
                            }
                        }
                    });
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
            }
            tauri::WindowEvent::Focused(false) => {
                if window.label() == proxy::tray::TRAY_POPOVER_LABEL {
                    let _ = window.hide();
                    proxy::tray::mark_popover_hidden();
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            api_dispatch,
            tray_show_main,
            tray_hide_popover,
            tray_quit_app
        ])
        .build(tauri::generate_context!())
        .expect("error while building Kestrel Crossing desktop application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            let _ = state.proxy.stop_sync();
        }
    });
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

        let digest2 = "b".repeat(64);
        journal.cancel(&digest2, "us-lab-01").expect("cancel pending plan");
        assert_eq!(journal.status(Some("us-lab-01")).expect("status")[&digest2], "cancelled");
        assert!(journal.record_approval(&digest2, "us-lab-01", &auth).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compute_plan_diffs_install_and_uninstall() {
        let spec = json!({
            "node_id": "us-01",
            "protocol": "vless-reality",
            "listen_port": 443,
            "sni": "www.apple.com",
            "source_cidr": "0.0.0.0/0",
            "revision": "us-01-v1"
        });
        let obs = json!({
            "observed_at": 1_760_000_000u64,
            "guest": { "node_id": "us-01", "port_listening": false, "owner": null }
        });
        let install_diffs = workspace::compute_plan_diffs(&spec, &obs, "install");
        assert!(install_diffs.iter().any(|d| d["field"] == "transport.protocol" && d["after"] == "vless-reality"));
        assert!(install_diffs.iter().any(|d| d["field"] == "service.listening" && d["before"] == "inactive"));

        let uninstall_diffs = workspace::compute_plan_diffs(&spec, &obs, "uninstall");
        assert!(uninstall_diffs.iter().any(|d| d["field"] == "remote.service" && d["after"] == "stopped & removed"));
        assert!(uninstall_diffs.iter().any(|d| d["field"] == "remote.firewall" && d["after"] == "table purged"));
        assert!(!workspace::format_unix_short(1_760_000_000).is_empty());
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
            provider: Some("gcp".to_string()),
            region: Some("美国".to_string()),
            ..Default::default()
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
        let plan = workspace::build_immutable_plan(
            &ws,
            "us-rust-01",
            "install",
            &ssh::implementation_digest_for("vless-reality"),
        )
        .expect("build immutable plan");
        assert_eq!(plan["digest"].as_str().map(str::len), Some(64));

        let yaml = clash::render_clash_profile(&ws, &store, None, None).expect("render clash yaml");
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
            ..Default::default()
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
        let sb_json = "{\"outbounds\":[]}".to_string();
        let sr_conf = "[General]\nbypass-system = true\n[Rule]\nFINAL,PROXY\n".to_string();
        let uri_plain = "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality#test";
        let uri_b64 = base64::engine::general_purpose::STANDARD.encode(uri_plain.as_bytes());

        let status = sub
            .start(
                yaml.clone(),
                sb_json.clone(),
                sr_conf.clone(),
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

        // 5. sing-box explicit & UA negotiation returns JSON
        let sb_resp = send_req(
            port,
            &format!("GET {path_and_query}&format=singbox HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(sb_resp.contains("Content-Type: application/json; charset=utf-8"));
        assert_eq!(sb_resp.split_once("\r\n\r\n").expect("split").1, sb_json);

        // 6. Shadowrocket .conf explicit negotiation returns .conf rules
        let sr_conf_resp = send_req(
            port,
            &format!("GET {path_and_query}&format=shadowrocket-conf HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(sr_conf_resp.contains("Kestrel-Crossing.conf"));
        assert_eq!(sr_conf_resp.split_once("\r\n\r\n").expect("split").1, sr_conf);
        assert_eq!(sub.status()["remaining_hits"].as_u64(), Some(5));

        let _ = sub.stop();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn test_multi_controller_join_drift_sync_and_r3_gate() {
        use base64::Engine;

        let ws = temp_dir("ws-multi-ctrl");
        let secrets_dir = temp_dir("dpapi-multi-ctrl");
        let store = LocalSecretStore::new(&secrets_dir);
        let (local_cid, local_label) = backup::get_controller_identity(&ws, &store).expect("controller identity");

        // 1. Fresh VLESS node creation with server-held key model: no local secret_ref, empty reality_public_key.
        let vless_payload = CreateNodePayload {
            name: "sg-vless-shared".to_string(),
            protocol: "vless-reality".to_string(),
            ip: "198.51.100.21".to_string(),
            port: Some(443),
            sni: Some("www.cloudflare.com".to_string()),
            ..Default::default()
        };
        let created_vless = create_node_in_workspace(&ws, &store, &vless_payload).expect("create vless");
        let vless_id = created_vless["node_id"].as_str().expect("node_id").to_string();
        assert!(created_vless.get("secret_ref").is_none());
        assert_eq!(created_vless["reality_public_key"].as_str(), Some(""));

        // Seed synthetic remote observation showing another controller & a newer server public key + port drift.
        let now = unix_now();
        let obs_path = ws.join("nodes").join(&vless_id).join("observation.json");
        let seeded_obs = json!({
            "observed_at": now,
            "guest": {
                "service_status": "active",
                "port_listening": true,
                "udp_port_listening": false,
                "managed_files_valid": true,
                "pending_reconcile": false,
                "owner": {
                    "schema": 2,
                    "node_id": vless_id,
                    "revision": "rev-remote",
                    "controllers": {
                        "peer-ctrl-1": {
                            "label": "Office-PC",
                            "credentials": [{"id": "ctrl-peer-ctrl-1", "name": "Office-PC", "kind": "controller"}]
                        }
                    },
                    "config": {
                        "protocol": "vless-reality",
                        "listen_port": 8443,
                        "sni": "www.apple.com",
                        "source_cidr": "203.0.113.0/24",
                        "reality_public_key": "synthetic-pub-key-v2",
                        "reality_short_id": "a1b2c3d4"
                    }
                }
            }
        });
        atomic_write_json(&obs_path, &seeded_obs).expect("write seeded obs");

        // Update spec so initial pinned key differs from remote key, triggering serverKeyChanged drift.
        let spec_path = ws.join("nodes").join(&vless_id).join("spec.json");
        let mut spec_pinned = read_json_optional(&spec_path).expect("read vless spec");
        spec_pinned["reality_public_key"] = json!("synthetic-pub-key-v1");
        spec_pinned["reality_short_id"] = json!("00112233");
        atomic_write_json(&spec_path, &spec_pinned).expect("write pinned spec");

        let rstate = workspace::compute_remote_state(&spec_pinned, Some(&seeded_obs), Some(&local_cid));
        assert_eq!(rstate["remoteSchema"].as_u64(), Some(2));
        assert_eq!(rstate["otherControllerCount"].as_u64(), Some(1));
        assert_eq!(rstate["localControllerRegistered"].as_bool(), Some(false));
        assert_eq!(rstate["remoteDrift"]["hasDrift"].as_bool(), Some(true));
        assert_eq!(rstate["remoteDrift"]["serverKeyChanged"].as_bool(), Some(true));

        // Silent sync without accept_server_key_change MUST fail when server public key changed unexpectedly.
        assert!(workspace::sync_node_from_remote(&ws, &store, &vless_id, false).is_err());
        let synced = workspace::sync_node_from_remote(&ws, &store, &vless_id, true).expect("explicit sync");
        assert_eq!(synced["listen_port"].as_u64(), Some(8443));
        assert_eq!(synced["sni"].as_str(), Some("www.apple.com"));
        assert_eq!(synced["source_cidr"].as_str(), Some("203.0.113.0/24"));
        assert_eq!(synced["reality_public_key"].as_str(), Some("synthetic-pub-key-v2"));
        assert_eq!(synced["reality_short_id"].as_str(), Some("a1b2c3d4"));

        // 2. Bound device credentials appear alongside controller credential.
        let (dev, _) = devices::create_device(
            &ws,
            &store,
            &devices::CreateDevicePayload {
                name: "iPad-Pro".to_string(),
                platform: Some("iOS".to_string()),
                node_ids: vec![vless_id.clone()],
                wg_public_key: None,
                generate_ephemeral_wg: Some(false),
            },
        )
        .expect("create bound device");
        let resolved = devices::resolve_controller_remote_credentials(
            &ws,
            &store,
            &vless_id,
            &synced,
            &local_cid,
            &local_label,
        )
        .expect("resolve controller creds");
        assert!(resolved
            .controller_users
            .iter()
            .any(|u| u["id"].as_str() == Some(&format!("ctrl-{local_cid}"))));
        assert!(resolved
            .controller_users
            .iter()
            .any(|u| u["id"].as_str() == Some(&dev.id)));

        // 3. Plan risk grading & R3 second-confirmation guard in handle_approve_execute.
        let impl_digest = ssh::implementation_digest_for("vless-reality");
        let r2_plan = workspace::build_immutable_plan_with_options(
            &ws,
            &vless_id,
            workspace::PlanRequestOptions {
                action: "install".to_string(),
                ..Default::default()
            },
            &impl_digest,
        )
        .expect("build R2 plan");
        assert_eq!(r2_plan["risk"].as_str(), Some("R2"));
        assert_eq!(r2_plan["requires_r3_confirm"].as_bool(), Some(false));

        let state = AppState::new(ws.clone());
        for r3_action in ["rotate-server-key", "revoke-remote", "uninstall"] {
            let r3_plan = workspace::build_immutable_plan_with_options(
                &ws,
                &vless_id,
                workspace::PlanRequestOptions {
                    action: r3_action.to_string(),
                    revoke_controllers: if r3_action == "revoke-remote" {
                        vec!["peer-ctrl-1".to_string()]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                },
                &impl_digest,
            )
            .expect("build R3 plan");
            assert_eq!(r3_plan["risk"].as_str(), Some("R3"), "action={r3_action}");
            assert_eq!(r3_plan["requires_r3_confirm"].as_bool(), Some(true), "action={r3_action}");
            let r3_digest = r3_plan["digest"].as_str().unwrap().to_string();

            let err_missing = handle_approve_execute(&state, r3_digest.clone(), json!({}))
                .await
                .expect_err("missing R3 confirmation must reject");
            assert!(err_missing.contains("R3"), "unexpected err: {err_missing}");

            let err_wrong_name = handle_approve_execute(
                &state,
                r3_digest,
                json!({ "confirm_r3": true, "confirm_node_id": "wrong-node-name" }),
            )
            .await
            .expect_err("wrong confirm_node_id must reject");
            assert!(err_wrong_name.contains("R3"), "unexpected err: {err_wrong_name}");
        }

        // 4. join_existing WireGuard node allocates non-colliding IP, uses client_key_ref, and pins observation with rewritten node_id.
        let wg_srv_pub = base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]);
        let mut init_obs = json!({
            "service_status": "active",
            "udp_port_listening": true,
            "managed_files_valid": true,
            "pending_reconcile": false,
            "owner": {
                "schema": 2,
                "node_id": "remote-origin-name",
                "controllers": {
                    "peer-ctrl-1": { "label": "Office-PC", "credentials": [] }
                },
                "config": {
                    "protocol": "wireguard",
                    "listen_port": 51820,
                    "server_address": "10.203.10.1/24",
                    "source_cidr": "0.0.0.0/0",
                    "ipv4_egress": true,
                    "server_public_key": wg_srv_pub
                }
            }
        });
        // Add synthetic remote peer IP 10.203.10.2/32 in controllers to force allocator to pick >= .3.
        init_obs["owner"]["controllers"]["peer-ctrl-1"]["credentials"] = json!([
            { "id": "ctrl-peer-ctrl-1", "name": "Office-PC", "kind": "controller", "allowed_ips": "10.203.10.2/32" }
        ]);
        let wg_payload = CreateNodePayload {
            name: "wg-joined".to_string(),
            protocol: "wireguard".to_string(),
            ip: "198.51.100.33".to_string(),
            port: Some(51820),
            join_existing: Some(true),
            server_public_key: Some(wg_srv_pub.clone()),
            server_address: Some("10.203.10.1/24".to_string()),
            used_wg_ips: Some(vec!["10.203.10.2/32".to_string()]),
            initial_observation: Some(init_obs),
            ..Default::default()
        };
        let created_wg = create_node_in_workspace(&ws, &store, &wg_payload).expect("join existing wg");
        let wg_id = created_wg["node_id"].as_str().expect("wg node_id").to_string();
        assert!(created_wg.get("secret_ref").is_none());
        assert!(created_wg["client_key_ref"].is_object());
        assert_eq!(created_wg["server_public_key"].as_str(), Some(wg_srv_pub.as_str()));
        assert_ne!(created_wg["peer_address"].as_str(), Some("10.203.10.2/32"));

        let wg_obs = read_json_optional(&ws.join("nodes").join(&wg_id).join("observation.json"))
            .expect("pinned initial observation");
        assert_eq!(
            wg_obs["guest"]["node_id"].as_str(),
            Some(wg_id.as_str())
        );

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&secrets_dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn test_e2e_two_pcs_over_loopback_ssh_vless_and_wireguard() {
        use russh::keys::ssh_key::private::Ed25519Keypair;
        use russh::keys::PrivateKey;
        use russh::server::{self, Auth, Server as _, Session};
        use russh::ChannelId;
        use std::collections::HashMap;
        use std::io::Write;
        use std::process::{Command, Stdio};
        use std::sync::Arc;

        #[derive(Clone)]
        struct MockVpsServer {
            state_dir: PathBuf,
            runner_script: PathBuf,
            expected_password: String,
        }

        struct MockVpsSession {
            state_dir: PathBuf,
            runner_script: PathBuf,
            expected_password: String,
            exec_cmds: HashMap<ChannelId, String>,
            stdin_bufs: HashMap<ChannelId, Vec<u8>>,
        }

        impl server::Server for MockVpsServer {
            type Handler = MockVpsSession;

            fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
                MockVpsSession {
                    state_dir: self.state_dir.clone(),
                    runner_script: self.runner_script.clone(),
                    expected_password: self.expected_password.clone(),
                    exec_cmds: HashMap::new(),
                    stdin_bufs: HashMap::new(),
                }
            }
        }

        impl server::Handler for MockVpsSession {
            type Error = russh::Error;

            async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
                if password == self.expected_password {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    })
                }
            }

            async fn channel_open_session(
                &mut self,
                _channel: russh::Channel<server::Msg>,
                reply: server::ChannelOpenHandle,
                _session: &mut Session,
            ) -> Result<(), Self::Error> {
                let _ = reply.accept().await;
                Ok(())
            }

            async fn exec_request(
                &mut self,
                channel: ChannelId,
                data: &[u8],
                session: &mut Session,
            ) -> Result<(), Self::Error> {
                let cmd = String::from_utf8_lossy(data).to_string();
                let _ = session.channel_success(channel);
                if cmd.contains("PVM_SUDO_OK") {
                    let _ = session.data(channel, b"0\nPVM_SUDO_OK\n".as_slice());
                    let _ = session.exit_status_request(channel, 0);
                    let _ = session.eof(channel);
                    let _ = session.close(channel);
                } else {
                    self.exec_cmds.insert(channel, cmd);
                    self.stdin_bufs.insert(channel, Vec::new());
                }
                Ok(())
            }

            async fn data(
                &mut self,
                channel: ChannelId,
                data: &[u8],
                _session: &mut Session,
            ) -> Result<(), Self::Error> {
                if let Some(buf) = self.stdin_bufs.get_mut(&channel) {
                    buf.extend_from_slice(data);
                }
                Ok(())
            }

            async fn channel_eof(
                &mut self,
                channel: ChannelId,
                session: &mut Session,
            ) -> Result<(), Self::Error> {
                let Some(_cmd) = self.exec_cmds.remove(&channel) else {
                    return Ok(());
                };
                let stdin_data = self.stdin_bufs.remove(&channel).unwrap_or_default();
                let runner = self.runner_script.clone();
                let state_dir = self.state_dir.clone();

                let output = tokio::task::spawn_blocking(move || {
                    let mut child = Command::new("python")
                        .arg(&runner)
                        .arg("--state-dir")
                        .arg(&state_dir)
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .expect("spawn sandbox_agent_runner.py");
                    if let Some(mut child_in) = child.stdin.take() {
                        let _ = child_in.write_all(&stdin_data);
                    }
                    child.wait_with_output().expect("wait sandbox_agent_runner.py")
                })
                .await
                .expect("join sandbox runner");

                if !output.stdout.is_empty() {
                    let _ = session.data(channel, output.stdout);
                }
                if !output.stderr.is_empty() {
                    let _ = session.extended_data(channel, 1, output.stderr);
                }
                let code = output.status.code().unwrap_or(1) as u32;
                let _ = session.exit_status_request(channel, code);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                Ok(())
            }
        }

        let runner_script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("tests")
            .join("sandbox_agent_runner.py");
        assert!(runner_script.is_file(), "missing {}", runner_script.display());

        let vps_sandbox = temp_dir("e2e-vps-sandbox");
        let ws_a = temp_dir("e2e-pc-a-ws");
        let sec_a = temp_dir("e2e-pc-a-sec");
        let ws_b = temp_dir("e2e-pc-b-ws");
        let sec_b = temp_dir("e2e-pc-b-sec");
        let store_a = LocalSecretStore::new(&sec_a);
        let store_b = LocalSecretStore::new(&sec_b);
        let (cid_a, label_a) = backup::get_controller_identity(&ws_a, &store_a).expect("cid_a");
        let (cid_b, label_b) = backup::get_controller_identity(&ws_b, &store_b).expect("cid_b");
        assert_ne!(cid_a, cid_b);

        // Start in-process Ed25519 SSH server on 127.0.0.1:0
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        let host_kp = Ed25519Keypair::from_seed(&seed);
        let host_priv = PrivateKey::from(host_kp);
        let server_cfg = Arc::new(server::Config {
            keys: vec![host_priv],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind loopback ssh");
        let ssh_port = listener.local_addr().unwrap().port();
        let ssh_pw = "synthetic-e2e-ssh-pass-01".to_string();
        let mut mock_server = MockVpsServer {
            state_dir: vps_sandbox.clone(),
            runner_script: runner_script.clone(),
            expected_password: ssh_pw.clone(),
        };
        let server_task = tokio::spawn(async move {
            let _ = mock_server.run_on_socket(server_cfg, &listener).await;
        });

        let ssh_auth = ssh::SshAuth::Password(zeroize::Zeroizing::new(ssh_pw.clone()));

        // Helper: observe -> save observation.json -> plan -> mutate over real SSH -> pin server pubkey
        async fn deploy_node(
            ws: &Path,
            store: &LocalSecretStore,
            node_id: &str,
            cid: &str,
            label: &str,
            auth: &ssh::SshAuth,
            action: &str,
            confirm_r3: bool,
            revoke_controllers: Vec<String>,
        ) -> Result<Value, String> {
            let spec_path = ws.join("nodes").join(node_id).join("spec.json");
            let spec = read_json_optional(&spec_path).ok_or("missing spec")?;
            let proto = spec["protocol"].as_str().unwrap_or("vless-reality").to_string();
            let guest = ssh::observe_remote(&spec, auth).await?;
            atomic_write_json(
                &ws.join("nodes").join(node_id).join("observation.json"),
                &json!({ "observed_at": unix_now(), "guest": guest }),
            )?;
            let impl_digest = ssh::implementation_digest_for(&proto);
            let plan = workspace::build_immutable_plan_with_options(
                ws,
                node_id,
                workspace::PlanRequestOptions {
                    action: action.to_string(),
                    revoke_controllers: revoke_controllers.clone(),
                    ..Default::default()
                },
                &impl_digest,
            )?;
            let eff_spec = if proto == "wireguard" {
                workspace::ensure_wg_desktop_client_key(ws, store, node_id)?
            } else {
                spec.clone()
            };
            let resolved = devices::resolve_controller_remote_credentials(ws, store, node_id, &eff_spec, cid, label)?;
            let mut opts = ssh::MutateOptions {
                controller_id: Some(cid.to_string()),
                controller_label: Some(label.to_string()),
                controller_users: None,
                controller_peers: None,
                confirm_r3,
                rotate_server_key: action == "rotate-server-key",
                force_replace: false,
                revoke_controllers,
                revoke_credential_ids: vec![],
            };
            if proto == "wireguard" {
                opts.controller_peers = Some(resolved.controller_peers.clone());
            } else {
                opts.controller_users = Some(resolved.controller_users.clone());
            }
            let receipt = match ssh::mutate_remote(&plan, None, None, Some(&resolved), &opts, auth).await {
                Ok(r) => r,
                Err(e) if e.contains("退出码 None") => {
                    println!("[LIVE-RETRY] transient SSH drop ({e}), re-observing & retrying {action}...");
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let guest2 = ssh::observe_remote(&spec, auth).await?;
                    atomic_write_json(
                        &ws.join("nodes").join(node_id).join("observation.json"),
                        &json!({ "observed_at": unix_now(), "guest": guest2 }),
                    )?;
                    let plan2 = workspace::build_immutable_plan_with_options(
                        ws,
                        node_id,
                        workspace::PlanRequestOptions {
                            action: action.to_string(),
                            revoke_controllers: opts.revoke_controllers.clone(),
                            ..Default::default()
                        },
                        &impl_digest,
                    )?;
                    ssh::mutate_remote(&plan2, None, None, Some(&resolved), &opts, auth).await?
                }
                Err(e) => return Err(e),
            };
            if let Some(after) = receipt.get("baseline") {
                atomic_write_json(
                    &ws.join("nodes").join(node_id).join("observation.json"),
                    &json!({ "observed_at": unix_now(), "guest": after }),
                )?;
                let _ = workspace::pin_applied_server_public_fields(
                    ws,
                    node_id,
                    after,
                    action == "rotate-server-key",
                )?;
            }
            Ok(receipt)
        }

        // === PART 1: VLESS+Reality Two-PC Full Lifecycle ===
        let scanned = ssh::scan_host_key("127.0.0.1", ssh_port).await.expect("scan_host_key");
        let host_key = scanned["host_key"].as_str().unwrap().to_string();

        // 1. PC-A creates & deploys VLESS node (server generates Reality keypair)
        let node_a = create_node_in_workspace(
            &ws_a,
            &store_a,
            &CreateNodePayload {
                name: "e2e-vless-a".to_string(),
                protocol: "vless-reality".to_string(),
                ip: "127.0.0.1".to_string(),
                port: Some(443),
                sni: Some("www.cloudflare.com".to_string()),
                ssh_user: Some("root".to_string()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("password".to_string()),
                ssh_password: Some(ssh_pw.clone()),
                host_key: Some(host_key.clone()),
                ..Default::default()
            },
        )
        .expect("pc-a create vless");
        let node_a_id = node_a["node_id"].as_str().unwrap().to_string();
        assert_eq!(node_a["reality_public_key"].as_str(), Some(""));

        let rec_a1 = deploy_node(&ws_a, &store_a, &node_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("pc-a deploy vless");
        assert_eq!(rec_a1["status"].as_str(), Some("applied"));

        let spec_a_after = read_json_optional(&ws_a.join("nodes").join(&node_a_id).join("spec.json")).unwrap();
        let vps_pub_1 = spec_a_after["reality_public_key"].as_str().unwrap().to_string();
        let vps_sid_1 = spec_a_after["reality_short_id"].as_str().unwrap().to_string();
        assert!(!vps_pub_1.is_empty(), "VPS must generate & return reality_public_key");
        assert!(!vps_sid_1.is_empty(), "VPS must generate & return reality_short_id");

        // PC-A binds a mobile device and reconciles
        let (iphone_a, _) = devices::create_device(
            &ws_a,
            &store_a,
            &devices::CreateDevicePayload {
                name: "iPhone-A".to_string(),
                platform: Some("iOS".to_string()),
                node_ids: vec![node_a_id.clone()],
                wg_public_key: None,
                generate_ephemeral_wg: Some(false),
            },
        )
        .expect("pc-a create iPhone");
        deploy_node(&ws_a, &store_a, &node_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("pc-a deploy with iPhone");

        let sb_cfg_before: Value = serde_json::from_str(
            &std::fs::read_to_string(vps_sandbox.join("singbox/etc/config.json")).unwrap(),
        )
        .unwrap();
        let vps_priv_1 = sb_cfg_before["inbounds"][0]["tls"]["reality"]["private_key"]
            .as_str()
            .unwrap()
            .to_string();
        let uri_a_before = clash::render_proxy_uris(&ws_a, &store_a, None).unwrap()[0].uri.clone();
        assert!(uri_a_before.contains(&format!("pbk={vps_pub_1}")));

        // 2. PC-B runs real probe_ssh_login -> auto-discovers PC-A's VLESS deployment!
        let probe_b = ssh::probe_ssh_login("127.0.0.1", ssh_port, Some("root"), Some(&host_key), &ssh_auth)
            .await
            .expect("pc-b probe_ssh_login");
        assert_eq!(probe_b["ok"].as_bool(), Some(true));
        let disc = &probe_b["discovered"];
        assert_eq!(disc["protocol"].as_str(), Some("vless-reality"));
        assert_eq!(disc["listen_port"].as_u64(), Some(443));
        assert_eq!(disc["reality_public_key"].as_str(), Some(vps_pub_1.as_str()));
        assert_eq!(disc["reality_short_id"].as_str(), Some(vps_sid_1.as_str()));

        // PC-B joins existing deployment incrementally
        let node_b = create_node_in_workspace(
            &ws_b,
            &store_b,
            &CreateNodePayload {
                name: "e2e-vless-b".to_string(),
                protocol: "vless-reality".to_string(),
                ip: "127.0.0.1".to_string(),
                port: Some(443),
                sni: Some(disc["sni"].as_str().unwrap().to_string()),
                ssh_user: Some("root".to_string()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("password".to_string()),
                ssh_password: Some(ssh_pw.clone()),
                host_key: Some(host_key.clone()),
                join_existing: Some(true),
                reality_public_key: Some(vps_pub_1.clone()),
                reality_short_id: Some(vps_sid_1.clone()),
                initial_observation: disc.get("observation").cloned(),
                ..Default::default()
            },
        )
        .expect("pc-b join vless");
        let node_b_id = node_b["node_id"].as_str().unwrap().to_string();

        deploy_node(&ws_b, &store_b, &node_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("pc-b incremental deploy");

        // 3. Verify VPS Reality private key is UNCHANGED and all 3 users (PC-A, iPhone-A, PC-B) coexist!
        let sb_cfg_after: Value = serde_json::from_str(
            &std::fs::read_to_string(vps_sandbox.join("singbox/etc/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            sb_cfg_after["inbounds"][0]["tls"]["reality"]["private_key"].as_str(),
            Some(vps_priv_1.as_str()),
            "PC-B join MUST preserve VPS Reality private key"
        );
        let active_users = sb_cfg_after["inbounds"][0]["users"].as_array().unwrap();
        assert_eq!(active_users.len(), 3, "PC-A + iPhone-A + PC-B must all coexist");
        let user_names: Vec<&str> = active_users.iter().filter_map(|u| u["name"].as_str()).collect();
        assert!(
            user_names.iter().any(|n| *n == iphone_a.id.as_str()),
            "iPhone-A credential id {} must be active in sing-box users {:?}",
            iphone_a.id,
            user_names
        );
        // PC-A's URI still matches active VPS public key & short_id!
        let uri_a_after = clash::render_proxy_uris(&ws_a, &store_a, None).unwrap()[0].uri.clone();
        assert_eq!(uri_a_before, uri_a_after);

        // 4. R2 shared param update by PC-B (port 8443, sni www.apple.com) -> PC-A detects drift & syncs
        let mut spec_b = read_json_optional(&ws_b.join("nodes").join(&node_b_id).join("spec.json")).unwrap();
        spec_b["listen_port"] = json!(8443);
        spec_b["sni"] = json!("www.apple.com");
        atomic_write_json(&ws_b.join("nodes").join(&node_b_id).join("spec.json"), &spec_b).unwrap();
        deploy_node(&ws_b, &store_b, &node_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("pc-b R2 shared param update");

        let spec_a_cur = read_json_optional(&ws_a.join("nodes").join(&node_a_id).join("spec.json")).unwrap();
        let guest_a_drift = ssh::observe_remote(&spec_a_cur, &ssh_auth).await.expect("pc-a observe drift");
        let obs_a_doc = json!({ "observed_at": unix_now(), "guest": guest_a_drift });
        atomic_write_json(&ws_a.join("nodes").join(&node_a_id).join("observation.json"), &obs_a_doc).unwrap();
        let rstate_a = workspace::compute_remote_state(&spec_a_cur, Some(&obs_a_doc), Some(&cid_a));
        assert_eq!(rstate_a["remoteDrift"]["hasDrift"].as_bool(), Some(true));
        assert_eq!(rstate_a["remoteDrift"]["serverKeyChanged"].as_bool(), Some(false));
        assert_eq!(rstate_a["otherControllerCount"].as_u64(), Some(1));

        let synced_a = workspace::sync_node_from_remote(&ws_a, &store_a, &node_a_id, false).expect("pc-a sync R2 drift");
        assert_eq!(synced_a["listen_port"].as_u64(), Some(8443));
        assert_eq!(synced_a["sni"].as_str(), Some("www.apple.com"));

        // 5. R3 guards over real SSH: rotate without confirm_r3 rejected; revoke PC-A + rotate with confirm_r3 succeed
        let err_rot = deploy_node(
            &ws_b,
            &store_b,
            &node_b_id,
            &cid_b,
            &label_b,
            &ssh_auth,
            "rotate-server-key",
            false,
            vec![],
        )
        .await
        .expect_err("rotate-server-key without confirm_r3 must fail at remote agent");
        assert!(err_rot.contains("confirm_r3") || err_rot.contains("R3"), "err={err_rot}");

        deploy_node(
            &ws_b,
            &store_b,
            &node_b_id,
            &cid_b,
            &label_b,
            &ssh_auth,
            "revoke-remote",
            true,
            vec![cid_a.clone()],
        )
        .await
        .expect("pc-b R3 revoke pc-a");
        let sb_cfg_revoked: Value = serde_json::from_str(
            &std::fs::read_to_string(vps_sandbox.join("singbox/etc/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            sb_cfg_revoked["inbounds"][0]["users"].as_array().unwrap().len(),
            1,
            "only PC-B should remain after revoking PC-A partition"
        );

        deploy_node(
            &ws_b,
            &store_b,
            &node_b_id,
            &cid_b,
            &label_b,
            &ssh_auth,
            "rotate-server-key",
            true,
            vec![],
        )
        .await
        .expect("pc-b R3 rotate server key");
        let spec_b_rot = read_json_optional(&ws_b.join("nodes").join(&node_b_id).join("spec.json")).unwrap();
        let vps_pub_2 = spec_b_rot["reality_public_key"].as_str().unwrap().to_string();
        assert_ne!(vps_pub_2, vps_pub_1, "rotated server key must differ");

        // PC-A observes rotated key -> silent sync refused -> explicit sync accepted
        let guest_a_rot = ssh::observe_remote(&synced_a, &ssh_auth).await.expect("pc-a observe rotated");
        atomic_write_json(
            &ws_a.join("nodes").join(&node_a_id).join("observation.json"),
            &json!({ "observed_at": unix_now(), "guest": guest_a_rot }),
        )
        .unwrap();
        assert!(workspace::sync_node_from_remote(&ws_a, &store_a, &node_a_id, false).is_err());
        let synced_a2 = workspace::sync_node_from_remote(&ws_a, &store_a, &node_a_id, true).expect("explicit key sync");
        assert_eq!(synced_a2["reality_public_key"].as_str(), Some(vps_pub_2.as_str()));

        // === PART 2: WireGuard Two-PC Full Lifecycle over same loopback SSH ===
        let wg_a = create_node_in_workspace(
            &ws_a,
            &store_a,
            &CreateNodePayload {
                name: "e2e-wg-a".to_string(),
                protocol: "wireguard".to_string(),
                ip: "127.0.0.1".to_string(),
                port: Some(51820),
                ssh_user: Some("root".to_string()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("password".to_string()),
                ssh_password: Some(ssh_pw.clone()),
                host_key: Some(host_key.clone()),
                ..Default::default()
            },
        )
        .expect("pc-a create wg");
        let wg_a_id = wg_a["node_id"].as_str().unwrap().to_string();
        deploy_node(&ws_a, &store_a, &wg_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("pc-a deploy wg");

        let wg_a_spec = read_json_optional(&ws_a.join("nodes").join(&wg_a_id).join("spec.json")).unwrap();
        let wg_srv_pub = wg_a_spec["server_public_key"].as_str().unwrap().to_string();
        let wg_srv_addr = wg_a_spec["server_address"].as_str().unwrap().to_string();
        let wg_a_ip = wg_a_spec["peer_address"].as_str().unwrap().to_string();
        assert!(!wg_srv_pub.is_empty());

        let probe_b_wg = ssh::probe_ssh_login("127.0.0.1", ssh_port, Some("root"), Some(&host_key), &ssh_auth)
            .await
            .expect("pc-b probe wg");
        let wg_disc = probe_b_wg["deployments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["protocol"].as_str() == Some("wireguard"))
            .expect("must discover wireguard deployment");
        assert_eq!(wg_disc["server_public_key"].as_str(), Some(wg_srv_pub.as_str()));
        let used_ips: Vec<String> = wg_disc["used_wg_ips"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        assert!(used_ips.contains(&wg_a_ip));

        let wg_b = create_node_in_workspace(
            &ws_b,
            &store_b,
            &CreateNodePayload {
                name: "e2e-wg-b".to_string(),
                protocol: "wireguard".to_string(),
                ip: "127.0.0.1".to_string(),
                port: Some(51820),
                ssh_user: Some("root".to_string()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("password".to_string()),
                ssh_password: Some(ssh_pw.clone()),
                host_key: Some(host_key.clone()),
                join_existing: Some(true),
                server_public_key: Some(wg_srv_pub.clone()),
                server_address: Some(wg_srv_addr),
                used_wg_ips: Some(used_ips),
                initial_observation: wg_disc.get("observation").cloned(),
                ..Default::default()
            },
        )
        .expect("pc-b join wg");
        let wg_b_id = wg_b["node_id"].as_str().unwrap().to_string();
        assert_ne!(wg_b["peer_address"].as_str(), Some(wg_a_ip.as_str()));

        deploy_node(&ws_b, &store_b, &wg_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("pc-b deploy wg");

        let wg_conf = std::fs::read_to_string(vps_sandbox.join("wireguard/etc_wg/wg0.conf")).unwrap();
        assert_eq!(wg_conf.matches("[Peer]").count(), 2, "both PC-A and PC-B peers must coexist in wg0.conf");
        assert!(wg_conf.contains(wg_a_spec["peer_public_key"].as_str().unwrap()));
        assert!(wg_conf.contains(wg_b["peer_public_key"].as_str().unwrap()));

        server_task.abort();
        let _ = std::fs::remove_dir_all(&vps_sandbox);
        let _ = std::fs::remove_dir_all(&ws_a);
        let _ = std::fs::remove_dir_all(&sec_a);
        let _ = std::fs::remove_dir_all(&ws_b);
        let _ = std::fs::remove_dir_all(&sec_b);
    }

    #[ignore]
    #[tokio::test]
    async fn live_verify_authorized_workspace_node() {
        let real_ws = default_workspace_path();
        assert!(real_ws.is_dir(), "workspace missing: {}", real_ws.display());
        let store = LocalSecretStore::open_default().expect("open DPAPI store");

        let node_id = std::env::var("PVM_LIVE_NODE_ID").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
            std::fs::read_dir(real_ws.join("nodes"))
                .expect("nodes dir missing")
                .flatten()
                .filter(|e| e.path().join("spec.json").is_file())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .next()
                .expect("no node spec.json found in workspace")
        });

        let real_spec_path = real_ws.join("nodes").join(&node_id).join("spec.json");
        let orig_spec = read_json_optional(&real_spec_path).expect("target node spec.json missing");
        let endpoint = orig_spec["endpoint"].as_str().expect("endpoint").to_string();
        let ssh_port = orig_spec["ssh_port"].as_u64().unwrap_or(22) as u16;
        let protocol = orig_spec["protocol"].as_str().unwrap_or("vless-reality").to_string();
        println!(
            "[LIVE 0] Target node={node_id} protocol={protocol} ssh_port={ssh_port} auth_mode={}",
            orig_spec["ssh_auth_mode"]
        );

        // Clone only spec.json & settings.json into an isolated temp workspace so real ~/.pvm-workspace stays clean.
        let iso_ws = temp_dir("live-v020-iso");
        let iso_spec_path = iso_ws.join("nodes").join(&node_id).join("spec.json");
        std::fs::create_dir_all(iso_ws.join("nodes").join(&node_id)).unwrap();
        atomic_write_json(&iso_spec_path, &orig_spec).unwrap();
        if let Some(real_settings) = read_json_optional(&real_ws.join("settings.json")) {
            atomic_write_json(&iso_ws.join("settings.json"), &real_settings).unwrap();
        }
        let state = AppState::new(iso_ws.clone());

        // 1. Host key pinning + read-only observation
        let scanned = ssh::scan_host_key(&endpoint, ssh_port)
            .await
            .expect("scan_host_key failed");
        assert_eq!(scanned["host_key"].as_str(), orig_spec["host_key"].as_str());
        println!("[LIVE 1] Host key pinned match fp={}", scanned["fingerprint"]);

        let obs1 = handle_observe_node(&state, node_id.clone())
            .await
            .expect("initial observe failed");
        println!(
            "[LIVE 1] Initial observe ok port_listening={}",
            obs1["observation"]["guest"]["port_listening"]
        );

        // 2. Stage 1: Plan diffs + persisted cancel blocks subsequent approval
        let plan_cancel = handle_create_plan(&state, node_id.clone(), json!({"action": "install"}))
            .await
            .expect("create cancel-test plan");
        let cancel_digest = plan_cancel["plan"]["digest"].as_str().unwrap().to_string();
        let cancel_diffs = plan_cancel["plan"]["diffs"].as_array().expect("diffs array");
        assert!(!cancel_diffs.is_empty(), "plan diffs must not be empty");
        assert!(plan_cancel["plan"]["created_at"].as_u64().unwrap_or(0) > 0);
        handle_cancel_plan(&state, cancel_digest.clone())
            .await
            .expect("persist cancel plan");
        assert!(
            handle_approve_execute(&state, cancel_digest, json!({})).await.is_err(),
            "cancelled plan must reject approval"
        );
        println!("[LIVE 2] Stage 1 plan diffs ({} items) + persisted cancel verified", cancel_diffs.len());

        // 3. Stage 3: Multi-device independent credentials + single-device revoke isolation
        let (dev_a, _) = devices::create_device(
            &iso_ws,
            &store,
            &devices::CreateDevicePayload {
                name: "live-verify-dev-a".to_string(),
                platform: Some("mobile".to_string()),
                node_ids: vec![node_id.clone()],
                wg_public_key: None,
                generate_ephemeral_wg: Some(true),
            },
        )
        .expect("create dev_a");
        let (dev_b, _) = devices::create_device(
            &iso_ws,
            &store,
            &devices::CreateDevicePayload {
                name: "live-verify-dev-b".to_string(),
                platform: Some("laptop".to_string()),
                node_ids: vec![node_id.clone()],
                wg_public_key: None,
                generate_ephemeral_wg: Some(true),
            },
        )
        .expect("create dev_b");

        let sec_a = store
            .get(if protocol == "hysteria2" { &dev_a.hy2_password_ref } else { &dev_a.vless_uuid_ref })
            .expect("dev_a secret");
        let sec_b = store
            .get(if protocol == "hysteria2" { &dev_b.hy2_password_ref } else { &dev_b.vless_uuid_ref })
            .expect("dev_b secret");

        handle_observe_node(&state, node_id.clone()).await.expect("observe before multi-dev");
        let plan_multi = handle_create_plan(&state, node_id.clone(), json!({"action": "install"}))
            .await
            .expect("plan multi-dev");
        let multi_diffs = plan_multi["plan"]["diffs"].as_array().unwrap();
        assert!(
            multi_diffs.iter().any(|d| d["field"] == "devices.credentials"),
            "expected devices.credentials diff in multi-device plan"
        );
        let multi_digest = plan_multi["plan"]["digest"].as_str().unwrap().to_string();
        let multi_res = match handle_approve_execute(&state, multi_digest, json!({})).await {
            Ok(v) => v,
            Err(e) => {
                if let Ok(logs) = state.logs.lock() {
                    for entry in logs.iter().take(6) {
                        println!("[LIVE LOG] {}", entry);
                    }
                }
                panic!("apply multi-dev convergence: {e:?}");
            }
        };
        assert_eq!(multi_res["status"].as_str(), Some("applied"));

        let cur_spec = read_json_optional(&iso_spec_path).unwrap();
        let probe_a1 = probe_node_async(&cur_spec, &sec_a, false).await.expect("probe dev_a");
        let probe_b1 = probe_node_async(&cur_spec, &sec_b, false).await.expect("probe dev_b");
        assert_eq!(probe_a1["ok"].as_bool(), Some(true), "dev_a must connect: {probe_a1}");
        assert_eq!(probe_b1["ok"].as_bool(), Some(true), "dev_b must connect: {probe_b1}");
        println!(
            "[LIVE 3a] Both independent devices connected: dev_a={}ms, dev_b={}ms",
            probe_a1["latency_ms"], probe_b1["latency_ms"]
        );

        // Revoke dev_b -> converge -> dev_a MUST still work, dev_b MUST fail!
        devices::revoke_device(&iso_ws, &store, &dev_b.id).expect("revoke dev_b");
        handle_observe_node(&state, node_id.clone()).await.expect("observe after revoke");
        let plan_rev = handle_create_plan(&state, node_id.clone(), json!({"action": "install"}))
            .await
            .expect("plan after revoke");
        let rev_digest = plan_rev["plan"]["digest"].as_str().unwrap().to_string();
        let rev_res = handle_approve_execute(&state, rev_digest, json!({}))
            .await
            .expect("apply revoke convergence");
        assert_eq!(rev_res["status"].as_str(), Some("applied"));

        let cur_spec2 = read_json_optional(&iso_spec_path).unwrap();
        let probe_a2 = probe_node_async(&cur_spec2, &sec_a, false).await.expect("probe dev_a after revoke");
        let probe_b2 = probe_node_async(&cur_spec2, &sec_b, false).await.expect("probe revoked dev_b");
        assert_eq!(probe_a2["ok"].as_bool(), Some(true), "dev_a must stay connected after dev_b revoked: {probe_a2}");
        assert_eq!(probe_b2["ok"].as_bool(), Some(false), "revoked dev_b must be rejected: {probe_b2}");
        println!(
            "[LIVE 3b] Revoke isolation verified: dev_a ok ({}ms), revoked dev_b rejected (ok=false)",
            probe_a2["latency_ms"]
        );

        // 4. Stage 2 & Stage 4: Encrypted backup + cross-device restore + 3-client routing on live node
        let mut rcfg = routing::preset_routing_config("ai-streaming");
        rcfg.custom_rules.push(routing::CustomRuleEntry {
            id: "live-r1".to_string(),
            rule_type: "DOMAIN-SUFFIX".to_string(),
            value: "corp.example.internal".to_string(),
            target: "DIRECT".to_string(),
            enabled: true,
            note: "live verify".to_string(),
        });
        routing::save_routing_config(&iso_ws, &rcfg).expect("save live routing");

        let clash_yaml = routing::render_clash_yaml(&iso_ws, &store, None, Some("url-test"), Some(&dev_a.id), None)
            .expect("render clash for dev_a");
        let sb_json_raw = routing::render_singbox_json(&iso_ws, &store, None, Some("url-test"), Some(&dev_a.id), None)
            .expect("render singbox for dev_a");
        let sb_parsed: Value = serde_json::from_str(&sb_json_raw).expect("valid sing-box JSON");
        let sr_conf = routing::render_shadowrocket_conf(&iso_ws, None).expect("render shadowrocket conf");
        assert!(clash_yaml.contains("DOMAIN-SUFFIX,corp.example.internal,DIRECT"));
        assert!(sb_parsed["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == node_id));
        assert!(sr_conf.contains("DOMAIN-SUFFIX,corp.example.internal,DIRECT"));
        println!("[LIVE 4] Stage 4 three-client routing compilation verified for live node + device");

        let bk = backup::create_backup(&iso_ws, &store, None).expect("create live encrypted backup");
        let bk_verify = backup::verify_backup_in_workspace(&iso_ws, &bk.id, None).expect("verify backup");
        assert_eq!(bk_verify["ok"].as_bool(), Some(true));
        let bk_dry = backup::dry_run_restore(&iso_ws, &store, &bk.id, None, None).expect("dry-run restore");
        assert_eq!(bk_dry["nodes_count"].as_u64(), Some(1));
        let kit = backup::export_recovery_kit(&iso_ws, &store).expect("export recovery kit");
        let dst_ws = temp_dir("live-v020-restore-dst");
        let dst_sec = temp_dir("live-v020-restore-sec");
        let dst_store = LocalSecretStore::new(&dst_sec);
        let restored = backup::apply_restore(
            &dst_ws,
            &dst_store,
            &bk.path,
            kit["age_secret_key"].as_str(),
            kit["trusted_signing_public_key_hex"].as_str(),
            false,
        )
        .expect("cross-device restore of live backup");
        assert_eq!(restored["nodes_count"].as_u64(), Some(1));
        println!(
            "[LIVE 5] Stage 2 age+Ed25519 backup (G{}) + verify + dry-run + cross-device restore (G{}) verified",
            bk.generation, restored["new_generation"]
        );

        // Revoke temporary dev_a & backup keys in default store
        devices::revoke_device(&iso_ws, &store, &dev_a.id).expect("revoke dev_a");
        if let Some(auth) = backup::load_authority(&iso_ws) {
            let _ = store.revoke(&auth.age_identity_ref);
            let _ = store.revoke(&auth.signing_key_ref);
        }

        // 5. Stage 1: R3 uninstall -> verify remote purged -> clean restore to original spec + speed probe
        let _ = std::fs::remove_file(iso_ws.join("devices.json"));
        atomic_write_json(&iso_spec_path, &orig_spec).unwrap();

        handle_observe_node(&state, node_id.clone()).await.expect("observe before uninstall");
        let plan_un = handle_create_plan(&state, node_id.clone(), json!({"action": "uninstall"}))
            .await
            .expect("create R3 uninstall plan");
        let un_digest = plan_un["plan"]["digest"].as_str().unwrap().to_string();
        let un_res = handle_approve_execute(&state, un_digest, json!({"confirm_r3": true, "confirm_node_id": node_id}))
            .await
            .expect("execute R3 uninstall");
        assert_eq!(un_res["status"].as_str(), Some("applied"));

        let obs_after_un = handle_observe_node(&state, node_id.clone())
            .await
            .expect("observe after uninstall");
        assert_eq!(obs_after_un["observation"]["guest"]["port_listening"].as_bool(), Some(false));
        assert!(obs_after_un["observation"]["guest"]["owner"].is_null());
        println!("[LIVE 6a] Stage 1 R3 uninstall verified: port_listening=false, owner=null");

        // Re-install clean original single-user config so the node is fully restored & healthy!
        let plan_restore = handle_create_plan(&state, node_id.clone(), json!({"action": "install"}))
            .await
            .expect("create clean re-install plan");
        let restore_digest = plan_restore["plan"]["digest"].as_str().unwrap().to_string();
        let restore_res = handle_approve_execute(&state, restore_digest, json!({}))
            .await
            .expect("execute clean re-install");
        assert_eq!(restore_res["status"].as_str(), Some("applied"));

        let final_probe = handle_probe_nodes(&state, json!({ "node_id": node_id, "speed_test": true }))
            .await
            .expect("final speed probe");
        assert_eq!(final_probe["ok"].as_bool(), Some(true), "final probe failed: {final_probe}");
        let r0 = &final_probe["results"][0];
        println!(
            "[LIVE 6b] Clean re-install + speed probe verified: latency={}ms download={}Mbps",
            r0["latency_ms"], r0["download_mbps"]
        );

        // Refresh observation.json in real ~/.pvm-workspace so user's desktop app sees fresh healthy state.
        let real_state = AppState::new(real_ws);
        let real_obs = handle_observe_node(&real_state, node_id.clone())
            .await
            .expect("refresh real workspace observation");
        assert_eq!(real_obs["observation"]["guest"]["port_listening"].as_bool(), Some(true));
        println!("[LIVE 7] Real ~/.pvm-workspace observation refreshed & {node_id} healthy");

        let _ = std::fs::remove_dir_all(&iso_ws);
        let _ = std::fs::remove_dir_all(&dst_ws);
        let _ = std::fs::remove_dir_all(&dst_sec);
    }

    #[cfg(windows)]
    #[ignore]
    #[tokio::test]
    async fn live_verify_two_pcs_all_protocols() {
        let host = std::env::var("PVM_LIVE_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .expect("PVM_LIVE_HOST must be set to an authorized non-production test VPS IP");
        let ssh_user = std::env::var("PVM_LIVE_USER").unwrap_or_else(|_| "pvm".to_string());
        let ssh_port: u16 = std::env::var("PVM_LIVE_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(22);
        let key_path_raw = std::env::var("PVM_LIVE_KEY_PATH").unwrap_or_else(|_| "~/.ssh/pvm_ed25519".to_string());
        let key_path_resolved = if let Some(rest) = key_path_raw.strip_prefix("~/") {
            let home = std::env::var("USERPROFILE")
                .or_else(|_| std::env::var("HOME"))
                .expect("USERPROFILE/HOME");
            PathBuf::from(home).join(rest)
        } else {
            PathBuf::from(&key_path_raw)
        };
        assert!(key_path_resolved.is_file(), "SSH key missing: {}", key_path_resolved.display());
        let ssh_auth = ssh::SshAuth::Key(key_path_resolved);

        let ws_a = temp_dir("live-iso-pc-a");
        let sec_a = temp_dir("live-iso-sec-a");
        let store_a = LocalSecretStore::new(&sec_a);

        let ws_b = temp_dir("live-iso-pc-b");
        let sec_b = temp_dir("live-iso-sec-b");
        let store_b = LocalSecretStore::new(&sec_b);

        let (cid_a, label_a) = backup::get_controller_identity(&ws_a, &store_a).expect("cid_a");
        let (cid_b, label_b) = backup::get_controller_identity(&ws_b, &store_b).expect("cid_b");
        assert_ne!(cid_a, cid_b);
        println!("[LIVE-MULTI] target={ssh_user}@{host}:{ssh_port} cid_a={cid_a} cid_b={cid_b}");

        async fn deploy_live(
            ws: &Path,
            store: &LocalSecretStore,
            node_id: &str,
            cid: &str,
            label: &str,
            auth: &ssh::SshAuth,
            action: &str,
            confirm_r3: bool,
            revoke_controllers: Vec<String>,
        ) -> Result<Value, String> {
            let spec_path = ws.join("nodes").join(node_id).join("spec.json");
            let spec = read_json_optional(&spec_path).ok_or("missing spec")?;
            let proto = spec["protocol"].as_str().unwrap_or("vless-reality").to_string();
            let guest = ssh::observe_remote(&spec, auth).await?;
            atomic_write_json(
                &ws.join("nodes").join(node_id).join("observation.json"),
                &json!({ "observed_at": unix_now(), "guest": guest }),
            )?;
            let impl_digest = ssh::implementation_digest_for(&proto);
            let plan = workspace::build_immutable_plan_with_options(
                ws,
                node_id,
                workspace::PlanRequestOptions {
                    action: action.to_string(),
                    revoke_controllers: revoke_controllers.clone(),
                    ..Default::default()
                },
                &impl_digest,
            )?;
            let eff_spec = if proto == "wireguard" {
                workspace::ensure_wg_desktop_client_key(ws, store, node_id)?
            } else {
                spec.clone()
            };
            let resolved = devices::resolve_controller_remote_credentials(ws, store, node_id, &eff_spec, cid, label)?;
            let mut opts = ssh::MutateOptions {
                controller_id: Some(cid.to_string()),
                controller_label: Some(label.to_string()),
                controller_users: None,
                controller_peers: None,
                confirm_r3,
                rotate_server_key: action == "rotate-server-key",
                force_replace: false,
                revoke_controllers,
                revoke_credential_ids: vec![],
            };
            if proto == "wireguard" {
                opts.controller_peers = Some(resolved.controller_peers.clone());
            } else {
                opts.controller_users = Some(resolved.controller_users.clone());
            }
            let receipt = match ssh::mutate_remote(&plan, None, None, Some(&resolved), &opts, auth).await {
                Ok(r) => r,
                Err(e) if e.contains("退出码 None") => {
                    println!("[LIVE-RETRY] transient SSH drop ({e}), re-observing & retrying {action}...");
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let guest2 = ssh::observe_remote(&spec, auth).await?;
                    atomic_write_json(
                        &ws.join("nodes").join(node_id).join("observation.json"),
                        &json!({ "observed_at": unix_now(), "guest": guest2 }),
                    )?;
                    let plan2 = workspace::build_immutable_plan_with_options(
                        ws,
                        node_id,
                        workspace::PlanRequestOptions {
                            action: action.to_string(),
                            revoke_controllers: opts.revoke_controllers.clone(),
                            ..Default::default()
                        },
                        &impl_digest,
                    )?;
                    ssh::mutate_remote(&plan2, None, None, Some(&resolved), &opts, auth).await?
                }
                Err(e) => return Err(e),
            };
            if let Some(after) = receipt.get("baseline") {
                atomic_write_json(
                    &ws.join("nodes").join(node_id).join("observation.json"),
                    &json!({ "observed_at": unix_now(), "guest": after }),
                )?;
                let _ = workspace::pin_applied_server_public_fields(
                    ws,
                    node_id,
                    after,
                    action == "rotate-server-key",
                )?;
            }
            Ok(receipt)
        }

        let run_local_probes = std::env::var("PVM_LIVE_PROBE").as_deref() == Ok("1");
        let maybe_probe = |spec: Value, secret: Vec<u8>| async move {
            if run_local_probes {
                probe_node_async(&spec, &secret, false).await.expect("probe_node_async")
            } else {
                json!({ "ok": Value::Null, "latency_ms": Value::Null, "error": "skipped (VM+Host TUN; set PVM_LIVE_PROBE=1 to run local Mihomo probes)" })
            }
        };

        let scanned = ssh::scan_host_key(&host, ssh_port).await.expect("scan_host_key");
        let host_key = scanned["host_key"].as_str().expect("host_key").to_string();
        println!("[LIVE-MULTI] Host key pinned fp={}", scanned["fingerprint"]);

        let initial_probe = ssh::probe_ssh_login(&host, ssh_port, Some(&ssh_user), Some(&host_key), &ssh_auth)
            .await
            .expect("initial probe_ssh_login");
        println!("[LIVE-MULTI] Initial remote discovery: {}", initial_probe["discovered"]);

        // Helper to uninstall a protocol cleanly via a disposable node spec
        async fn force_uninstall(
            ws: &Path,
            store: &LocalSecretStore,
            cid: &str,
            label: &str,
            host: &str,
            ssh_user: &str,
            ssh_port: u16,
            key_path: &str,
            host_key: &str,
            auth: &ssh::SshAuth,
            proto: &str,
            tag: &str,
        ) {
            let nid = format!("clean-{tag}");
            let _ = create_node_in_workspace(
                ws,
                store,
                &CreateNodePayload {
                    name: nid.clone(),
                    protocol: proto.to_string(),
                    ip: host.to_string(),
                    port: Some(if proto == "wireguard" { 51820 } else if proto == "hysteria2" { 8443 } else { 443 }),
                    sni: Some("www.apple.com".to_string()),
                    ssh_user: Some(ssh_user.to_string()),
                    ssh_port: Some(ssh_port),
                    ssh_auth_mode: Some("custom-key".to_string()),
                    ssh_key_path: Some(key_path.to_string()),
                    host_key: Some(host_key.to_string()),
                    ..Default::default()
                },
            );
            let res = deploy_live(ws, store, &nid, cid, label, auth, "uninstall", true, vec![]).await;
            println!("[LIVE-CLEANUP] uninstall {proto} ({tag}): ok={} err={:?}", res.is_ok(), res.err());
            let _ = delete_node_in_workspace(ws, store, &nid);
        }

        // Pre-clean both sing-box and wireguard so every protocol starts fresh.
        force_uninstall(&ws_a, &store_a, &cid_a, &label_a, &host, &ssh_user, ssh_port, &key_path_raw, &host_key, &ssh_auth, "vless-reality", "pre-sb").await;
        force_uninstall(&ws_a, &store_a, &cid_a, &label_a, &host, &ssh_user, ssh_port, &key_path_raw, &host_key, &ssh_auth, "wireguard", "pre-wg").await;

        // =====================================================================
        // PROTOCOL 1: VLESS + REALITY (TCP 443)
        // =====================================================================
        if std::env::var("PVM_LIVE_SKIP_VLESS").as_deref() != Ok("1") {
        println!("\n=== [PROTOCOL 1] VLESS + Reality ===");
        let vless_a0 = create_node_in_workspace(
            &ws_a,
            &store_a,
            &CreateNodePayload {
                name: "live-vless-a".to_string(),
                protocol: "vless-reality".to_string(),
                ip: host.clone(),
                port: Some(443),
                sni: Some("www.apple.com".to_string()),
                ssh_user: Some(ssh_user.clone()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("custom-key".to_string()),
                ssh_key_path: Some(key_path_raw.clone()),
                host_key: Some(host_key.clone()),
                ..Default::default()
            },
        )
        .expect("PC-A create vless");
        let vless_a_id = vless_a0["node_id"].as_str().unwrap().to_string();
        assert!(vless_a0.get("secret_ref").is_none(), "no local reality private key");

        let rec_a1 = deploy_live(&ws_a, &store_a, &vless_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-A deploy vless");
        assert_eq!(rec_a1["status"].as_str(), Some("applied"));
        let vless_a = read_json_optional(&ws_a.join("nodes").join(&vless_a_id).join("spec.json")).unwrap();
        let pub_v1 = vless_a["reality_public_key"].as_str().unwrap().to_string();
        let sid_v1 = vless_a["reality_short_id"].as_str().unwrap().to_string();
        assert!(!pub_v1.is_empty() && !sid_v1.is_empty());
        println!("[VLESS 1] PC-A deployed: pub={}.. sid={sid_v1}", &pub_v1[..8.min(pub_v1.len())]);

        let uuid_a = store_a
            .get(&serde_json::from_value::<SecretRef>(vless_a["client_key_ref"].clone()).unwrap())
            .expect("uuid_a");
        let p_a1 = maybe_probe(vless_a.clone(), uuid_a.to_vec()).await;
        println!("[VLESS 1] PC-A probe: ok={} latency={}ms", p_a1["ok"], p_a1["latency_ms"]);

        // PC-A binds iPhone-Live and reconciles
        let (iphone_a, _) = devices::create_device(
            &ws_a,
            &store_a,
            &devices::CreateDevicePayload {
                name: "iPhone-Live".to_string(),
                platform: Some("iOS".to_string()),
                node_ids: vec![vless_a_id.clone()],
                wg_public_key: None,
                generate_ephemeral_wg: Some(false),
            },
        )
        .expect("create iPhone-Live");
        deploy_live(&ws_a, &store_a, &vless_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-A reconcile with iPhone-Live");
        let uuid_iphone = store_a.get(&iphone_a.vless_uuid_ref).expect("uuid_iphone");
        let p_ip1 = maybe_probe(vless_a.clone(), uuid_iphone.to_vec()).await;
        println!("[VLESS 2] iPhone-Live probe: ok={} latency={}ms", p_ip1["ok"], p_ip1["latency_ms"]);

        // PC-B auto-discovers and joins incrementally
        let probe_b_vless = ssh::probe_ssh_login(&host, ssh_port, Some(&ssh_user), Some(&host_key), &ssh_auth)
            .await
            .expect("PC-B probe vless");
        let disc_v = &probe_b_vless["discovered"];
        assert_eq!(disc_v["protocol"].as_str(), Some("vless-reality"));
        assert_eq!(disc_v["reality_public_key"].as_str(), Some(pub_v1.as_str()));
        println!("[VLESS 3] PC-B auto-discovered existing VLESS deployment (controllers={})", disc_v["controller_count"]);

        let vless_b0 = create_node_in_workspace(
            &ws_b,
            &store_b,
            &CreateNodePayload {
                name: "live-vless-b".to_string(),
                protocol: "vless-reality".to_string(),
                ip: host.clone(),
                port: Some(disc_v["listen_port"].as_u64().unwrap_or(443) as u16),
                sni: disc_v["sni"].as_str().map(str::to_string),
                ssh_user: Some(ssh_user.clone()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("custom-key".to_string()),
                ssh_key_path: Some(key_path_raw.clone()),
                host_key: Some(host_key.clone()),
                join_existing: Some(true),
                reality_public_key: disc_v["reality_public_key"].as_str().map(str::to_string),
                reality_short_id: disc_v["reality_short_id"].as_str().map(str::to_string),
                ..Default::default()
            },
        )
        .expect("PC-B join vless");
        let vless_b_id = vless_b0["node_id"].as_str().unwrap().to_string();
        deploy_live(&ws_b, &store_b, &vless_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-B deploy join vless");
        let vless_b = read_json_optional(&ws_b.join("nodes").join(&vless_b_id).join("spec.json")).unwrap();
        assert_eq!(vless_b["reality_public_key"].as_str(), Some(pub_v1.as_str()), "server key MUST NOT change on join");
        assert_eq!(vless_b["reality_short_id"].as_str(), Some(sid_v1.as_str()), "short_id MUST NOT change on join");

        // Verify remote coexistence state via observe_remote
        let obs_vless_coex = ssh::observe_remote(&vless_b, &ssh_auth).await.expect("observe vless coexistence");
        assert_eq!(obs_vless_coex["port_listening"].as_bool(), Some(true));
        let vless_ctrls = obs_vless_coex["owner"]["controllers"].as_object().expect("vless controllers");
        assert!(vless_ctrls.contains_key(&cid_a) && vless_ctrls.contains_key(&cid_b), "both PC-A and PC-B must coexist in VLESS");
        let a_creds = vless_ctrls[&cid_a]["credentials"].as_array().expect("PC-A creds");
        assert!(a_creds.len() >= 2, "PC-A controller + iPhone-Live must both remain: {a_creds:?}");

        let uuid_b = store_b
            .get(&serde_json::from_value::<SecretRef>(vless_b["client_key_ref"].clone()).unwrap())
            .expect("uuid_b");
        let p_b1 = maybe_probe(vless_b.clone(), uuid_b.to_vec()).await;
        let p_a2 = maybe_probe(vless_a.clone(), uuid_a.to_vec()).await;
        let p_ip2 = maybe_probe(vless_a.clone(), uuid_iphone.to_vec()).await;
        println!(
            "[VLESS 4] Coexistence verified (controllers=2, PC-A creds={}, key unchanged): PC-B={} PC-A={} iPhone-Live={}",
            a_creds.len(), p_b1["ok"], p_a2["ok"], p_ip2["ok"]
        );

        // R2 shared parameter change (SNI) by PC-B -> PC-A detects drift & syncs
        let mut vless_b_r2 = vless_b.clone();
        vless_b_r2["sni"] = json!("www.cloudflare.com");
        atomic_write_json(&ws_b.join("nodes").join(&vless_b_id).join("spec.json"), &vless_b_r2).unwrap();
        deploy_live(&ws_b, &store_b, &vless_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-B R2 SNI update");
        let obs_a_drift = ssh::observe_remote(&vless_a, &ssh_auth).await.expect("PC-A observe drift");
        atomic_write_json(
            &ws_a.join("nodes").join(&vless_a_id).join("observation.json"),
            &json!({ "observed_at": unix_now(), "guest": obs_a_drift }),
        )
        .unwrap();
        let synced_a = workspace::sync_node_from_remote(&ws_a, &store_a, &vless_a_id, false).expect("PC-A sync R2");
        assert_eq!(synced_a["sni"].as_str(), Some("www.cloudflare.com"));
        let p_a_sync = maybe_probe(synced_a.clone(), uuid_a.to_vec()).await;
        println!("[VLESS 5] R2 drift->sync verified: PC-A synced sni=www.cloudflare.com probe={}", p_a_sync["ok"]);

        // R3 revoke PC-A by PC-B -> verify PC-A removed from remote owner while PC-B remains
        deploy_live(&ws_b, &store_b, &vless_b_id, &cid_b, &label_b, &ssh_auth, "revoke-remote", true, vec![cid_a.clone()])
            .await
            .expect("PC-B R3 revoke PC-A");
        let obs_vless_rev = ssh::observe_remote(&vless_b_r2, &ssh_auth).await.expect("observe vless after revoke");
        let vless_ctrls_rev = obs_vless_rev["owner"]["controllers"].as_object().expect("vless ctrls rev");
        assert!(!vless_ctrls_rev.contains_key(&cid_a) && vless_ctrls_rev.contains_key(&cid_b));
        let p_a_revoked = maybe_probe(synced_a.clone(), uuid_a.to_vec()).await;
        let p_b_after_rev = maybe_probe(vless_b_r2.clone(), uuid_b.to_vec()).await;
        if run_local_probes {
            assert_eq!(p_a_revoked["ok"].as_bool(), Some(false), "revoked PC-A must never succeed");
        }
        println!(
            "[VLESS 6] R3 revoke verified (controllers=1, only PC-B remains): PC-A={} PC-B={}",
            p_a_revoked["ok"], p_b_after_rev["ok"]
        );

        // R3 rotate server key -> new reality_public_key
        deploy_live(&ws_b, &store_b, &vless_b_id, &cid_b, &label_b, &ssh_auth, "rotate-server-key", true, vec![])
            .await
            .expect("PC-B R3 rotate vless key");
        let vless_b_rot = read_json_optional(&ws_b.join("nodes").join(&vless_b_id).join("spec.json")).unwrap();
        let pub_v2 = vless_b_rot["reality_public_key"].as_str().unwrap().to_string();
        assert_ne!(pub_v2, pub_v1, "rotated reality_public_key must differ");
        let p_b_rot = maybe_probe(vless_b_rot.clone(), uuid_b.to_vec()).await;
        println!("[VLESS 7] R3 rotate-server-key verified: new_pub={}.. PC-B={}", &pub_v2[..8.min(pub_v2.len())], p_b_rot["ok"]);

        // Uninstall VLESS before Protocol 2
        deploy_live(&ws_b, &store_b, &vless_b_id, &cid_b, &label_b, &ssh_auth, "uninstall", true, vec![])
            .await
            .expect("uninstall vless");
        }

        // =====================================================================
        // PROTOCOL 2: HYSTERIA2 (UDP 8443)
        // =====================================================================
        if std::env::var("PVM_LIVE_SKIP_HY2").as_deref() != Ok("1") {
        println!("\n=== [PROTOCOL 2] Hysteria2 ===");
        let hy2_a0 = create_node_in_workspace(
            &ws_a,
            &store_a,
            &CreateNodePayload {
                name: "live-hy2-a".to_string(),
                protocol: "hysteria2".to_string(),
                ip: host.clone(),
                port: Some(8443),
                sni: Some("bing.com".to_string()),
                ssh_user: Some(ssh_user.clone()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("custom-key".to_string()),
                ssh_key_path: Some(key_path_raw.clone()),
                host_key: Some(host_key.clone()),
                ..Default::default()
            },
        )
        .expect("PC-A create hy2");
        let hy2_a_id = hy2_a0["node_id"].as_str().unwrap().to_string();
        deploy_live(&ws_a, &store_a, &hy2_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-A deploy hy2");
        let hy2_a = read_json_optional(&ws_a.join("nodes").join(&hy2_a_id).join("spec.json")).unwrap();
        let obs_hy2_a = ssh::observe_remote(&hy2_a, &ssh_auth).await.expect("observe hy2 PC-A");
        assert_eq!(obs_hy2_a["port_listening"].as_bool(), Some(true));
        let hy2_files: Vec<String> = obs_hy2_a["managed_files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert!(hy2_files.iter().any(|f| f.ends_with("hy2-cert.pem")), "missing hy2-cert.pem: {hy2_files:?}");
        assert!(hy2_files.iter().any(|f| f.ends_with("hy2-key.pem")), "missing hy2-key.pem: {hy2_files:?}");
        println!("[HY2 1] PC-A deployed: port_listening=true, self-signed TLS cert+key generated on VPS");

        let pwd_a = store_a
            .get(&serde_json::from_value::<SecretRef>(hy2_a["client_key_ref"].clone()).unwrap())
            .expect("pwd_a");
        let ph_a1 = maybe_probe(hy2_a.clone(), pwd_a.to_vec()).await;
        println!("[HY2 1] PC-A UDP probe: ok={} latency={}ms", ph_a1["ok"], ph_a1["latency_ms"]);

        // PC-B discovers & joins Hy2
        let probe_b_hy2 = ssh::probe_ssh_login(&host, ssh_port, Some(&ssh_user), Some(&host_key), &ssh_auth)
            .await
            .expect("PC-B probe hy2");
        let disc_h = &probe_b_hy2["discovered"];
        assert_eq!(disc_h["protocol"].as_str(), Some("hysteria2"));
        assert_eq!(disc_h["listen_port"].as_u64(), Some(8443));
        assert_eq!(disc_h["sni"].as_str(), Some("bing.com"));
        println!("[HY2 2] PC-B auto-discovered Hysteria2 deployment (port=8443, sni=bing.com, controllers={})", disc_h["controller_count"]);

        let hy2_b0 = create_node_in_workspace(
            &ws_b,
            &store_b,
            &CreateNodePayload {
                name: "live-hy2-b".to_string(),
                protocol: "hysteria2".to_string(),
                ip: host.clone(),
                port: Some(disc_h["listen_port"].as_u64().unwrap_or(8443) as u16),
                sni: disc_h["sni"].as_str().map(str::to_string),
                ssh_user: Some(ssh_user.clone()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("custom-key".to_string()),
                ssh_key_path: Some(key_path_raw.clone()),
                host_key: Some(host_key.clone()),
                join_existing: Some(true),
                ..Default::default()
            },
        )
        .expect("PC-B join hy2");
        let hy2_b_id = hy2_b0["node_id"].as_str().unwrap().to_string();
        deploy_live(&ws_b, &store_b, &hy2_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-B deploy join hy2");
        let hy2_b = read_json_optional(&ws_b.join("nodes").join(&hy2_b_id).join("spec.json")).unwrap();

        let obs_hy2 = ssh::observe_remote(&hy2_b, &ssh_auth).await.expect("observe hy2 coexistence");
        assert_eq!(obs_hy2["port_listening"].as_bool(), Some(true));
        let hy2_ctrls = obs_hy2["owner"]["controllers"].as_object().expect("hy2 controllers");
        assert!(hy2_ctrls.contains_key(&cid_a) && hy2_ctrls.contains_key(&cid_b), "both PC-A and PC-B must coexist in Hy2");

        let pwd_b = store_b
            .get(&serde_json::from_value::<SecretRef>(hy2_b["client_key_ref"].clone()).unwrap())
            .expect("pwd_b");
        let ph_b1 = maybe_probe(hy2_b.clone(), pwd_b.to_vec()).await;
        let ph_a2 = maybe_probe(hy2_a.clone(), pwd_a.to_vec()).await;
        println!(
            "[HY2 3] Coexistence verified (controllers=2, cert unchanged): PC-B={} PC-A={}",
            ph_b1["ok"], ph_a2["ok"]
        );

        // R3 revoke PC-A on Hy2
        deploy_live(&ws_b, &store_b, &hy2_b_id, &cid_b, &label_b, &ssh_auth, "revoke-remote", true, vec![cid_a.clone()])
            .await
            .expect("PC-B R3 revoke PC-A hy2");
        let obs_hy2_rev = ssh::observe_remote(&hy2_b, &ssh_auth).await.expect("observe hy2 after revoke");
        let hy2_ctrls_rev = obs_hy2_rev["owner"]["controllers"].as_object().expect("hy2 controllers rev");
        assert!(!hy2_ctrls_rev.contains_key(&cid_a) && hy2_ctrls_rev.contains_key(&cid_b));
        println!("[HY2 4] R3 revoke PC-A verified (controllers=1, only PC-B remains)");

        // Uninstall Hysteria2 before Protocol 3
        deploy_live(&ws_b, &store_b, &hy2_b_id, &cid_b, &label_b, &ssh_auth, "uninstall", true, vec![])
            .await
            .expect("uninstall hy2");
        }

        // =====================================================================
        // PROTOCOL 3: WIREGUARD (UDP 51820)
        // =====================================================================
        println!("\n=== [PROTOCOL 3] WireGuard ===");
        let wg_a0 = create_node_in_workspace(
            &ws_a,
            &store_a,
            &CreateNodePayload {
                name: "live-wg-a".to_string(),
                protocol: "wireguard".to_string(),
                ip: host.clone(),
                port: Some(51820),
                ssh_user: Some(ssh_user.clone()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("custom-key".to_string()),
                ssh_key_path: Some(key_path_raw.clone()),
                host_key: Some(host_key.clone()),
                ..Default::default()
            },
        )
        .expect("PC-A create wg");
        let wg_a_id = wg_a0["node_id"].as_str().unwrap().to_string();
        deploy_live(&ws_a, &store_a, &wg_a_id, &cid_a, &label_a, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-A deploy wg");
        let wg_a = read_json_optional(&ws_a.join("nodes").join(&wg_a_id).join("spec.json")).unwrap();
        let wg_pub1 = wg_a["server_public_key"].as_str().unwrap_or("").to_string();
        let wg_ip_a = wg_a["peer_address"].as_str().unwrap_or("").to_string();
        assert!(!wg_pub1.is_empty(), "WG server must generate & return server_public_key");
        println!("[WG 1] PC-A deployed: server_pub={}.. peer_ip={wg_ip_a}", &wg_pub1[..10.min(wg_pub1.len())]);

        let wg_priv_a = store_a
            .get(&serde_json::from_value::<SecretRef>(wg_a["client_key_ref"].clone()).unwrap())
            .expect("wg_priv_a");
        let pw_a1 = maybe_probe(wg_a.clone(), wg_priv_a.to_vec()).await;
        println!("[WG 1] PC-A UDP probe: ok={} latency={}ms", pw_a1["ok"], pw_a1["latency_ms"]);

        // PC-B discovers & joins WG with non-colliding peer IP
        async fn probe_login_live(
            host: &str,
            ssh_port: u16,
            ssh_user: &str,
            host_key: &str,
            auth: &ssh::SshAuth,
        ) -> Result<Value, String> {
            let mut last_err = String::new();
            for attempt in 0..3 {
                match ssh::probe_ssh_login(host, ssh_port, Some(ssh_user), Some(host_key), auth).await {
                    Ok(v) => return Ok(v),
                    Err(e) => {
                        last_err = e;
                        if attempt < 2 {
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        }
                    }
                }
            }
            Err(last_err)
        }

        let probe_b_wg = probe_login_live(&host, ssh_port, &ssh_user, &host_key, &ssh_auth)
            .await
            .expect("PC-B probe wg");
        let disc_w = &probe_b_wg["discovered"];
        assert_eq!(disc_w["protocol"].as_str(), Some("wireguard"));
        assert_eq!(disc_w["server_public_key"].as_str(), Some(wg_pub1.as_str()));
        let used_ips: Vec<String> = disc_w["used_wg_ips"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert!(used_ips.contains(&wg_ip_a), "used_wg_ips must include PC-A IP");
        println!("[WG 2] PC-B auto-discovered WireGuard (used_wg_ips={used_ips:?})");

        let wg_b0 = create_node_in_workspace(
            &ws_b,
            &store_b,
            &CreateNodePayload {
                name: "live-wg-b".to_string(),
                protocol: "wireguard".to_string(),
                ip: host.clone(),
                port: Some(disc_w["listen_port"].as_u64().unwrap_or(51820) as u16),
                ssh_user: Some(ssh_user.clone()),
                ssh_port: Some(ssh_port),
                ssh_auth_mode: Some("custom-key".to_string()),
                ssh_key_path: Some(key_path_raw.clone()),
                host_key: Some(host_key.clone()),
                join_existing: Some(true),
                server_public_key: Some(wg_pub1.clone()),
                server_address: disc_w["server_address"].as_str().map(str::to_string),
                used_wg_ips: Some(used_ips),
                ..Default::default()
            },
        )
        .expect("PC-B join wg");
        let wg_b_id = wg_b0["node_id"].as_str().unwrap().to_string();
        let wg_ip_b = wg_b0["peer_address"].as_str().unwrap_or("").to_string();
        assert_ne!(wg_ip_b, wg_ip_a, "PC-B must allocate a non-colliding WG peer IP");

        deploy_live(&ws_b, &store_b, &wg_b_id, &cid_b, &label_b, &ssh_auth, "install", false, vec![])
            .await
            .expect("PC-B deploy join wg");
        let wg_b = read_json_optional(&ws_b.join("nodes").join(&wg_b_id).join("spec.json")).unwrap();
        assert_eq!(wg_b["server_public_key"].as_str(), Some(wg_pub1.as_str()), "WG server key MUST NOT change on join");

        let obs_wg = ssh::observe_remote(&wg_b, &ssh_auth).await.expect("observe wg coexistence");
        assert_eq!(obs_wg["udp_port_listening"].as_bool(), Some(true));
        let wg_ctrls = obs_wg["owner"]["controllers"].as_object().expect("wg controllers");
        assert!(wg_ctrls.contains_key(&cid_a) && wg_ctrls.contains_key(&cid_b), "both PC-A and PC-B must coexist in WG");

        let wg_priv_b = store_b
            .get(&serde_json::from_value::<SecretRef>(wg_b["client_key_ref"].clone()).unwrap())
            .expect("wg_priv_b");
        let pw_b1 = maybe_probe(wg_b.clone(), wg_priv_b.to_vec()).await;
        let pw_a2 = maybe_probe(wg_a.clone(), wg_priv_a.to_vec()).await;
        println!(
            "[WG 3] Coexistence verified (peer_a={wg_ip_a}, peer_b={wg_ip_b}, server_pub unchanged): PC-B={} PC-A={}",
            pw_b1["ok"], pw_a2["ok"]
        );

        // R3 revoke + rotate WG key
        deploy_live(&ws_b, &store_b, &wg_b_id, &cid_b, &label_b, &ssh_auth, "revoke-remote", true, vec![cid_a.clone()])
            .await
            .expect("PC-B R3 revoke PC-A wg");
        deploy_live(&ws_b, &store_b, &wg_b_id, &cid_b, &label_b, &ssh_auth, "rotate-server-key", true, vec![])
            .await
            .expect("PC-B R3 rotate wg key");
        let wg_b_rot = read_json_optional(&ws_b.join("nodes").join(&wg_b_id).join("spec.json")).unwrap();
        let wg_pub2 = wg_b_rot["server_public_key"].as_str().unwrap_or("").to_string();
        assert_ne!(wg_pub2, wg_pub1, "rotated WG server_public_key must differ");
        println!("[WG 4] R3 revoke + rotate-server-key verified: new_pub={}..", &wg_pub2[..10.min(wg_pub2.len())]);

        // =====================================================================
        // FINAL CLEANUP: Purge both sing-box and wireguard on test VPS + local temps
        // =====================================================================
        println!("\n=== [FINAL CLEANUP] ===");
        deploy_live(&ws_b, &store_b, &wg_b_id, &cid_b, &label_b, &ssh_auth, "uninstall", true, vec![])
            .await
            .expect("final uninstall wg");
        force_uninstall(&ws_a, &store_a, &cid_a, &label_a, &host, &ssh_user, ssh_port, &key_path_raw, &host_key, &ssh_auth, "vless-reality", "post-sb").await;

        let final_probe = ssh::probe_ssh_login(&host, ssh_port, Some(&ssh_user), Some(&host_key), &ssh_auth)
            .await
            .expect("final cleanup probe");
        println!("[LIVE-CLEANUP] Post-cleanup discovered={}", final_probe["discovered"]);
        assert!(
            final_probe["discovered"].is_null(),
            "test VPS must be completely clean after cleanup: {}",
            final_probe["discovered"]
        );

        let _ = std::fs::remove_dir_all(&ws_a);
        let _ = std::fs::remove_dir_all(&sec_a);
        let _ = std::fs::remove_dir_all(&ws_b);
        let _ = std::fs::remove_dir_all(&sec_b);
        println!("[LIVE-MULTI] ALL 3 PROTOCOLS VERIFIED AND TEST VPS CLEANED.");
    }
}
