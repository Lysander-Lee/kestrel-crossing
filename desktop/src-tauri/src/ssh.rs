use crate::remote_scripts::{SINGBOX_AGENT_PY, WIREGUARD_AGENT_PY};
use crate::secrets::{LocalSecretStore, SecretRef};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{Algorithm, LineEnding};
use russh::keys::{load_secret_key, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, MethodKind, Preferred};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub enum SshAuth {
    Key(PathBuf),
    Password(Zeroizing<String>),
}

const REMOTE_BOOTSTRAP: &str = "python3 -c \"import base64,io,json,sys;r=sys.stdin.buffer.read();s=r.decode('utf-8','replace');p=json.loads(s) if r==s.encode('utf-8') else sys.exit('PVM_STDIN_HEX:'+r[:16].hex());a=base64.b64decode(p['agent']);c=a.decode('utf-8','replace');a==c.encode('utf-8') or sys.exit('PVM_AGENT_HEX:'+a[:16].hex()+':'+p['agent'][:16]);sys.stdin=io.StringIO(json.dumps(p['request']));exec(compile(c,'pvm-remote-agent','exec'),{'__name__':'__main__'})\"";

const SSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_PROBE_TIMEOUT: Duration = Duration::from_secs(8);

fn agent_bytes_for(protocol: &str) -> &'static [u8] {
    if protocol == "wireguard" {
        WIREGUARD_AGENT_PY
    } else {
        SINGBOX_AGENT_PY
    }
}

pub fn implementation_digest_for(protocol: &str) -> String {
    hex::encode(Sha256::digest(agent_bytes_for(protocol)))
}

pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let suffix = trimmed.trim_start_matches('~').trim_start_matches(['/', '\\']);
            if suffix.is_empty() {
                return PathBuf::from(home);
            }
            return PathBuf::from(home).join(suffix);
        }
    }
    PathBuf::from(trimmed)
}

pub fn resolve_ssh_key_path(ws: &Path) -> Result<PathBuf, String> {
    let settings_path = ws.join("settings.json");
    if settings_path.is_file() {
        if let Ok(raw) = std::fs::read_to_string(&settings_path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(p) = val.get("sshKeyPath").and_then(|v| v.as_str()).map(str::trim) {
                    if !p.is_empty() {
                        let cand = expand_tilde_path(p);
                        if cand.is_file() {
                            return Ok(cand);
                        }
                    }
                }
            }
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map_err(|_| "无法定位用户主目录以查找 SSH 私钥。".to_string())?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    for name in ["pvm_ed25519", "id_ed25519", "google_compute_engine", "id_rsa"] {
        let cand = ssh_dir.join(name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err("未找到可用 SSH 私钥文件（请确保 ~/.ssh/pvm_ed25519 或 settings.json 中的默认 sshKeyPath 存在）。".to_string())
}

pub fn resolve_node_ssh_auth(
    ws: &Path,
    store: &LocalSecretStore,
    spec: &Value,
) -> Result<SshAuth, String> {
    let explicit_mode = spec
        .get("ssh_auth_mode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mode = match explicit_mode {
        Some(m) => m,
        None => {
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
        }
    };

    match mode {
        "password" => {
            let ref_val = spec
                .get("ssh_password_ref")
                .filter(|v| !v.is_null())
                .ok_or_else(|| "节点缺少 SSH 密码凭据引用，请先在编辑节点中设置密码。".to_string())?;
            let sref: SecretRef = serde_json::from_value(ref_val.clone())
                .map_err(|_| "节点 SSH 密码凭据引用无效。".to_string())?;
            let secret_bytes = store.get(&sref)?;
            let pwd = String::from_utf8(secret_bytes.to_vec())
                .map_err(|_| "存储的 SSH 密码不是有效的 UTF-8 文本。".to_string())?;
            Ok(SshAuth::Password(Zeroizing::new(pwd)))
        }
        "custom-key" => {
            let raw = spec
                .get("ssh_key_path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "独立私钥模式缺少 SSH 私钥路径。".to_string())?;
            let cand = expand_tilde_path(raw);
            if cand.is_file() {
                Ok(SshAuth::Key(cand))
            } else {
                Err(format!("节点指定的 SSH 私钥文件不存在：{raw}"))
            }
        }
        _ => match resolve_ssh_key_path(ws) {
            Ok(p) => Ok(SshAuth::Key(p)),
            Err(_) => {
                let gen = generate_operator_ssh_key(ws)?;
                let raw = gen
                    .get("private_key_path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "自动生成专用 SSH 私钥失败。".to_string())?;
                Ok(SshAuth::Key(PathBuf::from(raw)))
            }
        },
    }
}

fn validate_endpoint(endpoint: &str) -> Result<String, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.chars().any(char::is_whitespace) {
        return Err("Invalid node endpoint.".to_string());
    }
    if trimmed.parse::<Ipv4Addr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    if trimmed.len() <= 253
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Ok(trimmed.to_string());
    }
    Err("Invalid node endpoint format.".to_string())
}

fn validate_ssh_user(user: &str) -> Result<&str, String> {
    let trimmed = user.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("Invalid SSH user in node specification.".to_string());
    }
    Ok(trimmed)
}

fn parse_ed25519_host_key(host_key: &str) -> Result<String, String> {
    let trimmed = host_key.trim();
    let mut parts = trimmed.split_whitespace();
    let alg = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    if alg != "ssh-ed25519" || body.is_empty() || STANDARD.decode(body).is_err() {
        return Err("节点缺少有效的 ssh-ed25519 主机公钥指纹，请先扫描并固定主机公钥。".to_string());
    }
    Ok(format!("{alg} {body}"))
}

pub fn fingerprint_for_host_key(host_key: &str) -> String {
    let body = host_key.split_whitespace().nth(1).unwrap_or("");
    if let Ok(raw) = STANDARD.decode(body) {
        let digest = Sha256::digest(&raw);
        let b64 = STANDARD.encode(digest);
        return format!("SHA256:{}", b64.trim_end_matches('='));
    }
    String::new()
}

fn format_bare_ed25519_key(key: &PublicKey) -> Option<(String, String)> {
    if key.algorithm() != Algorithm::Ed25519 {
        return None;
    }
    let openssh = key.to_openssh().ok()?;
    let canonical = parse_ed25519_host_key(&openssh).ok()?;
    let fp = fingerprint_for_host_key(&canonical);
    Some((canonical, fp))
}

fn verify_server_ed25519_key(expected_canonical: &str, server_key: &PublicKeyOrCertificate) -> bool {
    let PublicKeyOrCertificate::PublicKey { key, .. } = server_key else {
        return false;
    };
    let Some((actual, _)) = format_bare_ed25519_key(key) else {
        return false;
    };
    actual == expected_canonical
}

struct ScanHostKeyHandler {
    captured: Arc<Mutex<Option<(String, String)>>>,
}

impl client::Handler for ScanHostKeyHandler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key {
            if let Some(pair) = format_bare_ed25519_key(key) {
                if let Ok(mut guard) = self.captured.lock() {
                    *guard = Some(pair);
                }
            }
        }
        // Always abort handshake right after inspecting the host key.
        async { Ok(false) }
    }
}

struct PinnedHostKeyHandler {
    expected_host_key: String,
    verified: Arc<AtomicBool>,
}

impl client::Handler for PinnedHostKeyHandler {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl std::future::Future<Output = Result<bool, Self::Error>> + Send {
        let matched = verify_server_ed25519_key(&self.expected_host_key, server_public_key);
        if matched {
            self.verified.store(true, Ordering::Release);
        }
        async move { Ok(matched) }
    }
}

fn build_russh_config(ed25519_only_hostkey: bool, timeout: Duration) -> Arc<client::Config> {
    let mut preferred = Preferred::default();
    if ed25519_only_hostkey {
        preferred.key = Cow::Borrowed(&[Algorithm::Ed25519]);
    }
    // Keep session alive through long-running remote operations (e.g. apt-get / systemctl / openssl
    // up to 120s) without being prematurely terminated by the short 10s TCP connect timeout.
    let session_inactivity = timeout.max(Duration::from_secs(150));
    Arc::new(client::Config {
        inactivity_timeout: Some(session_inactivity),
        keepalive_interval: Some(Duration::from_secs(10)),
        keepalive_max: 3,
        preferred,
        ..Default::default()
    })
}

fn classify_ssh_failure(code: Option<i32>, stderr_text: &str) -> String {
    let lower = stderr_text.to_ascii_lowercase();
    if lower.contains("permission denied (publickey") {
        return "SSH 公钥认证被拒绝：请检查 SSH 用户名和私钥是否已在远端节点授权。".to_string();
    }
    if lower.contains("permission denied (password") || lower.contains("permission denied, please try again") {
        return "SSH 密码认证失败：请检查用户名与密码是否正确，或确认服务器允许密码登录。".to_string();
    }
    if lower.contains("a password is required")
        || lower.contains("a terminal is required")
        || lower.contains("not in the sudoers")
    {
        return "远端 sudo 权限不足或需要密码：请先为该用户配置免密 sudo（可在编辑节点里复制云控制台授权命令重新执行）。".to_string();
    }
    if lower.contains("python3: not found")
        || lower.contains("python3: command not found")
        || lower.contains("python3: no such file")
    {
        return "远端节点未安装 python3，请先在服务器安装 python3。".to_string();
    }
    if lower.contains("host key verification failed") {
        return "SSH 主机公钥校验失败：远端公钥与本地固定值不匹配（可能重装或存在中间人风险）。".to_string();
    }
    if lower.contains("timed out") || lower.contains("operation timed out") {
        return "SSH 连接超时：请确认云防火墙已放行 SSH 端口且节点处于运行状态。".to_string();
    }
    let tail_lines: Vec<&str> = stderr_text
        .trim()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let brief: String = tail_lines.join(" | ").chars().take(260).collect();
    if brief.is_empty() {
        format!("SSH 执行失败（退出码 {:?}）", code)
    } else {
        format!("SSH 执行失败（退出码 {:?}）：{brief}", code)
    }
}

async fn connect_pinned_session(
    endpoint: &str,
    ssh_port: u16,
    pinned_host_key: &str,
    timeout: Duration,
) -> Result<client::Handle<PinnedHostKeyHandler>, String> {
    let config = build_russh_config(true, timeout);
    let verified = Arc::new(AtomicBool::new(false));
    let handler = PinnedHostKeyHandler {
        expected_host_key: pinned_host_key.to_string(),
        verified: Arc::clone(&verified),
    };
    let addr = format!("{endpoint}:{ssh_port}");
    let res = tokio::time::timeout(timeout, client::connect(config, addr, handler))
        .await
        .map_err(|_| "SSH 连接超时：请确认云防火墙已放行 SSH 端口且节点处于运行状态。".to_string())?;
    match res {
        Ok(handle) => Ok(handle),
        Err(e) => {
            let was_verified = verified.load(Ordering::Acquire);
            if !was_verified {
                let lower = e.to_string().to_ascii_lowercase();
                if lower.contains("unknown key") || lower.contains("reject") || lower.contains("kex") {
                    return Err("SSH 主机公钥校验失败：远端公钥与本地固定值不匹配（可能重装或存在中间人风险）。".to_string());
                }
            }
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("refused") {
                Err(format!("无法连接 {endpoint}:{ssh_port}（连接被拒绝，请检查 SSH 端口或 sshd 状态）。"))
            } else if lower.contains("timed out") || lower.contains("timeout") {
                Err("SSH 连接超时：请确认云防火墙已放行 SSH 端口且节点处于运行状态。".to_string())
            } else {
                Err(format!("SSH 握手失败（verified={was_verified}）：{e:?}"))
            }
        }
    }
}

async fn authenticate_session<H: client::Handler>(
    handle: &mut client::Handle<H>,
    user: &str,
    auth: &SshAuth,
) -> Result<(), String> {
    match auth {
        SshAuth::Key(key_path) => {
            let key = load_secret_key(key_path, None).map_err(|e| match e {
                russh::keys::Error::KeyIsEncrypted => {
                    "SSH 私钥已加密且未提供口令，请使用无口令私钥或改为密码认证。".to_string()
                }
                other => format!("加载 SSH 私钥失败（{}）：{other}", key_path.display()),
            })?;
            let hash_alg = if key.algorithm().is_rsa() {
                handle.best_supported_rsa_hash().await.ok().flatten().flatten()
            } else {
                None
            };
            let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
            let res = handle
                .authenticate_publickey(user, key_with_hash)
                .await
                .map_err(|e| format!("SSH 公钥认证通讯异常：{e}"))?;
            match res {
                AuthResult::Success => Ok(()),
                AuthResult::Failure { .. } => {
                    Err("SSH 公钥认证被拒绝：请检查 SSH 用户名和私钥是否已在远端节点授权。".to_string())
                }
            }
        }
        SshAuth::Password(password) => {
            let res = handle
                .authenticate_password(user, password.as_str())
                .await
                .map_err(|e| format!("SSH 密码认证通讯异常：{e}"))?;
            match res {
                AuthResult::Success => Ok(()),
                AuthResult::Failure { remaining_methods, .. } => {
                    if remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                        let mut kb = handle
                            .authenticate_keyboard_interactive_start(user, None)
                            .await
                            .map_err(|e| format!("SSH 交互认证异常：{e}"))?;
                        for _ in 0..4 {
                            match kb {
                                KeyboardInteractiveAuthResponse::Success => return Ok(()),
                                KeyboardInteractiveAuthResponse::Failure { .. } => break,
                                KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                                    let answers = prompts
                                        .into_iter()
                                        .map(|_| password.as_str().to_string())
                                        .collect();
                                    kb = handle
                                        .authenticate_keyboard_interactive_respond(answers)
                                        .await
                                        .map_err(|e| format!("SSH 交互认证响应异常：{e}"))?;
                                }
                            }
                        }
                    }
                    Err("SSH 密码认证失败：请检查用户名与密码是否正确，或确认服务器允许密码登录。".to_string())
                }
            }
        }
    }
}

async fn exec_remote_command<H: client::Handler>(
    handle: &mut client::Handle<H>,
    command: &str,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>), String> {
    let mut channel = tokio::time::timeout(timeout, handle.channel_open_session())
        .await
        .map_err(|_| "打开 SSH 会话通道超时。".to_string())?
        .map_err(|e| format!("打开 SSH 会话通道失败：{e}"))?;

    tokio::time::timeout(timeout, channel.exec(true, command.as_bytes()))
        .await
        .map_err(|_| "执行远端 SSH 命令超时。".to_string())?
        .map_err(|e| format!("发送 SSH exec 请求失败：{e}"))?;

    if let Some(bytes) = stdin_payload {
        if !bytes.is_empty() {
            tokio::time::timeout(timeout, channel.data(bytes))
                .await
                .map_err(|_| "写入 SSH 标准输入超时。".to_string())?
                .map_err(|e| format!("写入 SSH 标准输入失败：{e}"))?;
        }
        tokio::time::timeout(timeout, channel.eof())
            .await
            .map_err(|_| "发送 SSH EOF 超时。".to_string())?
            .map_err(|e| format!("发送 SSH EOF 失败：{e}"))?;
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;

    tokio::time::timeout(timeout, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status as i32),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| "等待远端 SSH 命令结果超时。".to_string())?;

    let _ = channel.close().await;
    Ok((exit_code, stdout, stderr))
}

async fn dispatch_ssh(
    spec: &Value,
    request: Value,
    expected_impl: Option<&str>,
    auth: &SshAuth,
) -> Result<Value, String> {
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let agent_bytes = agent_bytes_for(protocol);
    if let Some(expected) = expected_impl {
        if implementation_digest_for(protocol) != expected {
            return Err("Remote agent implementation changed before runner dispatch.".to_string());
        }
    }

    let node_id = spec
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing node_id in spec.".to_string())?;
    let endpoint = validate_endpoint(
        spec.get("endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )?;
    let ssh_port = spec.get("ssh_port").and_then(|v| v.as_u64()).unwrap_or(22);
    if !(1..=65535).contains(&ssh_port) {
        return Err("Invalid SSH port in node specification.".to_string());
    }
    let ssh_user = validate_ssh_user(spec.get("ssh_user").and_then(|v| v.as_str()).unwrap_or("admin"))?;
    let host_key = parse_ed25519_host_key(spec.get("host_key").and_then(|v| v.as_str()).unwrap_or(""))?;

    let payload = serde_json::to_vec(&json!({
        "agent": STANDARD.encode(agent_bytes),
        "request": request,
    }))
    .map_err(|e| format!("serialize SSH payload failed: {e}"))?;

    let remote_cmd = if ssh_user == "root" {
        REMOTE_BOOTSTRAP.to_string()
    } else {
        format!("sudo -n {REMOTE_BOOTSTRAP}")
    };

    let exec_timeout = if expected_impl.is_some() {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(30)
    };

    let mut handle = connect_pinned_session(&endpoint, ssh_port as u16, &host_key, SSH_CONNECT_TIMEOUT).await?;
    authenticate_session(&mut handle, ssh_user, auth).await?;
    let (exit_code, stdout, stderr) =
        exec_remote_command(&mut handle, &remote_cmd, Some(&payload), exec_timeout).await?;
    let _ = handle
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;

    if exit_code != Some(0) {
        let stderr_text = String::from_utf8_lossy(&stderr);
        if let Some(last_line) = stderr_text.trim().lines().last() {
            if let Ok(err_json) = serde_json::from_str::<Value>(last_line) {
                if let Some(msg) = err_json.get("error").and_then(|v| v.as_str()) {
                    return Err(msg.to_string());
                }
            }
        }
        return Err(classify_ssh_failure(exit_code, &stderr_text));
    }

    let evidence: Value = serde_json::from_slice(&stdout)
        .map_err(|_| "Remote agent returned an invalid public receipt.".to_string())?;
    let observed_node = evidence
        .get("baseline")
        .and_then(|b| b.get("node_id"))
        .and_then(|v| v.as_str());
    if observed_node != Some(node_id) {
        return Err("远端节点返回身份与期望不一致。".to_string());
    }
    Ok(evidence)
}

pub async fn observe_remote_with_telemetry(spec: &Value, auth: &SshAuth) -> Result<(Value, Value), String> {
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let default_port = if protocol == "wireguard" {
        51820
    } else if protocol == "vless-reality" {
        443
    } else {
        8443
    };
    let listen_port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(default_port);
    let node_id = spec.get("node_id").and_then(|v| v.as_str()).unwrap_or("");
    let evidence = dispatch_ssh(
        spec,
        json!({
            "action": "observe",
            "node_id": node_id,
            "config": {
                "protocol": protocol,
                "listen_port": listen_port,
            }
        }),
        None,
        auth,
    )
    .await?;
    if evidence.get("status").and_then(|v| v.as_str()) != Some("observed") {
        return Err("Unexpected observation status from remote agent.".to_string());
    }
    let baseline = evidence
        .get("baseline")
        .cloned()
        .ok_or_else(|| "Missing baseline in observation response.".to_string())?;
    let telemetry = evidence.get("telemetry").cloned().unwrap_or_else(|| json!({}));
    Ok((baseline, telemetry))
}

pub async fn observe_remote(spec: &Value, auth: &SshAuth) -> Result<Value, String> {
    let (baseline, _) = observe_remote_with_telemetry(spec, auth).await?;
    Ok(baseline)
}

#[derive(Debug, Clone, Default)]
pub struct MutateOptions {
    pub controller_id: Option<String>,
    pub controller_label: Option<String>,
    pub controller_users: Option<Vec<Value>>,
    pub controller_peers: Option<Vec<Value>>,
    pub confirm_r3: bool,
    pub rotate_server_key: bool,
    pub force_replace: bool,
    pub revoke_controllers: Vec<String>,
    pub revoke_credential_ids: Vec<String>,
}

fn summarize_owner_controllers(owner: &Value) -> Vec<Value> {
    let schema = owner.get("schema").and_then(|v| v.as_u64()).unwrap_or(1);
    if schema == 2 {
        if let Some(map) = owner.get("controllers").and_then(|v| v.as_object()) {
            let mut list = Vec::new();
            for (cid, meta) in map {
                let creds = meta
                    .get("credentials")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if creds.is_empty() {
                    continue;
                }
                list.push(json!({
                    "id": cid,
                    "label": meta.get("label").and_then(|v| v.as_str()).unwrap_or(cid),
                    "node_id": meta.get("node_id").and_then(|v| v.as_str()).unwrap_or(""),
                    "updated_at": meta.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0),
                    "credentials": creds,
                }));
            }
            return list;
        }
    }
    vec![json!({
        "id": "legacy",
        "label": "Legacy",
        "node_id": owner.get("node_id").and_then(|v| v.as_str()).unwrap_or(""),
        "updated_at": 0,
        "credentials": [],
    })]
}

async fn run_agent_observe_on_handle<H: client::Handler>(
    handle: &mut client::Handle<H>,
    ssh_user: &str,
    protocol: &str,
    listen_port: u16,
) -> Option<Value> {
    let agent_bytes = agent_bytes_for(protocol);
    let request = json!({
        "action": "observe",
        "node_id": "__discover__",
        "config": {
            "protocol": protocol,
            "listen_port": listen_port,
        }
    });
    let payload = serde_json::to_vec(&json!({
        "agent": STANDARD.encode(agent_bytes),
        "request": request,
    }))
    .ok()?;
    let remote_cmd = if ssh_user == "root" {
        REMOTE_BOOTSTRAP.to_string()
    } else {
        format!("sudo -n {REMOTE_BOOTSTRAP}")
    };
    let (exit_code, stdout, _) =
        exec_remote_command(handle, &remote_cmd, Some(&payload), Duration::from_secs(12))
            .await
            .ok()?;
    if exit_code != Some(0) {
        return None;
    }
    let parsed: Value = serde_json::from_slice(&stdout).ok()?;
    if parsed.get("status").and_then(|v| v.as_str()) != Some("observed") {
        return None;
    }
    parsed.get("baseline").cloned()
}

fn build_discovered_deployment(default_proto: &str, baseline: &Value) -> Option<Value> {
    let owner = baseline.get("owner").filter(|v| v.is_object())?;
    let cfg = owner.get("config").filter(|v| v.is_object())?;
    let proto = cfg
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or(default_proto);
    let schema = owner.get("schema").and_then(|v| v.as_u64()).unwrap_or(1);
    let controllers = summarize_owner_controllers(owner);
    let mut used_wg_ips: Vec<String> = Vec::new();
    if proto == "wireguard" {
        if let Some(peers) = cfg.get("peers").and_then(|v| v.as_array()) {
            for p in peers {
                if let Some(ip) = p.get("allowed_ips").and_then(|v| v.as_str()) {
                    if !used_wg_ips.iter().any(|x| x == ip) {
                        used_wg_ips.push(ip.to_string());
                    }
                }
            }
        }
        if let Some(pa) = cfg.get("peer_address").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            if !used_wg_ips.iter().any(|x| x == pa) {
                used_wg_ips.push(pa.to_string());
            }
        }
        if let Some(wg_peers) = baseline.get("wg0_peers").and_then(|v| v.as_array()) {
            for row in wg_peers {
                if let Some(ip) = row.as_array().and_then(|a| a.get(1)).and_then(|v| v.as_str()) {
                    if !used_wg_ips.iter().any(|x| x == ip) {
                        used_wg_ips.push(ip.to_string());
                    }
                }
            }
        }
    }
    let port_listening = baseline
        .get("port_listening")
        .or_else(|| baseline.get("udp_port_listening"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Some(json!({
        "protocol": proto,
        "listen_port": cfg.get("listen_port").cloned().unwrap_or(json!(if proto == "vless-reality" { 443 } else if proto == "hysteria2" { 8443 } else { 51820 })),
        "sni": cfg.get("sni").and_then(|v| v.as_str()).unwrap_or(""),
        "source_cidr": cfg.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
        "reality_public_key": cfg.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or(""),
        "reality_short_id": cfg.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or(""),
        "flow": cfg.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision"),
        "skip_cert_verify": cfg.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true),
        "server_public_key": cfg.get("server_public_key").and_then(|v| v.as_str()).unwrap_or(""),
        "server_address": cfg.get("server_address").and_then(|v| v.as_str()).unwrap_or(""),
        "ipv4_egress": cfg.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true),
        "port_listening": port_listening,
        "schema": schema,
        "remote_node_id": owner.get("node_id").and_then(|v| v.as_str()).unwrap_or(""),
        "controllers": controllers,
        "controller_count": controllers.len(),
        "used_wg_ips": used_wg_ips,
        "baseline": baseline,
    }))
}

async fn discover_remote_deployments_on_handle<H: client::Handler>(
    handle: &mut client::Handle<H>,
    ssh_user: &str,
) -> (Value, Vec<Value>) {
    let mut deployments = Vec::new();
    if let Some(sb_base) = run_agent_observe_on_handle(handle, ssh_user, "vless-reality", 443).await {
        if let Some(dep) = build_discovered_deployment("vless-reality", &sb_base) {
            deployments.push(dep);
        }
    }
    if let Some(wg_base) = run_agent_observe_on_handle(handle, ssh_user, "wireguard", 51820).await {
        if let Some(dep) = build_discovered_deployment("wireguard", &wg_base) {
            deployments.push(dep);
        }
    }
    let primary = deployments.first().cloned().unwrap_or(Value::Null);
    (primary, deployments)
}

pub async fn mutate_remote(
    plan: &Value,
    private_key: Option<&[u8]>,
    client_secret: Option<&[u8]>,
    extra_creds: Option<&crate::devices::NodeRemoteCredentials>,
    opts: &MutateOptions,
    auth: &SshAuth,
) -> Result<Value, String> {
    let spec = plan.get("spec").ok_or_else(|| "Plan missing spec.".to_string())?;
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let mut config = match protocol {
        "vless-reality" => json!({
            "protocol": "vless-reality",
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443),
            "sni": spec.get("sni").and_then(|v| v.as_str()).unwrap_or("www.apple.com"),
            "source_cidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
            "reality_public_key": spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or(""),
            "reality_short_id": spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or(""),
            "flow": spec.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision"),
        }),
        "hysteria2" => json!({
            "protocol": "hysteria2",
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(8443),
            "sni": spec.get("sni").and_then(|v| v.as_str()).unwrap_or("bing.com"),
            "source_cidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
            "skip_cert_verify": spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true),
        }),
        "wireguard" => json!({
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820),
            "server_address": spec.get("server_address").and_then(|v| v.as_str()).unwrap_or("10.203.10.1/24"),
            "peer_address": spec.get("peer_address").and_then(|v| v.as_str()).unwrap_or(""),
            "source_cidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
            "server_public_key": spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or(""),
            "peer_public_key": spec.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or(""),
            "ipv4_egress": spec.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true),
        }),
        other => return Err(format!("Unsupported protocol for SSH dispatch: {other}")),
    };

    if opts.controller_users.is_none() && opts.controller_peers.is_none() {
        if let Some(creds) = extra_creds {
            if !creds.devices_digest.is_empty() {
                if let Some(cfg_obj) = config.as_object_mut() {
                    if protocol == "wireguard" {
                        if !creds.wg_peers.is_empty() {
                            cfg_obj.insert("peers".to_string(), json!(creds.wg_peers));
                            cfg_obj.insert("peers_hash".to_string(), json!(creds.devices_digest));
                        }
                    } else if !creds.singbox_users.is_empty() {
                        cfg_obj.insert("users_hash".to_string(), json!(creds.devices_digest));
                    }
                }
            }
        }
    }

    let plan_action = plan.get("action").and_then(|v| v.as_str()).unwrap_or("install");
    let remote_action = if plan_action == "uninstall" { "uninstall" } else { "install" };
    let mut request = json!({
        "action": remote_action,
        "node_id": spec["node_id"],
        "plan_digest": plan["digest"],
        "baseline": plan["observation"]["guest"],
        "config": config,
    });
    let req_obj = request.as_object_mut().expect("obj");
    if let Some(cid) = opts.controller_id.as_deref().filter(|s| !s.is_empty()) {
        req_obj.insert("controller_id".to_string(), json!(cid));
    }
    if let Some(clabel) = opts.controller_label.as_deref().filter(|s| !s.is_empty()) {
        req_obj.insert("controller_label".to_string(), json!(clabel));
    }
    if let Some(cu) = opts.controller_users.as_ref() {
        req_obj.insert("controller_users".to_string(), json!(cu));
    } else if let Some(creds) = extra_creds {
        if protocol != "wireguard" && !creds.singbox_users.is_empty() {
            req_obj.insert("client_users".to_string(), json!(creds.singbox_users));
        }
    }
    if let Some(cp) = opts.controller_peers.as_ref() {
        req_obj.insert("controller_peers".to_string(), json!(cp));
    }
    if opts.confirm_r3 {
        req_obj.insert("confirm_r3".to_string(), json!(true));
    }
    if opts.rotate_server_key {
        req_obj.insert("rotate_server_key".to_string(), json!(true));
    }
    if opts.force_replace {
        req_obj.insert("force_replace".to_string(), json!(true));
    }
    if !opts.revoke_controllers.is_empty() {
        req_obj.insert("revoke_controllers".to_string(), json!(opts.revoke_controllers));
    }
    if !opts.revoke_credential_ids.is_empty() {
        req_obj.insert("revoke_credential_ids".to_string(), json!(opts.revoke_credential_ids));
    }
    if let Some(pk) = private_key {
        let encoded = if protocol == "vless-reality" {
            URL_SAFE_NO_PAD.encode(pk)
        } else {
            STANDARD.encode(pk)
        };
        req_obj.insert("private_key".to_string(), json!(encoded));
    }
    if let Some(cs) = client_secret {
        let s = std::str::from_utf8(cs).map_err(|_| "Client credential is not valid UTF-8.".to_string())?;
        req_obj.insert("client_secret".to_string(), json!(s));
    }
    let expected_impl = plan.get("implementation_digest").and_then(|v| v.as_str());
    dispatch_ssh(spec, request, expected_impl, auth).await
}

pub async fn scan_host_key(endpoint: &str, ssh_port: u16) -> Result<Value, String> {
    let host = validate_endpoint(endpoint)?;
    if ssh_port == 0 {
        return Err("Invalid SSH port.".to_string());
    }
    let captured = Arc::new(Mutex::new(None));
    let handler = ScanHostKeyHandler {
        captured: Arc::clone(&captured),
    };
    let config = build_russh_config(true, SSH_CONNECT_TIMEOUT);
    let addr = format!("{host}:{ssh_port}");
    let connect_res = tokio::time::timeout(SSH_CONNECT_TIMEOUT, client::connect(config, addr, handler)).await;

    if let Some((full, fp)) = captured.lock().ok().and_then(|g| g.clone()) {
        return Ok(json!({ "ok": true, "host_key": full, "fingerprint": fp }));
    }

    match connect_res {
        Err(_) => Err(format!(
            "扫描 {host}:{ssh_port} 主机指纹超时，请检查 IP、云防火墙端口 {ssh_port} 或网络连通性。"
        )),
        Ok(Err(err)) => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("refused") {
                Err(format!(
                    "无法连接 {host}:{ssh_port}（连接被拒绝，请检查 SSH 端口或 sshd 状态）。"
                ))
            } else if lower.contains("timed out") || lower.contains("timeout") {
                Err(format!(
                    "扫描 {host}:{ssh_port} 主机指纹超时，请检查 IP、云防火墙端口 {ssh_port} 或网络连通性。"
                ))
            } else {
                let brief: String = msg.chars().take(120).collect();
                Err(format!("未能从 {host}:{ssh_port} 扫描到 ssh-ed25519 主机公钥（{brief}）。"))
            }
        }
        Ok(Ok(_)) => Err(format!("未能从 {host}:{ssh_port} 扫描到 ssh-ed25519 主机公钥。")),
    }
}

pub async fn probe_ssh_login(
    endpoint: &str,
    ssh_port: u16,
    preferred_user: Option<&str>,
    host_key_opt: Option<&str>,
    auth: &SshAuth,
) -> Result<Value, String> {
    let host = validate_endpoint(endpoint)?;
    if ssh_port == 0 {
        return Err("Invalid SSH port.".to_string());
    }
    let scanned = match host_key_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(hk) => {
            let parsed = parse_ed25519_host_key(hk)?;
            (parsed, fingerprint_for_host_key(hk))
        }
        None => {
            let res = scan_host_key(&host, ssh_port).await?;
            let hk = res["host_key"].as_str().unwrap_or("").to_string();
            let fp = res["fingerprint"].as_str().unwrap_or("").to_string();
            (hk, fp)
        }
    };

    let mut candidates: Vec<String> = Vec::new();
    if let Some(u) = preferred_user.map(str::trim).filter(|s| !s.is_empty()) {
        if validate_ssh_user(u).is_ok() {
            candidates.push(u.to_string());
        }
    }
    match auth {
        SshAuth::Key(_) => {
            for d in ["pvm", "root", "ubuntu", "debian", "admin", "opc"] {
                if !candidates.iter().any(|c| c == d) {
                    candidates.push(d.to_string());
                }
            }
            if let Ok(local) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
                let lower = local.trim().to_ascii_lowercase();
                if validate_ssh_user(&lower).is_ok() && !candidates.iter().any(|c| c == &lower) {
                    candidates.push(lower);
                }
            }
        }
        SshAuth::Password(_) => {
            if candidates.is_empty() {
                candidates.push("root".to_string());
            }
        }
    }

    for user in &candidates {
        let Ok(mut handle) = connect_pinned_session(&host, ssh_port, &scanned.0, SSH_PROBE_TIMEOUT).await else {
            continue;
        };
        if authenticate_session(&mut handle, user, auth).await.is_ok() {
            let sudo_cmd = "id -u && (test \"$(id -u)\" -eq 0 || sudo -n true) && echo PVM_SUDO_OK || echo PVM_NO_SUDO";
            if let Ok((Some(0), stdout, _)) =
                exec_remote_command(&mut handle, sudo_cmd, None, SSH_PROBE_TIMEOUT).await
            {
                let out_str = String::from_utf8_lossy(&stdout);
                let has_sudo = out_str.contains("PVM_SUDO_OK");
                let (discovered, deployments) = if has_sudo {
                    discover_remote_deployments_on_handle(&mut handle, user).await
                } else {
                    (Value::Null, Vec::new())
                };
                let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
                return Ok(json!({
                    "ok": true,
                    "ssh_user": user,
                    "has_sudo": has_sudo,
                    "host_key": scanned.0,
                    "fingerprint": scanned.1,
                    "discovered": discovered,
                    "deployments": deployments,
                }));
            }
        }
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    }

    let err_msg = match auth {
        SshAuth::Key(_) => format!(
            "已尝试 SSH 用户名 ({}) 均未通过公钥认证，请先授权公钥或检查用户名。",
            candidates.join(", ")
        ),
        SshAuth::Password(_) => format!(
            "使用账号 {} 密码登录失败，请检查密码、端口或确认服务器允许密码登录。",
            candidates.join(", ")
        ),
    };
    Err(err_msg)
}

fn generate_operator_ssh_key_in_dir(ssh_dir: &Path) -> Result<Value, String> {
    std::fs::create_dir_all(ssh_dir).map_err(|e| format!("创建 ~/.ssh 目录失败: {e}"))?;
    let priv_path = ssh_dir.join("pvm_ed25519");
    let pub_path = ssh_dir.join("pvm_ed25519.pub");

    let created = if !priv_path.is_file() {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let keypair = Ed25519Keypair::from_seed(&seed);
        seed.zeroize();

        let mut priv_key = PrivateKey::from(keypair);
        priv_key.set_comment("personal-vpn-manager");
        let priv_pem = priv_key
            .to_openssh(LineEnding::LF)
            .map_err(|e| format!("编码 SSH 私钥失败：{e}"))?;
        let pub_line = priv_key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("编码 SSH 公钥失败：{e}"))?;

        std::fs::write(&priv_path, priv_pem.as_bytes())
            .map_err(|e| format!("写入 SSH 私钥文件失败：{e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::write(&pub_path, format!("{pub_line}\n"))
            .map_err(|e| format!("写入 SSH 公钥文件失败：{e}"))?;
        true
    } else {
        false
    };

    let pub_key = std::fs::read_to_string(&pub_path)
        .unwrap_or_default()
        .trim()
        .to_string();
    let auth_cmd = if pub_key.is_empty() {
        String::new()
    } else {
        format!(
            "sudo sh -c 'id -u pvm >/dev/null 2>&1 || useradd -m -s /bin/bash pvm; mkdir -p /home/pvm/.ssh && chmod 700 /home/pvm/.ssh && (grep -qxF \"{pub_key}\" /home/pvm/.ssh/authorized_keys 2>/dev/null || echo \"{pub_key}\" >> /home/pvm/.ssh/authorized_keys) && chmod 600 /home/pvm/.ssh/authorized_keys && chown -R pvm:pvm /home/pvm/.ssh && echo \"pvm ALL=(ALL) NOPASSWD:ALL\" > /etc/sudoers.d/pvm && chmod 440 /etc/sudoers.d/pvm && visudo -cf /etc/sudoers.d/pvm >/dev/null && echo PVM_SSH_READY:pvm'"
        )
    };
    Ok(json!({
        "ok": true,
        "private_key_path": priv_path.to_string_lossy(),
        "public_key": pub_key,
        "created": created,
        "auth_command": auth_cmd,
    }))
}

pub fn generate_operator_ssh_key(_ws: &Path) -> Result<Value, String> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map_err(|_| "无法定位用户主目录。".to_string())?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    generate_operator_ssh_key_in_dir(&ssh_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::load_public_key;

    #[test]
    fn resolve_node_ssh_auth_supports_all_three_modes() {
        let dir = std::env::temp_dir().join(format!("pvm-ssh-test-{}", uuid::Uuid::new_v4()));
        let secrets_dir = std::env::temp_dir().join(format!("pvm-ssh-sec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let store = LocalSecretStore::new(&secrets_dir);

        let global_key = dir.join("global_key");
        let node_key = dir.join("node_key");
        std::fs::write(&global_key, b"global").expect("write global key");
        std::fs::write(&node_key, b"node").expect("write node key");
        std::fs::write(
            dir.join("settings.json"),
            serde_json::to_string(&json!({ "sshKeyPath": global_key.to_string_lossy() })).unwrap(),
        )
        .expect("write settings");

        // 1. managed-key uses global key
        let spec_managed = json!({ "ssh_auth_mode": "managed-key" });
        match resolve_node_ssh_auth(&dir, &store, &spec_managed).unwrap() {
            SshAuth::Key(p) => assert_eq!(p, global_key),
            _ => panic!("expected key auth"),
        }

        // 2. custom-key uses per-node key and errors when missing
        let spec_custom = json!({
            "ssh_auth_mode": "custom-key",
            "ssh_key_path": node_key.to_string_lossy()
        });
        match resolve_node_ssh_auth(&dir, &store, &spec_custom).unwrap() {
            SshAuth::Key(p) => assert_eq!(p, node_key),
            _ => panic!("expected key auth"),
        }
        let spec_custom_missing = json!({
            "ssh_auth_mode": "custom-key",
            "ssh_key_path": dir.join("missing_key").to_string_lossy()
        });
        assert!(resolve_node_ssh_auth(&dir, &store, &spec_custom_missing).is_err());

        // 3. password mode resolves DPAPI-protected SSH password on Windows
        #[cfg(windows)]
        {
            let pwd_ref = SecretRef {
                logical_key_id: "node1-ssh-password".to_string(),
                version: 1,
                kind: "ssh-password".to_string(),
                fingerprint: None,
                custody: "local".to_string(),
            };
            store.put_active(&pwd_ref, b"s3cr3t!Pass&123").expect("store password");
            let spec_pwd = json!({
                "ssh_auth_mode": "password",
                "ssh_password_ref": serde_json::to_value(&pwd_ref).unwrap()
            });
            match resolve_node_ssh_auth(&dir, &store, &spec_pwd).unwrap() {
                SshAuth::Password(p) => assert_eq!(p.as_str(), "s3cr3t!Pass&123"),
                _ => panic!("expected password auth"),
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&secrets_dir);
    }

    #[test]
    fn test_generate_operator_ssh_key_pure_rust() {
        let dir = std::env::temp_dir().join(format!("pvm-russh-keygen-{}", uuid::Uuid::new_v4()));
        let first = generate_operator_ssh_key_in_dir(&dir).expect("generate ed25519 keypair");
        assert_eq!(first["ok"].as_bool(), Some(true));
        assert_eq!(first["created"].as_bool(), Some(true));

        let priv_path = PathBuf::from(first["private_key_path"].as_str().expect("priv path"));
        let pub_path = dir.join("pvm_ed25519.pub");
        assert!(priv_path.is_file());
        assert!(pub_path.is_file());

        let loaded_priv = load_secret_key(&priv_path, None).expect("reload private key with russh");
        let loaded_pub = load_public_key(&pub_path).expect("reload public key with russh");
        assert_eq!(loaded_priv.algorithm(), Algorithm::Ed25519);
        assert_eq!(loaded_priv.public_key().to_bytes().unwrap(), loaded_pub.to_bytes().unwrap());
        assert!(first["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 "));
        assert!(first["auth_command"]
            .as_str()
            .unwrap()
            .contains("PVM_SSH_READY:pvm"));

        // Second invocation reuses existing keypair without overwriting
        let second = generate_operator_ssh_key_in_dir(&dir).expect("reuse existing keypair");
        assert_eq!(second["created"].as_bool(), Some(false));
        assert_eq!(second["public_key"], first["public_key"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pinned_host_key_verification_logic() {
        let kp1 = Ed25519Keypair::from_seed(&[0x11u8; 32]);
        let pk1 = PrivateKey::from(kp1).public_key().clone();
        let (canonical1, fp1) = format_bare_ed25519_key(&pk1).expect("format ed25519");
        assert!(canonical1.starts_with("ssh-ed25519 "));
        assert!(fp1.starts_with("SHA256:"));

        let kp2 = Ed25519Keypair::from_seed(&[0x22u8; 32]);
        let pk2 = PrivateKey::from(kp2).public_key().clone();

        let wrapped1 = PublicKeyOrCertificate::from(pk1);
        let wrapped2 = PublicKeyOrCertificate::from(pk2);

        assert!(verify_server_ed25519_key(&canonical1, &wrapped1));
        assert!(!verify_server_ed25519_key(&canonical1, &wrapped2));
    }

    #[test]
    fn embedded_agents_are_clean_utf8_python_without_drm_header() {
        for bytes in [SINGBOX_AGENT_PY, WIREGUARD_AGENT_PY] {
            assert!(!bytes.starts_with(b"\x18DRM"), "encrypted DRM header leaked into binary");
            assert!(bytes.starts_with(b"#!/usr/bin/python3"), "unexpected script header");
            assert!(std::str::from_utf8(bytes).is_ok(), "embedded script is not valid UTF-8");
        }
    }
}
