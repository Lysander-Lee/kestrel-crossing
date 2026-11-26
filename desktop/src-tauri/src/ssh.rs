use crate::remote_scripts::{SINGBOX_AGENT_PY, WIREGUARD_AGENT_PY};
use crate::secrets::{LocalSecretStore, SecretRef};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone)]
pub enum SshAuth {
    Key(PathBuf),
    Password(Zeroizing<String>),
}

const REMOTE_BOOTSTRAP: &str = "python3 -c \"import base64,io,json,sys;r=sys.stdin.buffer.read();s=r.decode('utf-8','replace');p=json.loads(s) if r==s.encode('utf-8') else sys.exit('PVM_STDIN_HEX:'+r[:16].hex());a=base64.b64decode(p['agent']);c=a.decode('utf-8','replace');a==c.encode('utf-8') or sys.exit('PVM_AGENT_HEX:'+a[:16].hex()+':'+p['agent'][:16]);sys.stdin=io.StringIO(json.dumps(p['request']));exec(compile(c,'pvm-remote-agent','exec'),{'__name__':'__main__'})\"";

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

fn configure_ssh_auth(cmd: &mut Command, auth: &SshAuth, tmp_dir: &Path) -> Result<(), String> {
    match auth {
        SshAuth::Key(identity_file) => {
            cmd.args([
                "-i",
                &identity_file.to_string_lossy(),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "PasswordAuthentication=no",
            ]);
        }
        SshAuth::Password(password) => {
            let askpass_path = if cfg!(windows) {
                let p = tmp_dir.join("askpass.cmd");
                std::fs::write(
                    &p,
                    "@echo off\r\npowershell -NoProfile -NonInteractive -Command \"[Console]::Out.Write($env:PVM_SSH_PASS)\"\r\n",
                )
                .map_err(|e| format!("write askpass helper failed: {e}"))?;
                p
            } else {
                let p = tmp_dir.join("askpass.sh");
                std::fs::write(&p, "#!/bin/sh\nprintf '%s\\n' \"$PVM_SSH_PASS\"\n")
                    .map_err(|e| format!("write askpass helper failed: {e}"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700));
                }
                p
            };
            cmd.args([
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive",
                "-o",
                "NumberOfPasswordPrompts=1",
            ]);
            cmd.env("SSH_ASKPASS", &askpass_path);
            cmd.env("SSH_ASKPASS_REQUIRE", "force");
            cmd.env("DISPLAY", "pvm");
            cmd.env("PVM_SSH_PASS", password.as_str());
        }
    }
    Ok(())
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

fn ssh_binary(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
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

fn dispatch_ssh(spec: &Value, request: Value, expected_impl: Option<&str>, auth: &SshAuth) -> Result<Value, String> {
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

    let tmp_dir = std::env::temp_dir().join(format!("pvm-rust-ssh-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create ssh temp dir failed: {e}"))?;
    let known_hosts = tmp_dir.join("known_hosts");
    let host_alias = format!("pvm-node-{node_id}");
    std::fs::write(&known_hosts, format!("{host_alias} {host_key}\n"))
        .map_err(|e| format!("write known_hosts failed: {e}"))?;

    let null_file = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let remote_cmd = if ssh_user == "root" {
        REMOTE_BOOTSTRAP.to_string()
    } else {
        format!("sudo -n {REMOTE_BOOTSTRAP}")
    };

    let mut cmd = Command::new(ssh_binary("ssh"));
    cmd.args([
        "-T",
        "-F",
        null_file,
        "-p",
        &ssh_port.to_string(),
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        &format!("UserKnownHostsFile={}", known_hosts.to_string_lossy()),
        "-o",
        &format!("GlobalKnownHostsFile={null_file}"),
        "-o",
        &format!("HostKeyAlias={host_alias}"),
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "CheckHostIP=no",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "IdentityAgent=none",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=10",
        "-o",
        "ServerAliveCountMax=2",
    ]);
    configure_ssh_auth(&mut cmd, auth, &tmp_dir)?;
    cmd.args([&format!("{ssh_user}@{endpoint}"), &remote_cmd])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let spawn_res = cmd.spawn();
    let output_res = match spawn_res {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&payload);
            }
            child.wait_with_output()
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(format!("无法启动本地 ssh 客户端：{e}"));
        }
    };
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let output = output_res.map_err(|e| format!("SSH 执行异常：{e}"))?;
    if !output.status.success() {
        let stderr_text = String::from_utf8_lossy(&output.stderr);
        if let Some(last_line) = stderr_text.trim().lines().last() {
            if let Ok(err_json) = serde_json::from_str::<Value>(last_line) {
                if let Some(msg) = err_json.get("error").and_then(|v| v.as_str()) {
                    return Err(msg.to_string());
                }
            }
        }
        return Err(classify_ssh_failure(output.status.code(), &stderr_text));
    }

    let evidence: Value = serde_json::from_slice(&output.stdout)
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

pub fn observe_remote(spec: &Value, auth: &SshAuth) -> Result<Value, String> {
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let default_port = if protocol == "wireguard" { 51820 } else if protocol == "vless-reality" { 443 } else { 8443 };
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
    )?;
    if evidence.get("status").and_then(|v| v.as_str()) != Some("observed") {
        return Err("Unexpected observation status from remote agent.".to_string());
    }
    evidence
        .get("baseline")
        .cloned()
        .ok_or_else(|| "Missing baseline in observation response.".to_string())
}

pub fn mutate_remote(
    plan: &Value,
    private_key: Option<&[u8]>,
    client_secret: Option<&[u8]>,
    auth: &SshAuth,
) -> Result<Value, String> {
    let spec = plan.get("spec").ok_or_else(|| "Plan missing spec.".to_string())?;
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let config = match protocol {
        "vless-reality" => json!({
            "protocol": "vless-reality",
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443),
            "sni": spec["sni"],
            "source_cidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
            "reality_public_key": spec["reality_public_key"],
            "reality_short_id": spec["reality_short_id"],
            "flow": spec.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision"),
        }),
        "hysteria2" => json!({
            "protocol": "hysteria2",
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(8443),
            "sni": spec["sni"],
            "source_cidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
            "skip_cert_verify": spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true),
        }),
        "wireguard" => json!({
            "revision": spec["revision"],
            "listen_port": spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820),
            "server_address": spec["server_address"],
            "peer_address": spec["peer_address"],
            "source_cidr": spec.get("source_cidr").and_then(|v| v.as_str()).unwrap_or("0.0.0.0/0"),
            "server_public_key": spec["server_public_key"],
            "peer_public_key": spec["peer_public_key"],
            "ipv4_egress": spec.get("ipv4_egress").and_then(|v| v.as_bool()).unwrap_or(true),
        }),
        other => return Err(format!("Unsupported protocol for SSH dispatch: {other}")),
    };

    let mut request = json!({
        "action": plan["action"],
        "node_id": spec["node_id"],
        "plan_digest": plan["digest"],
        "baseline": plan["observation"]["guest"],
        "config": config,
    });
    if let Some(pk) = private_key {
        let encoded = if protocol == "vless-reality" {
            URL_SAFE_NO_PAD.encode(pk)
        } else {
            STANDARD.encode(pk)
        };
        request
            .as_object_mut()
            .expect("obj")
            .insert("private_key".to_string(), json!(encoded));
    }
    if let Some(cs) = client_secret {
        let s = std::str::from_utf8(cs).map_err(|_| "Client credential is not valid UTF-8.".to_string())?;
        request
            .as_object_mut()
            .expect("obj")
            .insert("client_secret".to_string(), json!(s));
    }
    let expected_impl = plan.get("implementation_digest").and_then(|v| v.as_str());
    dispatch_ssh(spec, request, expected_impl, auth)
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

fn parse_ed25519_from_known_hosts(text: &str) -> Option<(String, String)> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let _host_col = parts.next();
        if let (Some(alg), Some(key)) = (parts.next(), parts.next()) {
            if alg == "ssh-ed25519" && !key.is_empty() && STANDARD.decode(key).is_ok() {
                let full = format!("{alg} {key}");
                let fp = fingerprint_for_host_key(&full);
                return Some((full, fp));
            }
        }
    }
    None
}

fn scan_host_key_via_ssh(host: &str, ssh_port: u16) -> Result<Value, String> {
    let tmp_dir = std::env::temp_dir().join(format!("pvm-keyscan-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create keyscan temp dir failed: {e}"))?;
    let known_hosts = tmp_dir.join("known_hosts");
    let null_file = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let port_str = ssh_port.to_string();

    let mut cmd = Command::new(ssh_binary("ssh"));
    cmd.args(["-F", null_file]);
    if host.parse::<Ipv4Addr>().is_ok() {
        cmd.arg("-4");
    }
    cmd.args([
        "-p",
        &port_str,
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        &format!("UserKnownHostsFile={}", known_hosts.to_string_lossy()),
        "-o",
        &format!("GlobalKnownHostsFile={null_file}"),
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "KexAlgorithms=curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256",
        "-o",
        "BatchMode=yes",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=10",
        "-N",
        &format!("pvm-keyscan@{host}"),
    ]);
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let out = cmd.output();
    let kh_text = std::fs::read_to_string(&known_hosts).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    if let Some((full, fp)) = parse_ed25519_from_known_hosts(&kh_text) {
        return Ok(json!({ "ok": true, "host_key": full, "fingerprint": fp }));
    }

    let out = out.map_err(|e| format!("无法执行 ssh：{e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("connection refused") {
        return Err(format!("无法连接 {host}:{ssh_port}（连接被拒绝，请检查 SSH 端口或 sshd 状态）。"));
    }
    if lower.contains("timed out") || lower.contains("timeout") || stderr.is_empty() {
        return Err(format!("扫描 {host}:{ssh_port} 主机指纹超时，请检查 IP、云防火墙端口 {ssh_port} 或网络连通性。"));
    }
    let brief: String = stderr.lines().last().unwrap_or(&stderr).chars().take(120).collect();
    Err(format!("未能从 {host}:{ssh_port} 扫描到 ssh-ed25519 主机公钥（{brief}）。"))
}

pub fn scan_host_key(endpoint: &str, ssh_port: u16) -> Result<Value, String> {
    let host = validate_endpoint(endpoint)?;
    if ssh_port == 0 {
        return Err("Invalid SSH port.".to_string());
    }
    let mut cmd = Command::new(ssh_binary("ssh-keyscan"));
    if host.parse::<Ipv4Addr>().is_ok() {
        cmd.arg("-4");
    }
    let port_str = ssh_port.to_string();
    cmd.args(["-T", "10", "-p", &port_str, "-t", "ed25519", &host]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| format!("无法执行 ssh-keyscan：{e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Some((full, fp)) = parse_ed25519_from_known_hosts(&stdout) {
        return Ok(json!({ "ok": true, "host_key": full, "fingerprint": fp }));
    }
    scan_host_key_via_ssh(&host, ssh_port)
}

pub fn probe_ssh_login(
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
            let res = scan_host_key(&host, ssh_port)?;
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

    let tmp_dir = std::env::temp_dir().join(format!("pvm-ssh-probe-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create temp dir failed: {e}"))?;
    let known_hosts = tmp_dir.join("known_hosts");
    let alias = format!("pvm-probe-{host}");
    let _ = std::fs::write(&known_hosts, format!("{alias} {}\n", scanned.0));
    let null_file = if cfg!(windows) { "NUL" } else { "/dev/null" };

    for user in &candidates {
        let mut cmd = Command::new(ssh_binary("ssh"));
        cmd.args([
            "-F",
            null_file,
            "-p",
            &ssh_port.to_string(),
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts.to_string_lossy()),
            "-o",
            &format!("GlobalKnownHostsFile={null_file}"),
            "-o",
            &format!("HostKeyAlias={alias}"),
            "-o",
            "IdentityAgent=none",
            "-o",
            "ConnectTimeout=6",
        ]);
        configure_ssh_auth(&mut cmd, auth, &tmp_dir)?;
        cmd.args([
            &format!("{user}@{host}"),
            "id -u && (test \"$(id -u)\" -eq 0 || sudo -n true) && echo PVM_SUDO_OK || echo PVM_NO_SUDO",
        ]);
        cmd.stdin(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let has_sudo = stdout.contains("PVM_SUDO_OK");
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Ok(json!({
                    "ok": true,
                    "ssh_user": user,
                    "has_sudo": has_sudo,
                    "host_key": scanned.0,
                    "fingerprint": scanned.1,
                }));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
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

pub fn generate_operator_ssh_key(ws: &Path) -> Result<Value, String> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map_err(|_| "无法定位用户主目录。".to_string())?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    std::fs::create_dir_all(&ssh_dir).map_err(|e| format!("创建 ~/.ssh 目录失败: {e}"))?;
    let priv_path = ssh_dir.join("pvm_ed25519");
    let pub_path = ssh_dir.join("pvm_ed25519.pub");

    let created = if !priv_path.is_file() {
        let mut cmd = Command::new(ssh_binary("ssh-keygen"));
        cmd.args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "personal-vpn-manager",
            "-f",
            &priv_path.to_string_lossy(),
        ]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd.output().map_err(|e| format!("调用 ssh-keygen 失败: {e}"))?;
        if !out.status.success() {
            return Err(format!("生成 SSH 密钥对失败：{}", String::from_utf8_lossy(&out.stderr)));
        }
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
    let _ = ws;
    Ok(json!({
        "ok": true,
        "private_key_path": priv_path.to_string_lossy(),
        "public_key": pub_key,
        "created": created,
        "auth_command": auth_cmd,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_node_ssh_auth_supports_all_three_modes() {
        let dir = std::env::temp_dir().join(format!("pvm-ssh-test-{}", Uuid::new_v4()));
        let secrets_dir = std::env::temp_dir().join(format!("pvm-ssh-sec-{}", Uuid::new_v4()));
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
    fn parse_ed25519_from_known_hosts_extracts_standard_and_custom_port_lines() {
        let key_b64 = STANDARD.encode(b"\x00\x00\x00\x0bssh-ed25519mock-key-32bytes!!");
        let sample = format!("# comment\n[203.0.113.55]:2222 ssh-ed25519 {key_b64}\n");
        let (full, fp) = parse_ed25519_from_known_hosts(&sample).expect("should parse bracketed port line");
        assert_eq!(full, format!("ssh-ed25519 {key_b64}"));
        assert!(fp.starts_with("SHA256:"));

        let std_line = format!("198.51.100.1 ssh-ed25519 {key_b64} root@host");
        let (full2, fp2) = parse_ed25519_from_known_hosts(&std_line).expect("should parse standard line");
        assert_eq!(full, full2);
        assert_eq!(fp, fp2);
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
