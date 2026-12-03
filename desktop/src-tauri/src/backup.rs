use crate::journal::NodeJournal;
use crate::secrets::{LocalSecretStore, SecretRef};
use crate::workspace::{atomic_write_json, canonical_json, format_unix_short, read_json_optional, sha256_hex};
use age::secrecy::{ExposeSecret, SecretString};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rusqlite::backup::Backup;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

const AUTHORITY_FILE: &str = "authority.json";
const BACKUPS_DIR: &str = "backups";
const BACKUPS_INDEX_FILE: &str = "index.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityState {
    pub schema: u8,
    pub workspace_id: String,
    pub device_id: String,
    pub generation: u64,
    pub age_recipient: String,
    pub signing_public_key_hex: String,
    pub age_identity_ref: SecretRef,
    pub signing_key_ref: SecretRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDigest {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupCounts {
    pub nodes: usize,
    pub devices: usize,
    pub secrets: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema: u8,
    pub backup_id: String,
    pub workspace_id: String,
    pub device_id: String,
    pub generation: u64,
    pub created_at: u64,
    pub encryption_mode: String,
    pub age_recipient: String,
    pub signing_public_key_hex: String,
    pub sqlite_integrity: String,
    pub counts: BackupCounts,
    pub artifacts: BTreeMap<String, ArtifactDigest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupIndexEntry {
    pub id: String,
    pub filename: String,
    pub path: String,
    pub created_at: u64,
    pub size_bytes: u64,
    pub generation: u64,
    pub encryption_mode: String,
    pub sig_status: String,
    pub digest: String,
    pub signing_public_key_hex: String,
    pub verified_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedSecretEntry {
    secret_ref: SecretRef,
    plaintext_b64: String,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn format_filename_stamp(ts: u64) -> String {
    let readable = format_unix_short(ts);
    let cleaned: String = readable
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if cleaned.len() >= 12 {
        format!("{}-{}", &cleaned[..8], &cleaned[8..12])
    } else {
        ts.to_string()
    }
}

pub fn load_authority(ws: &Path) -> Option<AuthorityState> {
    let val = read_json_optional(&ws.join(AUTHORITY_FILE))?;
    serde_json::from_value(val).ok()
}

pub fn ensure_authority(ws: &Path, store: &LocalSecretStore) -> Result<AuthorityState, String> {
    if let Some(existing) = load_authority(ws) {
        if store.get(&existing.age_identity_ref).is_ok() && store.get(&existing.signing_key_ref).is_ok() {
            return Ok(existing);
        }
    }

    let workspace_id = load_authority(ws)
        .map(|a| a.workspace_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let device_id = load_authority(ws)
        .map(|a| a.device_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let generation = load_authority(ws).map(|a| a.generation).unwrap_or(1);

    let age_identity = age::x25519::Identity::generate();
    let age_recipient = age_identity.to_public().to_string();
    let age_secret_str = age_identity.to_string();

    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
    let signing_seed = Zeroizing::new(signing_key.to_bytes());

    let next_ver = load_authority(ws)
        .map(|a| a.age_identity_ref.version + 1)
        .unwrap_or(1);

    let age_identity_ref = SecretRef {
        logical_key_id: format!("ws-{workspace_id}-backup-age-identity"),
        version: next_ver,
        kind: "backup-age-identity".to_string(),
        fingerprint: Some(age_recipient.clone()),
        custody: "local".to_string(),
    };
    let signing_key_ref = SecretRef {
        logical_key_id: format!("ws-{workspace_id}-backup-ed25519-signing"),
        version: next_ver,
        kind: "backup-signing-key".to_string(),
        fingerprint: Some(verifying_key_hex.clone()),
        custody: "local".to_string(),
    };

    store.put_active(&age_identity_ref, age_secret_str.expose_secret().as_bytes())?;
    store.put_active(&signing_key_ref, signing_seed.as_slice())?;

    let state = AuthorityState {
        schema: 1,
        workspace_id,
        device_id,
        generation,
        age_recipient,
        signing_public_key_hex: verifying_key_hex,
        age_identity_ref,
        signing_key_ref,
    };
    let val = serde_json::to_value(&state).map_err(|e| format!("serialize authority failed: {e}"))?;
    atomic_write_json(&ws.join(AUTHORITY_FILE), &val)?;
    Ok(state)
}

pub fn controller_label() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if trimmed.is_empty() {
        "Desktop".to_string()
    } else {
        trimmed
    }
}

pub fn get_controller_identity(ws: &Path, store: &LocalSecretStore) -> Result<(String, String), String> {
    let auth = ensure_authority(ws, store)?;
    Ok((auth.device_id, controller_label()))
}

fn save_authority(ws: &Path, auth: &AuthorityState) -> Result<(), String> {
    let val = serde_json::to_value(auth).map_err(|e| format!("serialize authority failed: {e}"))?;
    atomic_write_json(&ws.join(AUTHORITY_FILE), &val)
}

fn load_index(ws: &Path) -> Vec<BackupIndexEntry> {
    let path = ws.join(BACKUPS_DIR).join(BACKUPS_INDEX_FILE);
    read_json_optional(&path)
        .and_then(|v| serde_json::from_value::<Vec<BackupIndexEntry>>(v).ok())
        .unwrap_or_default()
}

fn save_index(ws: &Path, entries: &[BackupIndexEntry]) -> Result<(), String> {
    let path = ws.join(BACKUPS_DIR).join(BACKUPS_INDEX_FILE);
    let val = serde_json::to_value(entries).map_err(|e| format!("serialize backup index failed: {e}"))?;
    atomic_write_json(&path, &val)
}

pub fn load_backups_view(ws: &Path) -> (u64, Vec<Value>, Value) {
    let auth = load_authority(ws);
    let generation = auth.as_ref().map(|a| a.generation).unwrap_or(1);
    let label = controller_label();
    let authority_public = match auth {
        Some(a) => json!({
            "initialized": true,
            "workspace_id": a.workspace_id,
            "device_id": a.device_id,
            "controller_label": label,
            "generation": a.generation,
            "age_recipient": a.age_recipient,
            "signing_public_key_hex": a.signing_public_key_hex,
        }),
        None => json!({
            "initialized": false,
            "controller_label": label,
            "generation": 1,
        }),
    };

    let entries = load_index(ws);
    let mut items = Vec::with_capacity(entries.len());
    for e in entries {
        items.push(json!({
            "id": e.id,
            "filename": e.filename,
            "path": e.path,
            "createdAt": format_unix_short(e.created_at),
            "size": format_bytes(e.size_bytes),
            "generation": e.generation,
            "encryptionMode": e.encryption_mode,
            "sigStatus": e.sig_status,
            "digest": e.digest,
            "signingPubKey": e.signing_public_key_hex,
            "verifiedAt": if e.verified_at > 0 { format_unix_short(e.verified_at) } else { "未验证".to_string() },
        }));
    }
    (generation, items, authority_public)
}

fn age_encrypt_x25519(recipient: &age::x25519::Recipient, plain: &[u8]) -> Result<Vec<u8>, String> {
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
        .map_err(|e| format!("age x25519 encryptor init failed: {e}"))?;
    let mut out = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut out)
        .map_err(|e| format!("age wrap output failed: {e}"))?;
    writer
        .write_all(plain)
        .map_err(|e| format!("age write plaintext failed: {e}"))?;
    writer
        .finish()
        .map_err(|e| format!("age finish encryption failed: {e}"))?;
    Ok(out)
}

fn age_encrypt_passphrase(passphrase: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
    let encryptor = age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_string()));
    let mut out = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut out)
        .map_err(|e| format!("age passphrase wrap failed: {e}"))?;
    writer
        .write_all(plain)
        .map_err(|e| format!("age passphrase write failed: {e}"))?;
    writer
        .finish()
        .map_err(|e| format!("age passphrase finish failed: {e}"))?;
    Ok(out)
}

fn age_decrypt_with_secret(cipher: &[u8], secret_input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let decryptor = age::Decryptor::new(cipher).map_err(|e| format!("age 解密头解析失败: {e}"))?;
    let trimmed = secret_input.trim();
    let mut plain = Zeroizing::new(Vec::new());
    if trimmed.starts_with("AGE-SECRET-KEY-") {
        let identity = age::x25519::Identity::from_str(trimmed)
            .map_err(|e| format!("无效的 age 私钥格式: {e}"))?;
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|e| format!("age X25519 解密失败（密钥不匹配或密文损坏）: {e}"))?;
        reader
            .read_to_end(&mut plain)
            .map_err(|e| format!("读取 age 解密流失败: {e}"))?;
    } else {
        let identity = age::scrypt::Identity::new(SecretString::from(trimmed.to_string()));
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|e| format!("age 口令解密失败（口令错误或密文损坏）: {e}"))?;
        reader
            .read_to_end(&mut plain)
            .map_err(|e| format!("读取 age 口令解密流失败: {e}"))?;
    }
    Ok(plain)
}

fn snapshot_sqlite_bytes(ws: &Path) -> Result<(Vec<u8>, String), String> {
    let journal_path = ws.join("nodes-attempts.sqlite3");
    let tmp_dir = std::env::temp_dir().join(format!("pvm-sqlite-snap-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create sqlite snap dir failed: {e}"))?;
    let snap_path = tmp_dir.join("nodes-attempts.sqlite3");

    let res: Result<(Vec<u8>, String), String> = (|| {
        // Ensure source DB exists with valid schema before online backup.
        let _ = NodeJournal::new(&journal_path).status(None)?;
        let src = Connection::open(&journal_path).map_err(|e| format!("open source sqlite failed: {e}"))?;
        let mut dst = Connection::open(&snap_path).map_err(|e| format!("open dest sqlite failed: {e}"))?;
        {
            let backup = Backup::new(&src, &mut dst).map_err(|e| format!("init sqlite online backup failed: {e}"))?;
            backup
                .run_to_completion(100, Duration::from_millis(5), None)
                .map_err(|e| format!("sqlite online backup failed: {e}"))?;
        }
        let integrity: String = dst
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| format!("sqlite integrity_check failed: {e}"))?;
        if integrity.to_ascii_lowercase() != "ok" {
            return Err(format!("SQLite 完整性校验未通过: {integrity}"));
        }
        let fk_count: usize = {
            let mut stmt = dst
                .prepare("PRAGMA foreign_key_check")
                .map_err(|e| format!("sqlite foreign_key_check prepare failed: {e}"))?;
            let rows = stmt
                .query_map([], |_| Ok(()))
                .map_err(|e| format!("sqlite foreign_key_check query failed: {e}"))?;
            rows.count()
        };
        if fk_count > 0 {
            return Err(format!("SQLite 外键校验发现 {fk_count} 处异常。"));
        }
        drop(dst);
        drop(src);
        let bytes = std::fs::read(&snap_path).map_err(|e| format!("read sqlite snapshot failed: {e}"))?;
        Ok((bytes, integrity))
    })();

    let _ = std::fs::remove_dir_all(&tmp_dir);
    res
}

fn collect_referenced_secret_refs(ws: &Path) -> Vec<SecretRef> {
    let mut seen = BTreeSet::new();
    let mut refs = Vec::new();
    let mut push_ref = |val: &Value| {
        if let Ok(sr) = serde_json::from_value::<SecretRef>(val.clone()) {
            if sr.custody == "local" {
                let key = format!("{}@{}", sr.logical_key_id, sr.version);
                if seen.insert(key) {
                    refs.push(sr);
                }
            }
        }
    };

    let nodes_dir = ws.join("nodes");
    if let Ok(entries) = std::fs::read_dir(nodes_dir) {
        let mut dirs: Vec<_> = entries.filter_map(Result::ok).collect();
        dirs.sort_by_key(|e| e.file_name());
        for entry in dirs {
            if let Some(spec) = read_json_optional(&entry.path().join("spec.json")) {
                for field in ["secret_ref", "client_key_ref", "ssh_password_ref"] {
                    if let Some(v) = spec.get(field) {
                        push_ref(v);
                    }
                }
            }
        }
    }

    if let Some(devs) = read_json_optional(&ws.join("devices.json")).and_then(|v| v.as_array().cloned()) {
        for dev in devs {
            if dev.get("status").and_then(|v| v.as_str()) == Some("revoked") {
                continue;
            }
            for field in ["vless_uuid_ref", "hy2_password_ref"] {
                if let Some(v) = dev.get(field) {
                    push_ref(v);
                }
            }
        }
    }
    refs
}

fn build_workspace_tar_bytes(ws: &Path) -> Result<(Vec<u8>, usize, usize), String> {
    let mut tar_buf = Vec::new();
    let mut nodes_count = 0usize;
    let devices_count = read_json_optional(&ws.join("devices.json"))
        .and_then(|v| v.as_array().map(|a| a.len()))
        .unwrap_or(0);

    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for top_file in ["settings.json", "devices.json", "routing.json", AUTHORITY_FILE] {
            let p = ws.join(top_file);
            if p.is_file() {
                builder
                    .append_path_with_name(&p, top_file)
                    .map_err(|e| format!("tar append {top_file} failed: {e}"))?;
            }
        }

        let nodes_dir = ws.join("nodes");
        if nodes_dir.is_dir() {
            let mut dirs: Vec<_> = std::fs::read_dir(&nodes_dir)
                .map_err(|e| format!("read nodes dir failed: {e}"))?
                .filter_map(Result::ok)
                .filter(|e| e.path().is_dir())
                .collect();
            dirs.sort_by_key(|e| e.file_name());

            for entry in dirs {
                let node_name = entry.file_name().to_string_lossy().to_string();
                let dir = entry.path();
                if dir.join("spec.json").is_file() {
                    nodes_count += 1;
                }
                let mut files: Vec<_> = std::fs::read_dir(&dir)
                    .map_err(|e| format!("read node dir {node_name} failed: {e}"))?
                    .filter_map(Result::ok)
                    .filter(|f| f.path().is_file())
                    .collect();
                files.sort_by_key(|f| f.file_name());
                for f in files {
                    let fname = f.file_name().to_string_lossy().to_string();
                    if fname.contains(".tmp-") {
                        continue;
                    }
                    let rel = format!("nodes/{node_name}/{fname}");
                    builder
                        .append_path_with_name(f.path(), &rel)
                        .map_err(|e| format!("tar append {rel} failed: {e}"))?;
                }
            }
        }
        builder.finish().map_err(|e| format!("finish workspace tar failed: {e}"))?;
    }

    Ok((tar_buf, nodes_count, devices_count))
}

fn append_tar_bytes(builder: &mut tar::Builder<&mut Vec<u8>>, name: &str, bytes: &[u8]) -> Result<(), String> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    builder
        .append_data(&mut header, name, bytes)
        .map_err(|e| format!("tar write {name} failed: {e}"))
}

fn extract_archive_entries(archive_path: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let raw = std::fs::read(archive_path)
        .map_err(|e| format!("无法读取归档文件 {}: {e}", archive_path.display()))?;
    let mut archive = tar::Archive::new(Cursor::new(raw));
    let mut map = BTreeMap::new();
    let entries = archive
        .entries()
        .map_err(|e| format!("解析归档 tar 结构失败: {e}"))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("读取归档条目失败: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("读取归档条目路径失败: {e}"))?
            .to_string_lossy()
            .replace('\\', "/");
        if path.contains("..") || path.starts_with('/') {
            return Err("归档内含非法路径遍历条目，已拒绝。".to_string());
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("读取归档条目 {path} 内容失败: {e}"))?;
        map.insert(path, buf);
    }
    Ok(map)
}

fn resolve_backup_path(ws: &Path, id_or_path: &str) -> Result<(PathBuf, Option<String>), String> {
    let trimmed = id_or_path.trim();
    if trimmed.is_empty() {
        return Err("请指定备份 ID 或归档文件路径。".to_string());
    }
    let idx = load_index(ws);
    if let Some(found) = idx.iter().find(|e| e.id == trimmed || e.filename == trimmed) {
        let p = PathBuf::from(&found.path);
        if p.is_file() {
            return Ok((p, Some(found.id.clone())));
        }
        let fallback = ws.join(BACKUPS_DIR).join(&found.filename);
        if fallback.is_file() {
            return Ok((fallback, Some(found.id.clone())));
        }
    }
    let direct = PathBuf::from(trimmed);
    if direct.is_file() {
        return Ok((direct, None));
    }
    Err(format!("未找到归档文件：{trimmed}"))
}

pub fn create_backup(
    ws: &Path,
    store: &LocalSecretStore,
    passphrase: Option<&str>,
) -> Result<BackupIndexEntry, String> {
    let journal_path = ws.join("nodes-attempts.sqlite3");
    if journal_path.exists() {
        if let Some(blocked) = NodeJournal::new(&journal_path).has_pending()? {
            return Err(format!(
                "节点 {blocked} 存在未决执行门禁，禁止在未知状态下生成归档；请先完成只读复采对账。"
            ));
        }
    }

    let mut auth = ensure_authority(ws, store)?;
    let next_gen = auth.generation + 1;
    let now = unix_now();
    let backup_id = format!("bk-{next_gen:03}-{}", &Uuid::new_v4().simple().to_string()[..6]);

    let (sqlite_bytes, sqlite_integrity) = snapshot_sqlite_bytes(ws)?;
    let (workspace_tar, nodes_count, devices_count) = build_workspace_tar_bytes(ws)?;

    let secret_refs = collect_referenced_secret_refs(ws);
    let mut sealed_entries = Vec::with_capacity(secret_refs.len());
    for sr in &secret_refs {
        let plain = store.get(sr)?;
        sealed_entries.push(SealedSecretEntry {
            secret_ref: sr.clone(),
            plaintext_b64: STANDARD.encode(plain.as_slice()),
        });
    }
    let secrets_json_plain = Zeroizing::new(
        serde_json::to_vec(&sealed_entries).map_err(|e| format!("serialize secrets payload failed: {e}"))?,
    );

    let pass_opt = passphrase.map(str::trim).filter(|s| !s.is_empty());
    let (encryption_mode, ws_age, db_age, sec_age) = if let Some(pw) = pass_opt {
        (
            "passphrase".to_string(),
            age_encrypt_passphrase(pw, &workspace_tar)?,
            age_encrypt_passphrase(pw, &sqlite_bytes)?,
            age_encrypt_passphrase(pw, secrets_json_plain.as_slice())?,
        )
    } else {
        let recipient = age::x25519::Recipient::from_str(&auth.age_recipient)
            .map_err(|e| format!("解析工作区 age 公钥失败: {e}"))?;
        (
            "x25519".to_string(),
            age_encrypt_x25519(&recipient, &workspace_tar)?,
            age_encrypt_x25519(&recipient, &sqlite_bytes)?,
            age_encrypt_x25519(&recipient, secrets_json_plain.as_slice())?,
        )
    };

    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "workspace.tar.age".to_string(),
        ArtifactDigest {
            sha256: sha256_hex(&ws_age),
            size: ws_age.len() as u64,
        },
    );
    artifacts.insert(
        "sqlite.db.age".to_string(),
        ArtifactDigest {
            sha256: sha256_hex(&db_age),
            size: db_age.len() as u64,
        },
    );
    artifacts.insert(
        "secrets.json.age".to_string(),
        ArtifactDigest {
            sha256: sha256_hex(&sec_age),
            size: sec_age.len() as u64,
        },
    );

    let manifest = BackupManifest {
        schema: 1,
        backup_id: backup_id.clone(),
        workspace_id: auth.workspace_id.clone(),
        device_id: auth.device_id.clone(),
        generation: next_gen,
        created_at: now,
        encryption_mode: encryption_mode.clone(),
        age_recipient: auth.age_recipient.clone(),
        signing_public_key_hex: auth.signing_public_key_hex.clone(),
        sqlite_integrity,
        counts: BackupCounts {
            nodes: nodes_count,
            devices: devices_count,
            secrets: sealed_entries.len(),
        },
        artifacts,
    };

    let manifest_val = serde_json::to_value(&manifest).map_err(|e| format!("serialize manifest failed: {e}"))?;
    let manifest_bytes = canonical_json(&manifest_val).into_bytes();

    let signing_seed = store.get(&auth.signing_key_ref)?;
    let seed_arr: [u8; 32] = signing_seed
        .as_slice()
        .try_into()
        .map_err(|_| "本地 Ed25519 签名私钥长度异常。".to_string())?;
    let signing_key = SigningKey::from_bytes(&seed_arr);
    let sig = signing_key.sign(&manifest_bytes);
    let sig_hex = hex::encode(sig.to_bytes());

    let mut bundle_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut bundle_bytes);
        append_tar_bytes(&mut builder, "manifest.json", &manifest_bytes)?;
        append_tar_bytes(&mut builder, "manifest.sig", sig_hex.as_bytes())?;
        append_tar_bytes(&mut builder, "workspace.tar.age", &ws_age)?;
        append_tar_bytes(&mut builder, "sqlite.db.age", &db_age)?;
        append_tar_bytes(&mut builder, "secrets.json.age", &sec_age)?;
        builder.finish().map_err(|e| format!("finish backup bundle tar failed: {e}"))?;
    }

    let backups_dir = ws.join(BACKUPS_DIR);
    std::fs::create_dir_all(&backups_dir).map_err(|e| format!("create backups dir failed: {e}"))?;
    let filename = format!("pvm-ws-gen{next_gen}-{}.tar.age", format_filename_stamp(now));
    let final_path = backups_dir.join(&filename);
    let tmp_path = backups_dir.join(format!("{filename}.tmp-{}", Uuid::new_v4()));
    std::fs::write(&tmp_path, &bundle_bytes).map_err(|e| format!("write temp backup archive failed: {e}"))?;
    std::fs::rename(&tmp_path, &final_path).map_err(|e| format!("commit backup archive failed: {e}"))?;

    // Mandatory read-back verification before publishing index and incrementing generation (ADR-006).
    let verified = verify_backup_file(&final_path, Some(&auth.signing_public_key_hex))?;
    let archive_digest = sha256_hex(&bundle_bytes);

    auth.generation = next_gen;
    save_authority(ws, &auth)?;

    let entry = BackupIndexEntry {
        id: backup_id,
        filename,
        path: final_path.to_string_lossy().to_string(),
        created_at: now,
        size_bytes: bundle_bytes.len() as u64,
        generation: next_gen,
        encryption_mode,
        sig_status: "verified".to_string(),
        digest: archive_digest,
        signing_public_key_hex: verified["signing_public_key_hex"]
            .as_str()
            .unwrap_or(&auth.signing_public_key_hex)
            .to_string(),
        verified_at: now,
    };

    let mut index = load_index(ws);
    index.insert(0, entry.clone());
    save_index(ws, &index)?;
    Ok(entry)
}

pub fn verify_backup_file(archive_path: &Path, trusted_pubkey_hex: Option<&str>) -> Result<Value, String> {
    let entries = extract_archive_entries(archive_path)?;
    let manifest_bytes = entries
        .get("manifest.json")
        .ok_or_else(|| "归档缺少 manifest.json。".to_string())?;
    let sig_raw = entries
        .get("manifest.sig")
        .ok_or_else(|| "归档缺少独立 Ed25519 签名 manifest.sig。".to_string())?;
    let sig_hex = std::str::from_utf8(sig_raw)
        .map_err(|_| "manifest.sig 编码无效。".to_string())?
        .trim();
    let sig_bytes = hex::decode(sig_hex).map_err(|_| "manifest.sig 非有效十六进制签名。".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Ed25519 签名长度必须为 64 字节。".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    // Parse manifest only to read embedded key if no trusted key was pinned; verify signature BEFORE trusting contents.
    let manifest_preview: BackupManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("manifest.json 格式损坏: {e}"))?;

    let pubkey_hex = trusted_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(manifest_preview.signing_public_key_hex.as_str());
    let pk_bytes = hex::decode(pubkey_hex).map_err(|_| "信任 Ed25519 公钥格式无效。".to_string())?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Ed25519 公钥长度必须为 32 字节。".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| format!("无效的 Ed25519 公钥: {e}"))?;

    verifying_key
        .verify(manifest_bytes, &signature)
        .map_err(|_| "Ed25519 独立来源签名验证失败：清单可能已被篡改或签名公钥不匹配。".to_string())?;

    if manifest_preview.signing_public_key_hex != pubkey_hex {
        return Err("清单内记录的签名公钥与信任公钥不一致。".to_string());
    }

    for (artifact_name, expected) in &manifest_preview.artifacts {
        let blob = entries
            .get(artifact_name)
            .ok_or_else(|| format!("归档缺少密文产物 {artifact_name}。"))?;
        if blob.len() as u64 != expected.size {
            return Err(format!("密文产物 {artifact_name} 体积不匹配，可能被篡改或截断。"));
        }
        let actual_hash = sha256_hex(blob);
        if actual_hash != expected.sha256 {
            return Err(format!("密文产物 {artifact_name} SHA-256 摘要校验失败。"));
        }
    }

    Ok(json!({
        "ok": true,
        "backup_id": manifest_preview.backup_id,
        "workspace_id": manifest_preview.workspace_id,
        "generation": manifest_preview.generation,
        "encryption_mode": manifest_preview.encryption_mode,
        "signing_public_key_hex": pubkey_hex,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "counts": manifest_preview.counts,
        "verified_at": unix_now(),
    }))
}

pub fn verify_backup_in_workspace(
    ws: &Path,
    id_or_path: &str,
    trusted_pubkey_hex: Option<&str>,
) -> Result<Value, String> {
    let (archive_path, matched_id) = resolve_backup_path(ws, id_or_path)?;
    let pinned_key = trusted_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| load_authority(ws).map(|a| a.signing_public_key_hex));
    let report = verify_backup_file(&archive_path, pinned_key.as_deref())?;

    if let Some(bid) = matched_id {
        let mut idx = load_index(ws);
        let now = unix_now();
        for item in &mut idx {
            if item.id == bid {
                item.sig_status = "verified".to_string();
                item.verified_at = now;
            }
        }
        let _ = save_index(ws, &idx);
    }
    Ok(report)
}

fn resolve_decryption_secret(
    ws: &Path,
    store: &LocalSecretStore,
    manifest: &BackupManifest,
    supplied_secret: Option<&str>,
) -> Result<Zeroizing<String>, String> {
    if let Some(raw) = supplied_secret.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Zeroizing::new(raw.to_string()));
    }
    if manifest.encryption_mode == "passphrase" {
        return Err("该归档采用口令加密，请输入备份口令以解密校验。".to_string());
    }
    let auth = load_authority(ws)
        .ok_or_else(|| "当前设备缺少工作区 age 恢复私钥，请在恢复对话框中粘贴离线恢复密钥（AGE-SECRET-KEY-...）。".to_string())?;
    let key_bytes = store.get(&auth.age_identity_ref)?;
    let key_str = std::str::from_utf8(&key_bytes)
        .map_err(|_| "本地 age 密钥格式异常。".to_string())?
        .trim()
        .to_string();
    Ok(Zeroizing::new(key_str))
}

struct VerifiedDecryptedBundle {
    manifest: BackupManifest,
    workspace_tar: Zeroizing<Vec<u8>>,
    sqlite_bytes: Zeroizing<Vec<u8>>,
    secrets: Vec<SealedSecretEntry>,
    has_pending_attempts: bool,
    warnings: Vec<String>,
}

fn validate_and_decrypt_in_sandbox(
    ws: &Path,
    store: &LocalSecretStore,
    archive_path: &Path,
    supplied_secret: Option<&str>,
    trusted_pubkey_hex: Option<&str>,
) -> Result<VerifiedDecryptedBundle, String> {
    let pinned_key = trusted_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| load_authority(ws).map(|a| a.signing_public_key_hex));
    let _verified = verify_backup_file(archive_path, pinned_key.as_deref())?;
    let entries = extract_archive_entries(archive_path)?;
    let manifest: BackupManifest = serde_json::from_slice(
        entries
            .get("manifest.json")
            .ok_or_else(|| "归档缺少 manifest.json。".to_string())?,
    )
    .map_err(|e| format!("解析 manifest.json 失败: {e}"))?;

    let decrypt_secret = resolve_decryption_secret(ws, store, &manifest, supplied_secret)?;
    let workspace_tar = age_decrypt_with_secret(
        entries
            .get("workspace.tar.age")
            .ok_or_else(|| "归档缺少 workspace.tar.age。".to_string())?,
        &decrypt_secret,
    )?;
    let sqlite_bytes = age_decrypt_with_secret(
        entries
            .get("sqlite.db.age")
            .ok_or_else(|| "归档缺少 sqlite.db.age。".to_string())?,
        &decrypt_secret,
    )?;
    let secrets_bytes = age_decrypt_with_secret(
        entries
            .get("secrets.json.age")
            .ok_or_else(|| "归档缺少 secrets.json.age。".to_string())?,
        &decrypt_secret,
    )?;
    let secrets: Vec<SealedSecretEntry> = serde_json::from_slice(&secrets_bytes)
        .map_err(|e| format!("解析解密后的秘密清单失败: {e}"))?;

    // Isolated staging verification in temp dir (zero side effect on active workspace).
    let sandbox = std::env::temp_dir().join(format!("pvm-restore-sandbox-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&sandbox).map_err(|e| format!("create sandbox dir failed: {e}"))?;

    let check_res: Result<(bool, Vec<String>), String> = (|| {
        let db_path = sandbox.join("nodes-attempts.sqlite3");
        std::fs::write(&db_path, sqlite_bytes.as_slice())
            .map_err(|e| format!("write sandbox sqlite failed: {e}"))?;
        let conn = Connection::open(&db_path).map_err(|e| format!("open sandbox sqlite failed: {e}"))?;
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| format!("sandbox sqlite integrity_check failed: {e}"))?;
        if integrity.to_ascii_lowercase() != "ok" {
            return Err(format!("沙箱 SQLite 完整性校验失败: {integrity}"));
        }
        drop(conn);
        let has_pending = NodeJournal::new(&db_path).has_pending()?.is_some();

        let ws_stage = sandbox.join("ws");
        std::fs::create_dir_all(&ws_stage).map_err(|e| format!("create sandbox ws dir failed: {e}"))?;
        let mut tar_arc = tar::Archive::new(Cursor::new(workspace_tar.as_slice()));
        for entry_res in tar_arc.entries().map_err(|e| format!("unpack sandbox tar failed: {e}"))? {
            let mut entry = entry_res.map_err(|e| format!("read sandbox tar entry failed: {e}"))?;
            let rel = entry
                .path()
                .map_err(|e| format!("read sandbox tar path failed: {e}"))?
                .to_path_buf();
            if rel.is_absolute() || rel.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                return Err("工作区归档包含非法路径条目。".to_string());
            }
            let out_path = ws_stage.join(&rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create staged parent dir failed: {e}"))?;
            }
            let mut f = std::fs::File::create(&out_path).map_err(|e| format!("write staged file failed: {e}"))?;
            std::io::copy(&mut entry, &mut f).map_err(|e| format!("copy staged file failed: {e}"))?;
        }

        // Verify reference closure: every SecretRef in staged specs/devices must exist in decrypted secrets.
        let required_refs = collect_referenced_secret_refs(&ws_stage);
        let available: BTreeSet<String> = secrets
            .iter()
            .map(|s| format!("{}@{}", s.secret_ref.logical_key_id, s.secret_ref.version))
            .collect();
        let mut missing = Vec::new();
        for req in required_refs {
            let key = format!("{}@{}", req.logical_key_id, req.version);
            if !available.contains(&key) {
                missing.push(key);
            }
        }
        if !missing.is_empty() {
            return Err(format!("归档凭据引用不闭合，缺少密钥项：{}", missing.join(", ")));
        }

        let mut warnings = Vec::new();
        if has_pending {
            warnings.push("归档数据库包含未结清的 pending 执行记录，恢复后须先执行只读复采。".to_string());
        }
        if let Some(cur_auth) = load_authority(ws) {
            if manifest.generation < cur_auth.generation {
                warnings.push(format!(
                    "归档代际 G{} 低于当前本地代际 G{}，正式恢复需显式确认灾难回滚。",
                    manifest.generation, cur_auth.generation
                ));
            }
        }
        Ok((has_pending, warnings))
    })();

    let _ = std::fs::remove_dir_all(&sandbox);
    let (has_pending_attempts, warnings) = check_res?;
    Ok(VerifiedDecryptedBundle {
        manifest,
        workspace_tar,
        sqlite_bytes,
        secrets,
        has_pending_attempts,
        warnings,
    })
}

pub fn dry_run_restore(
    ws: &Path,
    store: &LocalSecretStore,
    id_or_path: &str,
    supplied_secret: Option<&str>,
    trusted_pubkey_hex: Option<&str>,
) -> Result<Value, String> {
    let (archive_path, _) = resolve_backup_path(ws, id_or_path)?;
    let bundle = validate_and_decrypt_in_sandbox(ws, store, &archive_path, supplied_secret, trusted_pubkey_hex)?;
    let current_gen = load_authority(ws).map(|a| a.generation).unwrap_or(1);
    Ok(json!({
        "ok": true,
        "backup_id": bundle.manifest.backup_id,
        "workspace_id": bundle.manifest.workspace_id,
        "generation": bundle.manifest.generation,
        "current_generation": current_gen,
        "encryption_mode": bundle.manifest.encryption_mode,
        "nodes_count": bundle.manifest.counts.nodes,
        "devices_count": bundle.manifest.counts.devices,
        "secrets_count": bundle.secrets.len(),
        "sqlite_integrity": bundle.manifest.sqlite_integrity,
        "has_pending_attempts": bundle.has_pending_attempts,
        "warnings": bundle.warnings,
    }))
}

pub fn apply_restore(
    ws: &Path,
    store: &LocalSecretStore,
    id_or_path: &str,
    supplied_secret: Option<&str>,
    trusted_pubkey_hex: Option<&str>,
    allow_downgrade: bool,
) -> Result<Value, String> {
    let journal_path = ws.join("nodes-attempts.sqlite3");
    if journal_path.exists() {
        if let Some(blocked) = NodeJournal::new(&journal_path).has_pending()? {
            return Err(format!("当前工作区存在未决门禁（{blocked}），恢复前请先只读对账。"));
        }
    }

    let (archive_path, _) = resolve_backup_path(ws, id_or_path)?;
    let bundle = validate_and_decrypt_in_sandbox(ws, store, &archive_path, supplied_secret, trusted_pubkey_hex)?;

    let current_gen = load_authority(ws).map(|a| a.generation).unwrap_or(1);
    if bundle.manifest.generation < current_gen && !allow_downgrade {
        return Err(format!(
            "拒绝静默回退：归档代际 G{} 低于当前工作区代际 G{}（如需灾难恢复请显式勾选允许回退）。",
            bundle.manifest.generation, current_gen
        ));
    }

    // 1. Re-seal every secret into target OS DPAPI / Keychain before mutating workspace files.
    for entry in &bundle.secrets {
        let plain = Zeroizing::new(
            STANDARD
                .decode(&entry.plaintext_b64)
                .map_err(|e| format!("解码密钥项 {} 失败: {e}", entry.secret_ref.logical_key_id))?,
        );
        store.put_active(&entry.secret_ref, plain.as_slice())?;
    }

    // 2. Unpack workspace tar into a staging directory adjacent to ws, then swap files cleanly.
    std::fs::create_dir_all(ws).map_err(|e| format!("create workspace dir failed: {e}"))?;
    let stage = ws.join(BACKUPS_DIR).join(format!(".restore-stage-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&stage).map_err(|e| format!("create restore stage dir failed: {e}"))?;

    let swap_res: Result<(), String> = (|| {
        let mut tar_arc = tar::Archive::new(Cursor::new(bundle.workspace_tar.as_slice()));
        for entry_res in tar_arc.entries().map_err(|e| format!("unpack restore tar failed: {e}"))? {
            let mut entry = entry_res.map_err(|e| format!("read restore tar entry failed: {e}"))?;
            let rel = entry
                .path()
                .map_err(|e| format!("read restore tar path failed: {e}"))?
                .to_path_buf();
            if rel.is_absolute() || rel.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                return Err("归档路径非法。".to_string());
            }
            let out_path = stage.join(&rel);
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create stage parent failed: {e}"))?;
            }
            let mut f = std::fs::File::create(&out_path).map_err(|e| format!("write stage file failed: {e}"))?;
            std::io::copy(&mut entry, &mut f).map_err(|e| format!("copy stage file failed: {e}"))?;
        }

        // Replace nodes directory cleanly.
        let live_nodes = ws.join("nodes");
        if live_nodes.exists() {
            std::fs::remove_dir_all(&live_nodes).map_err(|e| format!("clear existing nodes dir failed: {e}"))?;
        }
        let staged_nodes = stage.join("nodes");
        if staged_nodes.is_dir() {
            std::fs::rename(&staged_nodes, &live_nodes)
                .map_err(|e| format!("activate restored nodes dir failed: {e}"))?;
        }

        for top_file in ["settings.json", "devices.json", "routing.json"] {
            let src = stage.join(top_file);
            let dst = ws.join(top_file);
            if src.is_file() {
                std::fs::rename(&src, &dst).map_err(|e| format!("activate restored {top_file} failed: {e}"))?;
            }
        }

        // Write restored SQLite DB atomically.
        let db_tmp = ws.join(format!("nodes-attempts.sqlite3.tmp-{}", Uuid::new_v4()));
        std::fs::write(&db_tmp, bundle.sqlite_bytes.as_slice())
            .map_err(|e| format!("write restored sqlite failed: {e}"))?;
        std::fs::rename(&db_tmp, &journal_path)
            .map_err(|e| format!("activate restored sqlite failed: {e}"))?;

        // Expire any stale pending plans from old machine (ADR-008: restored host must re-observe).
        if live_nodes.is_dir() {
            let journal = NodeJournal::new(&journal_path);
            let existing = journal.status(None).unwrap_or_default();
            for entry in std::fs::read_dir(&live_nodes).into_iter().flatten().filter_map(Result::ok) {
                if !entry.path().is_dir() {
                    continue;
                }
                let nid = entry.file_name().to_string_lossy().to_string();
                for f in std::fs::read_dir(entry.path()).into_iter().flatten().filter_map(Result::ok) {
                    let fname = f.file_name().to_string_lossy().to_string();
                    if let Some(rest) = fname.strip_prefix("plan-").and_then(|s| s.strip_suffix(".json")) {
                        if !existing.contains_key(rest) {
                            let _ = journal.cancel(rest, &nid);
                        }
                    }
                }
            }
        }
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&stage);
    swap_res?;

    // 3. Ensure local target device authority & advance monotonic generation (ADR-008).
    let mut target_auth = ensure_authority(ws, store)?;
    target_auth.workspace_id = bundle.manifest.workspace_id.clone();
    target_auth.generation = current_gen.max(bundle.manifest.generation) + 1;
    save_authority(ws, &target_auth)?;

    Ok(json!({
        "ok": true,
        "restored_backup_id": bundle.manifest.backup_id,
        "restored_generation": bundle.manifest.generation,
        "new_generation": target_auth.generation,
        "nodes_count": bundle.manifest.counts.nodes,
        "devices_count": bundle.manifest.counts.devices,
        "secrets_restored": bundle.secrets.len(),
    }))
}

pub fn export_recovery_kit(ws: &Path, store: &LocalSecretStore) -> Result<Value, String> {
    let auth = ensure_authority(ws, store)?;
    let age_key_bytes = store.get(&auth.age_identity_ref)?;
    let age_secret = Zeroizing::new(
        std::str::from_utf8(&age_key_bytes)
            .map_err(|_| "age 恢复私钥编码异常。".to_string())?
            .trim()
            .to_string(),
    );
    let kit = json!({
        "schema": 1,
        "kind": "kestrel-crossing-recovery-kit",
        "workspace_id": auth.workspace_id,
        "generation": auth.generation,
        "exported_at": unix_now(),
        "age_recipient": auth.age_recipient,
        "age_secret_key": age_secret.as_str(),
        "trusted_signing_public_key_hex": auth.signing_public_key_hex,
        "warning": "此文件包含离线解密归档所需的 age 私钥，请与归档文件分开离线保存（如加密 U 盘或密码管理器），切勿上传至公开仓库。",
    });
    Ok(kit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{create_node_in_workspace, CreateNodePayload};

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pvm-backup-test-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[cfg(windows)]
    #[test]
    fn test_backup_create_verify_tamper_dry_run_and_cross_device_restore() {
        let ws_src = temp_dir("src-ws");
        let sec_src = temp_dir("src-sec");
        let store_src = LocalSecretStore::new(&sec_src);

        let payload = CreateNodePayload {
            name: "jp-test-01".to_string(),
            protocol: "vless-reality".to_string(),
            ip: "198.51.100.77".to_string(),
            port: Some(443),
            sni: Some("www.apple.com".to_string()),
            provider: Some("vultr".to_string()),
            region: Some("日本".to_string()),
            group: Some("日常".to_string()),
            ..Default::default()
        };
        let spec = create_node_in_workspace(&ws_src, &store_src, &payload).expect("create node");
        let orig_ref: SecretRef = serde_json::from_value(spec["client_key_ref"].clone()).unwrap();
        let orig_uuid = store_src.get(&orig_ref).expect("read original uuid");

        // 1. Create X25519 encrypted & Ed25519 signed backup
        let entry = create_backup(&ws_src, &store_src, None).expect("create x25519 backup");
        assert_eq!(entry.generation, 2);
        assert_eq!(entry.encryption_mode, "x25519");
        let archive_path = PathBuf::from(&entry.path);
        assert!(archive_path.is_file());

        // 2. Verify authentic archive passes
        let report = verify_backup_in_workspace(&ws_src, &entry.id, None).expect("verify authentic archive");
        assert_eq!(report["ok"].as_bool(), Some(true));
        assert_eq!(report["generation"].as_u64(), Some(2));

        // 3. Tamper archive bytes -> Ed25519 / SHA-256 verification MUST reject
        let tampered_path = ws_src.join("tampered.tar.age");
        let mut raw = std::fs::read(&archive_path).expect("read archive");
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        std::fs::write(&tampered_path, &raw).expect("write tampered archive");
        assert!(verify_backup_file(&tampered_path, Some(&entry.signing_public_key_hex)).is_err());

        // 4. Dry-run restore succeeds without touching workspace
        let dry = dry_run_restore(&ws_src, &store_src, &entry.id, None, None).expect("dry run restore");
        assert_eq!(dry["nodes_count"].as_u64(), Some(1));
        assert_eq!(dry["secrets_count"].as_u64(), Some(1));

        // 5. Cross-device restore into brand-new target workspace & secret store using exported recovery kit
        let kit = export_recovery_kit(&ws_src, &store_src).expect("export recovery kit");
        let age_sk = kit["age_secret_key"].as_str().expect("age sk");
        let trusted_pk = kit["trusted_signing_public_key_hex"].as_str().expect("trusted pk");

        let ws_dst = temp_dir("dst-ws");
        let sec_dst = temp_dir("dst-sec");
        let store_dst = LocalSecretStore::new(&sec_dst);

        let restored = apply_restore(
            &ws_dst,
            &store_dst,
            &entry.path,
            Some(age_sk),
            Some(trusted_pk),
            false,
        )
        .expect("cross-device restore");
        assert_eq!(restored["nodes_count"].as_u64(), Some(1));
        assert_eq!(restored["new_generation"].as_u64(), Some(3));
        assert_eq!(store_dst.get(&orig_ref).expect("restored uuid").as_slice(), orig_uuid.as_slice());

        // 6. Passphrase mode round-trip
        let pw_entry = create_backup(&ws_src, &store_src, Some("Correct-Horse-Battery-99!")).expect("passphrase backup");
        assert_eq!(pw_entry.encryption_mode, "passphrase");
        assert!(dry_run_restore(&ws_src, &store_src, &pw_entry.id, Some("wrong-pw"), None).is_err());
        let pw_dry = dry_run_restore(&ws_src, &store_src, &pw_entry.id, Some("Correct-Horse-Battery-99!"), None)
            .expect("passphrase dry run");
        assert_eq!(pw_dry["generation"].as_u64(), Some(3));

        // 7. Pending journal gate blocks backup creation
        let journal = NodeJournal::new(ws_src.join("nodes-attempts.sqlite3"));
        let d = "c".repeat(64);
        journal.record_approval(&d, "jp-test-01", &json!({"ok": true})).unwrap();
        journal.begin(&d, "jp-test-01").unwrap();
        assert!(create_backup(&ws_src, &store_src, None).is_err());

        let _ = std::fs::remove_dir_all(&ws_src);
        let _ = std::fs::remove_dir_all(&sec_src);
        let _ = std::fs::remove_dir_all(&ws_dst);
        let _ = std::fs::remove_dir_all(&sec_dst);
    }
}
