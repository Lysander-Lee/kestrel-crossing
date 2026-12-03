use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_GITHUB_REPO: &str = "Lysander-Lee/kestrel-crossing";

pub fn validate_repo(repo: &str) -> Result<String, String> {
    let trimmed = repo.trim().trim_matches('/');
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err("GitHub 仓库格式应为 owner/repo。".to_string());
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err("GitHub 仓库格式无效，仅允许字母、数字、-、_、.。".to_string());
    }
    Ok(format!("{owner}/{name}"))
}

fn parse_version_tuple(raw: &str) -> Vec<u64> {
    let clean = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    clean
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

pub fn is_newer(remote: &str, local: &str) -> bool {
    let r = parse_version_tuple(remote);
    let l = parse_version_tuple(local);
    let max_len = r.len().max(l.len());
    for i in 0..max_len {
        let rv = *r.get(i).unwrap_or(&0);
        let lv = *l.get(i).unwrap_or(&0);
        if rv != lv {
            return rv > lv;
        }
    }
    false
}

fn select_platform_asset<'a>(assets: &'a [Value], target_os: &str) -> (Option<&'a Value>, Option<String>) {
    let preferred_exts: &[&str] = if target_os == "windows" {
        &[".exe", ".msi"]
    } else if target_os == "macos" {
        &[".dmg", ".app.tar.gz"]
    } else {
        &[".appimage", ".deb"]
    };

    let mut chosen: Option<&Value> = None;
    for ext in preferred_exts {
        if let Some(asset) = assets.iter().find(|a| {
            let name = a
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            name.ends_with(ext) && !name.ends_with(".sha256")
        }) {
            chosen = Some(asset);
            break;
        }
    }

    let sha_url = chosen.and_then(|asset| {
        let target_name = format!(
            "{}.sha256",
            asset.get("name").and_then(|v| v.as_str()).unwrap_or("")
        );
        assets
            .iter()
            .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(target_name.as_str()))
            .and_then(|a| a.get("browser_download_url").and_then(|v| v.as_str()))
            .map(ToOwned::to_owned)
    });

    (chosen, sha_url)
}

pub async fn check_for_updates(repo_raw: &str) -> Result<Value, String> {
    let repo = validate_repo(if repo_raw.trim().is_empty() {
        DEFAULT_GITHUB_REPO
    } else {
        repo_raw
    })?;
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(format!("KestrelCrossing/{APP_VERSION}"))
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败：{e}"))?;

    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("检查 GitHub Release 失败：{e}"))?;

    if resp.status().as_u16() == 404 {
        return Ok(json!({
            "ok": true,
            "status": "no_release",
            "current_version": APP_VERSION,
            "latest_version": APP_VERSION,
            "has_update": false,
            "repo": repo,
            "release_url": format!("https://github.com/{repo}/releases"),
            "notes": "",
        }));
    }

    if !resp.status().is_success() {
        return Err(format!("GitHub API 返回异常状态：{}", resp.status()));
    }

    let body_text = resp
        .text()
        .await
        .map_err(|e| format!("读取 Release 响应失败：{e}"))?;
    let rel: Value = serde_json::from_str(&body_text)
        .map_err(|e| format!("解析 Release 响应失败：{e}"))?;
    let tag_name = rel.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
    let latest_version = tag_name.trim_start_matches(['v', 'V']).to_string();
    let has_update = !latest_version.is_empty() && is_newer(&latest_version, APP_VERSION);
    let assets = rel
        .get("assets")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let target_os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let (chosen_asset, sha256_url) = select_platform_asset(assets, target_os);

    Ok(json!({
        "ok": true,
        "status": if has_update { "update_available" } else { "up_to_date" },
        "current_version": APP_VERSION,
        "latest_version": if latest_version.is_empty() { APP_VERSION.to_string() } else { latest_version },
        "tag_name": tag_name,
        "has_update": has_update,
        "release_name": rel.get("name").and_then(|v| v.as_str()).unwrap_or(tag_name),
        "release_url": rel.get("html_url").and_then(|v| v.as_str()).unwrap_or(&format!("https://github.com/{repo}/releases")),
        "published_at": rel.get("published_at").and_then(|v| v.as_str()).unwrap_or(""),
        "notes": rel.get("body").and_then(|v| v.as_str()).unwrap_or(""),
        "asset_name": chosen_asset.and_then(|a| a.get("name")).and_then(|v| v.as_str()).unwrap_or(""),
        "asset_url": chosen_asset.and_then(|a| a.get("browser_download_url")).and_then(|v| v.as_str()).unwrap_or(""),
        "asset_size": chosen_asset.and_then(|a| a.get("size")).and_then(|v| v.as_u64()).unwrap_or(0),
        "sha256_url": sha256_url.unwrap_or_default(),
        "repo": repo,
    }))
}

fn validate_github_download_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://github.com/")
        || trimmed.starts_with("https://objects.githubusercontent.com/")
        || trimmed.starts_with("https://release-assets.githubusercontent.com/")
    {
        return Ok(trimmed.to_string());
    }
    Err("更新下载地址仅允许来自 GitHub 官方域名。".to_string())
}

fn extract_sha256_hex(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let t = token.trim();
        if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(t.to_ascii_lowercase());
        }
    }
    None
}

pub async fn download_update_asset(
    asset_url: &str,
    sha256_url: Option<&str>,
    file_name: &str,
) -> Result<Value, String> {
    let clean_url = validate_github_download_url(asset_url)?;
    let safe_name: String = file_name
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if safe_name.is_empty() || safe_name.contains("..") {
        return Err("安装包文件名无效。".to_string());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(format!("KestrelCrossing/{APP_VERSION}"))
        .build()
        .map_err(|e| format!("初始化下载客户端失败：{e}"))?;

    let expected_sha = if let Some(s_url) = sha256_url.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_sha_url = validate_github_download_url(s_url)?;
        let resp = client
            .get(&valid_sha_url)
            .send()
            .await
            .map_err(|e| format!("获取 SHA-256 校验文件失败：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("SHA-256 校验文件返回状态：{}", resp.status()));
        }
        let body = resp
            .text()
            .await
            .map_err(|e| format!("读取 SHA-256 校验文件失败：{e}"))?;
        Some(
            extract_sha256_hex(&body)
                .ok_or_else(|| "SHA-256 校验文件格式无效。".to_string())?,
        )
    } else {
        None
    };

    let resp = client
        .get(&clean_url)
        .send()
        .await
        .map_err(|e| format!("下载安装包失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载安装包返回异常状态：{}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取安装包数据失败：{e}"))?;

    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if let Some(expected) = &expected_sha {
        if &actual_sha != expected {
            return Err(format!(
                "安装包 SHA-256 校验不匹配（期望 {expected}，实际 {actual_sha}）。"
            ));
        }
    }

    let out_dir: PathBuf = std::env::temp_dir().join("pvm-updates");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("创建更新目录失败：{e}"))?;
    let out_path = out_dir.join(&safe_name);
    std::fs::write(&out_path, &bytes).map_err(|e| format!("写入更新安装包失败：{e}"))?;

    Ok(json!({
        "ok": true,
        "file_path": out_path.to_string_lossy(),
        "size": bytes.len(),
        "sha256": actual_sha,
        "verified": expected_sha.is_some(),
    }))
}

pub fn open_external_url(raw_url: &str) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if !trimmed.starts_with("https://github.com/") {
        return Err("仅允许打开 GitHub 发布页面链接。".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        Command::new("cmd.exe")
            .args(["/C", "start", "", trimmed])
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|e| format!("打开浏览器失败：{e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("打开浏览器失败：{e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("打开浏览器失败：{e}"))?;
    }
    Ok(())
}

/// Opens a whitelisted VPN client deep-link URI directly via the OS shell
/// so WebView URL normalization does not rewrite `scheme://host?query` into `scheme://host/?query`.
pub fn open_client_protocol_uri(raw_uri: &str) -> Result<(), String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("客户端拉起链接格式无效。".to_string());
    }
    const ALLOWED_SCHEMES: &[&str] = &["clash://", "flclash://", "clashmi://", "sing-box://"];
    if !ALLOWED_SCHEMES.iter().any(|scheme| trimmed.starts_with(scheme)) {
        return Err("仅允许拉起受支持的客户端协议链接。".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
        let uri: Vec<u16> = trimmed.encode_utf16().chain(std::iter::once(0)).collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                uri.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc as isize) <= 32 {
            return Err(format!("系统未找到对应的客户端协议处理器（错误码：{}）。", rc as isize));
        }
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("拉起客户端失败：{e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("拉起客户端失败：{e}"))?;
    }
    Ok(())
}

pub fn open_downloaded_installer(raw_path: &str) -> Result<bool, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("安装包路径不能为空。".to_string());
    }
    let updates_dir = std::env::temp_dir().join("pvm-updates");
    let canon_dir = std::fs::canonicalize(&updates_dir)
        .map_err(|_| "更新下载目录不存在，请先下载安装包。".to_string())?;
    let canon_target = std::fs::canonicalize(PathBuf::from(trimmed))
        .map_err(|e| format!("找不到已下载的安装包：{e}"))?;

    if !canon_target.starts_with(&canon_dir) || !canon_target.is_file() {
        return Err("仅允许运行更新缓存目录中的安装包文件。".to_string());
    }

    let lower_name = canon_target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed_ext = [".exe", ".msi", ".dmg", ".appimage", ".deb"]
        .iter()
        .any(|ext| lower_name.ends_with(ext));
    if !allowed_ext {
        return Err("不支持的安装包文件格式。".to_string());
    }

    let target_str = canon_target.to_string_lossy().to_string();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let clean_path = target_str.strip_prefix(r"\\?\").unwrap_or(&target_str);
        if lower_name.ends_with(".exe") {
            Command::new(clean_path)
                .args(["/P", "/R", "/UPDATE"])
                .spawn()
                .map_err(|e| format!("启动安装程序失败：{e}"))?;
        } else {
            Command::new("cmd.exe")
                .args(["/C", "start", "", clean_path])
                .creation_flags(0x0800_0000)
                .spawn()
                .map_err(|e| format!("启动安装程序失败：{e}"))?;
        }
        Ok(true)
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&target_str)
            .spawn()
            .map_err(|e| format!("打开安装包失败：{e}"))?;
        Ok(false)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(&target_str)
            .spawn()
            .map_err(|e| format!("打开安装包失败：{e}"))?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_and_repo_validation_work() {
        assert!(is_newer("0.1.1", "0.1.0"));
        assert!(is_newer("v0.2.0", "0.1.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));

        assert_eq!(
            validate_repo("Lysander-Lee/kestrel-crossing").unwrap(),
            "Lysander-Lee/kestrel-crossing"
        );
        assert!(validate_repo("invalid-repo").is_err());
        assert!(validate_repo("owner/bad/repo").is_err());
    }

    #[test]
    fn platform_asset_selection_picks_installer_and_sha256() {
        let assets = vec![
            json!({ "name": "Kestrel-Crossing_0.2.0_x64-setup.exe", "browser_download_url": "https://github.com/a/b/exe" }),
            json!({ "name": "Kestrel-Crossing_0.2.0_x64-setup.exe.sha256", "browser_download_url": "https://github.com/a/b/exe.sha256" }),
            json!({ "name": "Kestrel-Crossing_0.2.0_aarch64.dmg", "browser_download_url": "https://github.com/a/b/dmg" }),
        ];
        let (win_asset, win_sha) = select_platform_asset(&assets, "windows");
        assert_eq!(
            win_asset.unwrap()["name"].as_str(),
            Some("Kestrel-Crossing_0.2.0_x64-setup.exe")
        );
        assert_eq!(
            win_sha.as_deref(),
            Some("https://github.com/a/b/exe.sha256")
        );

        let (mac_asset, mac_sha) = select_platform_asset(&assets, "macos");
        assert_eq!(
            mac_asset.unwrap()["name"].as_str(),
            Some("Kestrel-Crossing_0.2.0_aarch64.dmg")
        );
        assert_eq!(mac_sha, None);
    }

    #[test]
    fn open_downloaded_installer_rejects_outside_dir_and_bad_ext() {
        let updates_dir = std::env::temp_dir().join("pvm-updates");
        std::fs::create_dir_all(&updates_dir).expect("create updates dir");
        let bad_ext_file = updates_dir.join("test-not-installer.txt");
        std::fs::write(&bad_ext_file, b"hello").expect("write txt");
        assert!(open_downloaded_installer(&bad_ext_file.to_string_lossy()).is_err());
        let _ = std::fs::remove_file(&bad_ext_file);

        let outside = std::env::temp_dir().join("pvm-outside-installer.exe");
        std::fs::write(&outside, b"mz").expect("write outside exe");
        assert!(open_downloaded_installer(&outside.to_string_lossy()).is_err());
        let _ = std::fs::remove_file(&outside);

        assert!(open_downloaded_installer("").is_err());
    }

    #[test]
    fn open_client_protocol_uri_rejects_disallowed_schemes() {
        assert!(open_client_protocol_uri("").is_err());
        assert!(open_client_protocol_uri("   ").is_err());
        assert!(open_client_protocol_uri("https://example.com").is_err());
        assert!(open_client_protocol_uri("file:///C:/Windows/notepad.exe").is_err());
        assert!(open_client_protocol_uri("clash://install-config?url=http://127.0.0.1\n&name=bad").is_err());
        assert!(open_client_protocol_uri("clash://install-config?url=http://127.0.0.1\r&name=bad").is_err());
    }
}
