use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

static CACHED_MIHOMO_VERSION: OnceLock<Mutex<Option<(PathBuf, Option<SystemTime>, Option<String>)>>> =
    OnceLock::new();

const MIHOMO_RELEASE_API: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const COUNTRY_MMDB_URL: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb";
const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CoreSource {
    Managed,
    Bundled,
    EnvOverride,
    SystemInstalled,
}

impl CoreSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Bundled => "bundled",
            Self::EnvOverride => "env-override",
            Self::SystemInstalled => "system-installed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedCore {
    pub path: PathBuf,
    pub source: CoreSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreInfo {
    pub available: bool,
    pub path: Option<String>,
    pub source: Option<String>,
    pub version: Option<String>,
    pub mmdb_path: Option<String>,
    pub wintun_path: Option<String>,
    pub is_elevated: bool,
    pub managed_dir: String,
}

/// Returns an OS-local runtime cache directory strictly outside `~/.pvm-workspace`
/// so ephemeral proxy configs and large sidecar binaries are never archived into workspace backups.
pub fn app_runtime_root() -> PathBuf {
    if let Ok(custom) = std::env::var("PVM_RUNTIME_DIR") {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("kestrel-crossing");
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Caches")
                    .join("dev.kestrelcrossing.desktop");
            }
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".cache").join("kestrel-crossing");
        }
    }
    std::env::temp_dir().join("kestrel-crossing")
}

pub fn managed_bin_dir() -> PathBuf {
    app_runtime_root().join("bin")
}

pub fn managed_mihomo_path() -> PathBuf {
    let name = if cfg!(windows) { "mihomo.exe" } else { "mihomo" };
    managed_bin_dir().join(name)
}

pub fn managed_mmdb_path() -> PathBuf {
    managed_bin_dir().join("Country.mmdb")
}

pub fn managed_wintun_path() -> PathBuf {
    managed_bin_dir().join("wintun.dll")
}

pub fn pending_auto_tun_flag_path() -> PathBuf {
    app_runtime_root().join("pending-auto-tun.flag")
}

/// Checks whether the current Kestrel Crossing process holds Administrator (Windows)
/// or root (macOS/Linux) privileges required to create a TUN virtual network adapter.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(unix)]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

pub fn resolve_wintun_dll() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let managed = managed_wintun_path();
    if managed.is_file() {
        return Some(managed);
    }
    for dir in bundled_resource_dirs() {
        let cand = dir.join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(core) = resolve_mihomo_executable() {
        if let Some(parent) = core.path.parent() {
            let cand = parent.join("wintun.dll");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for base in [
        PathBuf::from(r"C:\Program Files\Clash Verge"),
        PathBuf::from(r"C:\Program Files\Clash Verge\resources"),
    ] {
        let cand = base.join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let cand = PathBuf::from(local_app)
            .join("Programs")
            .join("Clash Verge")
            .join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Downloads and SHA-256 verifies official wintun-0.14.1.zip on Windows into managed_bin_dir/wintun.dll.
pub async fn ensure_wintun_dll() -> Result<Option<PathBuf>, String> {
    if !cfg!(windows) {
        return Ok(None);
    }
    if let Some(existing) = resolve_wintun_dll() {
        return Ok(Some(existing));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent("Kestrel-Crossing-Desktop")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;
    let zip_bytes = client
        .get(WINTUN_ZIP_URL)
        .send()
        .await
        .map_err(|e| format!("下载官方 WinTun 驱动失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 WinTun 返回错误状态: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 WinTun 驱动流失败: {e}"))?;
    let actual_sha = sha256_hex(&zip_bytes);
    if actual_sha != WINTUN_ZIP_SHA256 {
        return Err(format!(
            "wintun-0.14.1.zip SHA-256 校验失败：期望 {WINTUN_ZIP_SHA256}，实际 {actual_sha}"
        ));
    }

    let wt_arch = if std::env::consts::ARCH == "aarch64" {
        "arm64"
    } else {
        "amd64"
    };
    let target_entry = format!("wintun/bin/{wt_arch}/wintun.dll");
    let mut archive = zip::ZipArchive::new(Cursor::new(&zip_bytes))
        .map_err(|e| format!("解析 WinTun ZIP 失败: {e}"))?;
    let mut dll_bytes = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("读取 WinTun ZIP 条目失败: {e}"))?;
        if entry.name().eq_ignore_ascii_case(&target_entry) {
            entry
                .read_to_end(&mut dll_bytes)
                .map_err(|e| format!("解压 wintun.dll 失败: {e}"))?;
            break;
        }
    }
    if dll_bytes.is_empty() {
        return Err(format!("WinTun 归档中未找到 {target_entry}。"));
    }

    let bin_dir = managed_bin_dir();
    std::fs::create_dir_all(&bin_dir).map_err(|e| format!("创建内核目录失败: {e}"))?;
    let out = managed_wintun_path();
    let tmp = bin_dir.join(format!(".wintun-{}.tmp", uuid::Uuid::new_v4().simple()));
    std::fs::write(&tmp, &dll_bytes).map_err(|e| format!("写入 wintun.dll 临时文件失败: {e}"))?;
    if out.exists() {
        let _ = std::fs::remove_file(&out);
    }
    std::fs::rename(&tmp, &out).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("安装 wintun.dll 失败: {e}")
    })?;
    Ok(Some(out))
}

/// Relaunches the current Kestrel Crossing executable with elevated Administrator / root privileges.
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let flag = pending_auto_tun_flag_path();
    if let Some(parent) = flag.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&flag, b"1");

    #[cfg(windows)]
    {
        use std::ptr::null;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = format!("{}\0", exe.display()).encode_utf16().collect();
        let cwd: Vec<u16> = exe
            .parent()
            .map(|p| format!("{}\0", p.display()).encode_utf16().collect())
            .unwrap_or_else(|| vec![0]);
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                null(),
                cwd.as_ptr(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if rc <= 32 {
            let _ = std::fs::remove_file(&flag);
            return Err("用户取消了管理员授权，或系统拒绝提权启动。".to_string());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let escaped = exe.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"\\\"{escaped}\\\" >/dev/null 2>&1 &\" with administrator privileges");
        let status = Command::new("osascript")
            .args(["-e", &script])
            .status()
            .map_err(|e| format!("拉起 macOS 管理员授权失败: {e}"))?;
        if !status.success() {
            let _ = std::fs::remove_file(&flag);
            return Err("用户取消了管理员授权。".to_string());
        }
        Ok(())
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = std::fs::remove_file(&flag);
        Err("当前平台请直接使用 sudo 启动以启用 TUN 模式。".to_string())
    }
}

fn bundled_resource_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs.push(exe_dir.join("resources"));
            dirs.push(exe_dir.to_path_buf());
            // macOS .app/Contents/MacOS/<exe> -> .app/Contents/Resources/resources
            if let Some(contents) = exe_dir.parent() {
                dirs.push(contents.join("Resources").join("resources"));
                dirs.push(contents.join("Resources"));
            }
        }
    }
    // Dev checkout fallback (desktop/src-tauri/resources)
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("resources"));
        dirs.push(cwd.join("src-tauri").join("resources"));
        dirs.push(cwd.join("desktop").join("src-tauri").join("resources"));
    }
    dirs
}

fn system_mihomo_candidates() -> Vec<PathBuf> {
    if cfg!(windows) {
        let mut list = vec![PathBuf::from(r"C:\Program Files\Clash Verge\verge-mihomo.exe")];
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            list.push(
                PathBuf::from(local_app)
                    .join("Programs")
                    .join("Clash Verge")
                    .join("verge-mihomo.exe"),
            );
        }
        list
    } else if cfg!(target_os = "macos") {
        let mut list = vec![
            PathBuf::from("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"),
            PathBuf::from("/Applications/Clash Verge.app/Contents/MacOS/mihomo"),
            PathBuf::from("/Applications/FlClash.app/Contents/MacOS/FlClashCore"),
            PathBuf::from("/opt/homebrew/bin/mihomo"),
            PathBuf::from("/usr/local/bin/mihomo"),
        ];
        if let Ok(home) = std::env::var("HOME") {
            let home_dir = PathBuf::from(home);
            list.push(home_dir.join("Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"));
            list.push(home_dir.join("Applications/Clash Verge.app/Contents/MacOS/mihomo"));
        }
        list
    } else {
        vec![PathBuf::from("/usr/local/bin/mihomo"), PathBuf::from("/usr/bin/mihomo")]
    }
}

/// Resolves the Mihomo binary following Strategy A priority:
/// 1. User-updated managed core (`<app_runtime_root>/bin/mihomo`)
/// 2. App-bundled sidecar (`resources/mihomo`)
/// 3. Explicit env override (`PVM_MIHOMO_BIN`)
/// 4. Existing system installation (dev / fallback)
pub fn resolve_mihomo_executable() -> Result<ResolvedCore, String> {
    let managed = managed_mihomo_path();
    if managed.is_file() {
        return Ok(ResolvedCore {
            path: managed,
            source: CoreSource::Managed,
        });
    }

    let bin_names: &[&str] = if cfg!(windows) {
        &["mihomo.exe", "verge-mihomo.exe"]
    } else {
        &["mihomo", "verge-mihomo"]
    };
    for dir in bundled_resource_dirs() {
        for name in bin_names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Ok(ResolvedCore {
                    path: cand,
                    source: CoreSource::Bundled,
                });
            }
        }
    }

    if let Ok(env_path) = std::env::var("PVM_MIHOMO_BIN") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Ok(ResolvedCore {
                    path: p,
                    source: CoreSource::EnvOverride,
                });
            }
        }
    }

    for cand in system_mihomo_candidates() {
        if cand.is_file() {
            return Ok(ResolvedCore {
                path: cand,
                source: CoreSource::SystemInstalled,
            });
        }
    }

    Err("未找到 Mihomo 内核二进制（请点击「安装 Mihomo 内核」或使用内置打包版安装包）。".to_string())
}

pub fn resolve_country_mmdb() -> Option<PathBuf> {
    let managed = managed_mmdb_path();
    if managed.is_file() {
        return Some(managed);
    }
    for dir in bundled_resource_dirs() {
        for name in ["Country.mmdb", "country.mmdb"] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if cfg!(windows) {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let p = PathBuf::from(appdata)
                .join("io.github.clash-verge-rev.clash-verge-rev")
                .join("Country.mmdb");
            if p.is_file() {
                return Some(p);
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Ok(home) = std::env::var("HOME") {
            for rel in [
                "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/Country.mmdb",
                ".config/mihomo/Country.mmdb",
                ".config/clash/Country.mmdb",
            ] {
                let p = PathBuf::from(&home).join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub fn read_mihomo_version(exe: &Path) -> Option<String> {
    let mtime = std::fs::metadata(exe).ok().and_then(|m| m.modified().ok());
    let cache = CACHED_MIHOMO_VERSION.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((cached_path, cached_mtime, cached_ver)) = guard.as_ref() {
            if cached_path == exe && *cached_mtime == mtime && cached_ver.is_some() {
                return cached_ver.clone();
            }
        }
    }

    let mut cmd = Command::new(exe);
    cmd.arg("-v");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let parsed = parse_mihomo_version_line(&text);
    if parsed.is_some() {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((exe.to_path_buf(), mtime, parsed.clone()));
        }
    }
    parsed
}

pub fn parse_mihomo_version_line(raw: &str) -> Option<String> {
    let first = raw.lines().next()?.trim();
    if first.is_empty() {
        return None;
    }
    for tok in first.split_whitespace() {
        if tok.starts_with('v') && tok.len() >= 2 && tok.as_bytes()[1].is_ascii_digit() {
            return Some(tok.to_string());
        }
    }
    Some(first.chars().take(48).collect())
}

pub fn inspect_core() -> CoreInfo {
    let mmdb_path = resolve_country_mmdb().map(|p| p.display().to_string());
    let wintun_path = resolve_wintun_dll().map(|p| p.display().to_string());
    let elevated = is_elevated();
    let managed_dir = managed_bin_dir().display().to_string();
    match resolve_mihomo_executable() {
        Ok(core) => {
            let version = read_mihomo_version(&core.path);
            CoreInfo {
                available: true,
                path: Some(core.path.display().to_string()),
                source: Some(core.source.as_str().to_string()),
                version,
                mmdb_path,
                wintun_path,
                is_elevated: elevated,
                managed_dir,
            }
        }
        Err(_) => CoreInfo {
            available: false,
            path: None,
            source: None,
            version: None,
            mmdb_path,
            wintun_path,
            is_elevated: elevated,
            managed_dir,
        },
    }
}

#[derive(Debug, Clone)]
pub struct SelectedReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub sha256_hint: Option<String>,
    pub sha256sums_url: Option<String>,
}

pub fn select_mihomo_release_asset(
    assets: &[Value],
    os: &str,
    arch: &str,
) -> Result<SelectedReleaseAsset, String> {
    let (prefixes, ext): (Vec<&str>, &str) = match (os, arch) {
        ("windows", "x86_64") => (
            vec![
                "mihomo-windows-amd64-compatible-v",
                "mihomo-windows-amd64-v",
            ],
            ".zip",
        ),
        ("windows", "aarch64") => (vec!["mihomo-windows-arm64-v"], ".zip"),
        ("macos", "aarch64") => (vec!["mihomo-darwin-arm64-v"], ".gz"),
        ("macos", "x86_64") => (
            vec![
                "mihomo-darwin-amd64-compatible-v",
                "mihomo-darwin-amd64-v",
            ],
            ".gz",
        ),
        ("linux", "x86_64") => (
            vec![
                "mihomo-linux-amd64-compatible-v",
                "mihomo-linux-amd64-v",
            ],
            ".gz",
        ),
        ("linux", "aarch64") => (vec!["mihomo-linux-arm64-v"], ".gz"),
        _ => return Err(format!("当前平台 {os}/{arch} 暂不支持自动下载 Mihomo 内核。")),
    };

    let sha256sums_url = assets.iter().find_map(|a| {
        let name = a.get("name")?.as_str()?;
        let lower = name.to_ascii_lowercase();
        if lower.contains("sha256") && lower.ends_with(".txt") || lower == "sha256sums" {
            a.get("browser_download_url")?.as_str().map(ToOwned::to_owned)
        } else {
            None
        }
    });

    for prefix in prefixes {
        for asset in assets {
            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if !name.starts_with(prefix) || !name.ends_with(ext) {
                continue;
            }
            // Avoid go120 / v1 / v2 / v3 specialized builds when generic compatible exists
            if name.contains("go12") || name.contains("alpha") {
                continue;
            }
            if let Some(url) = asset.get("browser_download_url").and_then(|v| v.as_str()) {
                let sha256_hint = asset
                    .get("digest")
                    .and_then(|v| v.as_str())
                    .and_then(|d| d.strip_prefix("sha256:"))
                    .map(|s| s.trim().to_ascii_lowercase());
                return Ok(SelectedReleaseAsset {
                    name: name.to_string(),
                    download_url: url.to_string(),
                    sha256_hint,
                    sha256sums_url,
                });
            }
        }
    }

    Err(format!("未在官方 Release 资产中找到适配 {os}/{arch} 的 Mihomo 安装包。"))
}

pub fn lookup_sha256_in_sums(sums_text: &str, asset_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if file == asset_name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn extract_mihomo_binary(archive_name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if archive_name.ends_with(".zip") {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| format!("解压 Mihomo ZIP 失败: {e}"))?;
        for i in 0..archive.len() {
            let mut file = archive
                .by_index(i)
                .map_err(|e| format!("读取 ZIP 条目失败: {e}"))?;
            let entry_name = file.name().to_string();
            if entry_name.contains("..") || file.is_dir() {
                continue;
            }
            let lower = entry_name.to_ascii_lowercase();
            if lower.ends_with(".exe") && lower.contains("mihomo") {
                let mut out = Vec::with_capacity(file.size() as usize);
                file.read_to_end(&mut out)
                    .map_err(|e| format!("解压 Mihomo 可执行文件失败: {e}"))?;
                return Ok(out);
            }
        }
        Err("ZIP 压缩包中未找到 mihomo*.exe 可执行文件。".to_string())
    } else if archive_name.ends_with(".gz") {
        let mut decoder = GzDecoder::new(Cursor::new(bytes));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| format!("解压 Mihomo .gz 失败: {e}"))?;
        if out.is_empty() {
            return Err("解压后的 Mihomo 二进制为空。".to_string());
        }
        Ok(out)
    } else {
        Err(format!("不支持的归档格式：{archive_name}"))
    }
}

/// Downloads the latest official MetaCubeX/mihomo binary + Country.mmdb into `<app_runtime_root>/bin/`,
/// verifying SHA-256 digest before installing.
pub async fn install_or_update_mihomo_core() -> Result<CoreInfo, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .user_agent("Kestrel-Crossing-Desktop")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

    let release: Value = client
        .get(MIHOMO_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("拉取 Mihomo 官方 Release 信息失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub Release API 返回错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 Release JSON 失败: {e}"))?;

    let assets = release
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Release 缺少 assets 列表。".to_string())?;
    let selected = select_mihomo_release_asset(assets, std::env::consts::OS, std::env::consts::ARCH)?;

    let mut expected_sha = selected.sha256_hint.clone();
    if expected_sha.is_none() {
        if let Some(sums_url) = &selected.sha256sums_url {
            if let Ok(resp) = client.get(sums_url).send().await {
                if let Ok(text) = resp.text().await {
                    expected_sha = lookup_sha256_in_sums(&text, &selected.name);
                }
            }
        }
    }

    let archive_bytes = client
        .get(&selected.download_url)
        .send()
        .await
        .map_err(|e| format!("下载 Mihomo 内核失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 Mihomo 返回异常状态: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 Mihomo 下载流失败: {e}"))?;

    let actual_sha = sha256_hex(&archive_bytes);
    if let Some(expected) = &expected_sha {
        if actual_sha != *expected {
            return Err(format!(
                "Mihomo 内核 SHA-256 校验失败：期望 {expected}，实际 {actual_sha}，已中止安装。"
            ));
        }
    }

    let binary_bytes = extract_mihomo_binary(&selected.name, &archive_bytes)?;
    let bin_dir = managed_bin_dir();
    std::fs::create_dir_all(&bin_dir).map_err(|e| format!("创建内核目录失败: {e}"))?;

    let target = managed_mihomo_path();
    let tmp = bin_dir.join(format!(
        ".mihomo-install-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp, &binary_bytes).map_err(|e| format!("写入内核临时文件失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("设置内核可执行权限失败: {e}"))?;
    }
    if target.exists() {
        let _ = std::fs::remove_file(&target);
    }
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("替换受管内核文件失败: {e}")
    })?;

    if read_mihomo_version(&target).is_none() {
        let _ = std::fs::remove_file(&target);
        return Err("新安装的 Mihomo 内核自检 (`-v`) 失败，已回滚删除。".to_string());
    }

    // Best-effort fetch Country.mmdb if no mmdb exists locally
    if resolve_country_mmdb().is_none() {
        if let Ok(resp) = client.get(COUNTRY_MMDB_URL).send().await {
            if let Ok(ok_resp) = resp.error_for_status() {
                if let Ok(mmdb_bytes) = ok_resp.bytes().await {
                    if mmdb_bytes.len() > 100_000 {
                        let mmdb_tmp = bin_dir.join(".country.mmdb.tmp");
                        if std::fs::write(&mmdb_tmp, &mmdb_bytes).is_ok() {
                            let _ = std::fs::rename(&mmdb_tmp, managed_mmdb_path());
                        }
                    }
                }
            }
        }
    }

    let _ = ensure_wintun_dll().await;

    Ok(inspect_core())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_select_mihomo_asset_and_sha256_lookup() {
        let assets = vec![
            json!({
                "name": "mihomo-windows-amd64-v1.19.10.zip",
                "browser_download_url": "https://example.invalid/v3.zip"
            }),
            json!({
                "name": "mihomo-windows-amd64-compatible-v1.19.10.zip",
                "browser_download_url": "https://example.invalid/compat.zip",
                "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
            json!({
                "name": "mihomo-darwin-arm64-v1.19.10.gz",
                "browser_download_url": "https://example.invalid/darwin-arm64.gz"
            }),
            json!({
                "name": "sha256sums.txt",
                "browser_download_url": "https://example.invalid/sha256sums.txt"
            }),
        ];

        let win = select_mihomo_release_asset(&assets, "windows", "x86_64").expect("select win");
        assert_eq!(win.name, "mihomo-windows-amd64-compatible-v1.19.10.zip");
        assert_eq!(
            win.sha256_hint.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );

        let mac = select_mihomo_release_asset(&assets, "macos", "aarch64").expect("select mac");
        assert_eq!(mac.name, "mihomo-darwin-arm64-v1.19.10.gz");
        assert!(mac.sha256sums_url.is_some());

        let sums = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  mihomo-darwin-arm64-v1.19.10.gz\n";
        assert_eq!(
            lookup_sha256_in_sums(sums, &mac.name).as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn test_parse_mihomo_version_line() {
        assert_eq!(
            parse_mihomo_version_line("Mihomo Meta v1.19.10 windows amd64 with go1.24.0").as_deref(),
            Some("v1.19.10")
        );
    }
}
