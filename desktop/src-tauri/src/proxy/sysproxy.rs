use crate::proxy::core::app_runtime_root;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_WINDOWS_BYPASS: &[&str] = &[
    "localhost",
    "127.*",
    "10.*",
    "172.16.*",
    "172.17.*",
    "172.18.*",
    "172.19.*",
    "172.20.*",
    "172.21.*",
    "172.22.*",
    "172.23.*",
    "172.24.*",
    "172.25.*",
    "172.26.*",
    "172.27.*",
    "172.28.*",
    "172.29.*",
    "172.30.*",
    "172.31.*",
    "192.168.*",
    "*.local",
    "<local>",
];

pub const DEFAULT_MACOS_BYPASS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.local",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SysProxySnapshot {
    pub enabled: bool,
    pub server: String,
    pub bypass: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SysProxyGuardRecord {
    pub pid: u32,
    pub applied_server: String,
    pub previous: SysProxySnapshot,
    pub taken_at: u64,
}

pub fn guard_file_path() -> PathBuf {
    app_runtime_root().join("sysproxy-guard.json")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn build_bypass_list(
    base: &[&str],
    extra_bypass: &[String],
    vps_endpoints: &[String],
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in base
        .iter()
        .map(|s| s.to_string())
        .chain(extra_bypass.iter().cloned())
        .chain(vps_endpoints.iter().cloned())
    {
        let clean = item.trim().to_string();
        if clean.is_empty() {
            continue;
        }
        if seen.insert(clean.to_ascii_lowercase()) {
            out.push(clean);
        }
    }
    out
}

pub fn detect_foreign_proxy_warning(
    previous: &SysProxySnapshot,
    applied_server: &str,
) -> Option<String> {
    if !previous.enabled {
        return None;
    }
    let prev = previous.server.trim();
    if prev.is_empty() || prev.eq_ignore_ascii_case(applied_server) {
        return None;
    }
    Some(format!(
        "检测到原系统代理指向 {prev}，已接管为 {applied_server}，停止代理时将自动还原原设置。"
    ))
}

pub fn read_guard_file(path: &Path) -> Option<SysProxyGuardRecord> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn write_guard_file(path: &Path, record: &SysProxyGuardRecord) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建代理守卫目录失败: {e}"))?;
    }
    let payload = serde_json::to_vec_pretty(record)
        .map_err(|e| format!("序列化代理守卫记录失败: {e}"))?;
    std::fs::write(path, payload).map_err(|e| format!("写入代理守卫文件失败: {e}"))
}

#[cfg(windows)]
mod platform {
    use super::{build_bypass_list, SysProxySnapshot, DEFAULT_WINDOWS_BYPASS};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    };

    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_dword(hkey: HKEY, name: &str) -> u32 {
        let wname = to_wide(name);
        let mut val: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut reg_type: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut reg_type,
                (&mut val as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if rc == ERROR_SUCCESS && reg_type == REG_DWORD {
            val
        } else {
            0
        }
    }

    fn read_reg_sz(hkey: HKEY, name: &str) -> String {
        let wname = to_wide(name);
        let mut size: u32 = 0;
        let mut reg_type: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut reg_type,
                null_mut(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS || size == 0 || (reg_type != REG_SZ && reg_type != 2) {
            return String::new();
        }
        let mut buf: Vec<u16> = vec![0u16; (size as usize).div_ceil(2)];
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut size,
            )
        };
        if rc2 != ERROR_SUCCESS {
            return String::new();
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn write_reg_dword(hkey: HKEY, name: &str, val: u32) -> Result<(), String> {
        let wname = to_wide(name);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                wname.as_ptr(),
                0,
                REG_DWORD,
                (&val as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("写入 Windows 注册表 {name} 失败 (code={rc})"))
        }
    }

    fn write_reg_sz(hkey: HKEY, name: &str, val: &str) -> Result<(), String> {
        let wname = to_wide(name);
        let wval = to_wide(val);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                wname.as_ptr(),
                0,
                REG_SZ,
                wval.as_ptr().cast::<u8>(),
                (wval.len() * std::mem::size_of::<u16>()) as u32,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("写入 Windows 注册表 {name} 失败 (code={rc})"))
        }
    }

    fn notify_wininet_refresh() {
        unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
        }
    }

    pub fn read_current() -> Result<SysProxySnapshot, String> {
        let subkey = to_wide(SUBKEY);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey)
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("读取 Windows 系统代理注册表失败 (code={rc})"));
        }
        let snap = SysProxySnapshot {
            enabled: read_reg_dword(hkey, "ProxyEnable") != 0,
            server: read_reg_sz(hkey, "ProxyServer"),
            bypass: read_reg_sz(hkey, "ProxyOverride"),
        };
        unsafe {
            RegCloseKey(hkey);
        }
        Ok(snap)
    }

    pub fn write_snapshot(snap: &SysProxySnapshot) -> Result<(), String> {
        let subkey = to_wide(SUBKEY);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("打开 Windows 系统代理注册表失败 (code={rc})"));
        }
        let res = (|| -> Result<(), String> {
            write_reg_dword(hkey, "ProxyEnable", if snap.enabled { 1 } else { 0 })?;
            write_reg_sz(hkey, "ProxyServer", &snap.server)?;
            write_reg_sz(hkey, "ProxyOverride", &snap.bypass)?;
            Ok(())
        })();
        unsafe {
            RegCloseKey(hkey);
        }
        res?;
        notify_wininet_refresh();
        Ok(())
    }

    pub fn format_bypass(extra_bypass: &[String], vps_endpoints: &[String]) -> String {
        build_bypass_list(DEFAULT_WINDOWS_BYPASS, extra_bypass, vps_endpoints).join(";")
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{build_bypass_list, SysProxySnapshot, DEFAULT_MACOS_BYPASS};
    use std::process::Command;

    fn active_network_services() -> Vec<String> {
        let Ok(out) = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
        else {
            return vec!["Wi-Fi".to_string()];
        };
        if !out.status.success() {
            return vec!["Wi-Fi".to_string()];
        }
        let list: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('*'))
            .map(ToOwned::to_owned)
            .collect();
        if list.is_empty() {
            vec!["Wi-Fi".to_string()]
        } else {
            list
        }
    }

    pub fn read_current() -> Result<SysProxySnapshot, String> {
        let services = active_network_services();
        let svc = services.first().map(String::as_str).unwrap_or("Wi-Fi");
        let out = Command::new("networksetup")
            .args(["-getwebproxy", svc])
            .output()
            .map_err(|e| format!("读取 macOS 系统代理失败: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut enabled = false;
        let mut host = String::new();
        let mut port = String::new();
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("Enabled:") {
                enabled = v.trim().eq_ignore_ascii_case("yes");
            } else if let Some(v) = line.strip_prefix("Server:") {
                host = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Port:") {
                port = v.trim().to_string();
            }
        }
        let server = if !host.is_empty() && !port.is_empty() && port != "0" {
            format!("{host}:{port}")
        } else {
            String::new()
        };
        let bypass_out = Command::new("networksetup")
            .args(["-getproxybypassdomains", svc])
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("There aren't"))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        Ok(SysProxySnapshot {
            enabled,
            server,
            bypass: bypass_out,
        })
    }

    pub fn write_snapshot(snap: &SysProxySnapshot) -> Result<(), String> {
        let services = active_network_services();
        for svc in &services {
            if snap.enabled {
                if let Some((host, port)) = snap.server.rsplit_once(':') {
                    let _ = Command::new("networksetup")
                        .args(["-setwebproxy", svc, host, port])
                        .status();
                    let _ = Command::new("networksetup")
                        .args(["-setsecurewebproxy", svc, host, port])
                        .status();
                    let _ = Command::new("networksetup")
                        .args(["-setsocksfirewallproxy", svc, host, port])
                        .status();
                    let _ = Command::new("networksetup")
                        .args(["-setwebproxystate", svc, "on"])
                        .status();
                    let _ = Command::new("networksetup")
                        .args(["-setsecurewebproxystate", svc, "on"])
                        .status();
                    let _ = Command::new("networksetup")
                        .args(["-setsocksfirewallproxystate", svc, "on"])
                        .status();
                }
                let bypass_items: Vec<&str> = snap
                    .bypass
                    .split([',', ';'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !bypass_items.is_empty() {
                    let mut cmd = Command::new("networksetup");
                    cmd.arg("-setproxybypassdomains").arg(svc);
                    for item in bypass_items {
                        cmd.arg(item);
                    }
                    let _ = cmd.status();
                }
            } else {
                let _ = Command::new("networksetup")
                    .args(["-setwebproxystate", svc, "off"])
                    .status();
                let _ = Command::new("networksetup")
                    .args(["-setsecurewebproxystate", svc, "off"])
                    .status();
                let _ = Command::new("networksetup")
                    .args(["-setsocksfirewallproxystate", svc, "off"])
                    .status();
            }
        }
        Ok(())
    }

    pub fn format_bypass(extra_bypass: &[String], vps_endpoints: &[String]) -> String {
        build_bypass_list(DEFAULT_MACOS_BYPASS, extra_bypass, vps_endpoints).join(",")
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use super::{build_bypass_list, SysProxySnapshot, DEFAULT_MACOS_BYPASS};

    pub fn read_current() -> Result<SysProxySnapshot, String> {
        Ok(SysProxySnapshot::default())
    }

    pub fn write_snapshot(_snap: &SysProxySnapshot) -> Result<(), String> {
        Ok(())
    }

    pub fn format_bypass(extra_bypass: &[String], vps_endpoints: &[String]) -> String {
        build_bypass_list(DEFAULT_MACOS_BYPASS, extra_bypass, vps_endpoints).join(",")
    }
}

/// Applies OS system proxy pointing to `host:port`, persisting a crash-safe guard snapshot
/// of the previous OS proxy settings first. Returns an optional foreign-proxy warning.
pub fn apply_system_proxy(
    host: &str,
    port: u16,
    extra_bypass: &[String],
    vps_endpoints: &[String],
) -> Result<Option<String>, String> {
    let applied_server = format!("{host}:{port}");
    let guard_path = guard_file_path();

    // Preserve the original pre-Kestrel snapshot if a guard already exists for this process
    let previous = match read_guard_file(&guard_path) {
        Some(existing) if existing.pid == std::process::id() => existing.previous,
        _ => platform::read_current()?,
    };

    let warning = detect_foreign_proxy_warning(&previous, &applied_server);
    let record = SysProxyGuardRecord {
        pid: std::process::id(),
        applied_server: applied_server.clone(),
        previous,
        taken_at: unix_now(),
    };
    write_guard_file(&guard_path, &record)?;

    let target = SysProxySnapshot {
        enabled: true,
        server: applied_server,
        bypass: platform::format_bypass(extra_bypass, vps_endpoints),
    };
    platform::write_snapshot(&target)?;
    Ok(warning)
}

/// Restores OS system proxy to the pre-takeover snapshot recorded in `sysproxy-guard.json`
/// (only if the OS still points to our applied proxy, so manual overrides by the user are respected).
pub fn restore_system_proxy_if_guarded() -> Result<bool, String> {
    let guard_path = guard_file_path();
    let Some(record) = read_guard_file(&guard_path) else {
        return Ok(false);
    };
    let restored = match platform::read_current() {
        Ok(cur) if cur.enabled && cur.server.eq_ignore_ascii_case(&record.applied_server) => {
            platform::write_snapshot(&record.previous)?;
            true
        }
        Ok(_) => false,
        Err(_) => {
            // Best-effort restore if reading current state failed
            platform::write_snapshot(&record.previous)?;
            true
        }
    };
    let _ = std::fs::remove_file(&guard_path);
    Ok(restored)
}

/// Called once at application startup to self-heal if a previous instance crashed or was force-killed
/// while holding OS system proxy settings.
pub fn recover_stale_guard_on_startup() -> Option<String> {
    let guard_path = guard_file_path();
    let record = read_guard_file(&guard_path)?;
    if record.pid == std::process::id() {
        return None;
    }
    match restore_system_proxy_if_guarded() {
        Ok(true) => Some(format!(
            "检测到上次异常退出残留的系统代理（{}），已自动还原系统代理设置。",
            record.applied_server
        )),
        Ok(false) => {
            let _ = std::fs::remove_file(&guard_path);
            None
        }
        Err(e) => Some(format!("尝试恢复上次残留的系统代理失败：{e}")),
    }
}

pub fn read_os_proxy_snapshot() -> SysProxySnapshot {
    platform::read_current().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bypass_merge_dedups_and_includes_vps_endpoints() {
        let merged = build_bypass_list(
            DEFAULT_WINDOWS_BYPASS,
            &["corp.internal".to_string(), "LOCALHOST".to_string()],
            &["198.51.100.42".to_string(), "198.51.100.42".to_string()],
        );
        assert!(merged.contains(&"corp.internal".to_string()));
        assert!(merged.contains(&"198.51.100.42".to_string()));
        assert_eq!(
            merged
                .iter()
                .filter(|s| s.eq_ignore_ascii_case("localhost"))
                .count(),
            1
        );
        assert_eq!(
            merged.iter().filter(|s| *s == "198.51.100.42").count(),
            1
        );
    }

    #[test]
    fn test_foreign_proxy_warning_and_guard_roundtrip() {
        let prev = SysProxySnapshot {
            enabled: true,
            server: "127.0.0.1:7890".to_string(),
            bypass: "localhost".to_string(),
        };
        assert!(detect_foreign_proxy_warning(&prev, "127.0.0.1:7897").is_some());
        assert!(detect_foreign_proxy_warning(&prev, "127.0.0.1:7890").is_none());
        assert!(
            detect_foreign_proxy_warning(&SysProxySnapshot::default(), "127.0.0.1:7897").is_none()
        );

        let dir = std::env::temp_dir().join(format!("pvm-sysproxy-test-{}", uuid::Uuid::new_v4()));
        let guard_path = dir.join("sysproxy-guard.json");
        let rec = SysProxyGuardRecord {
            pid: 999999,
            applied_server: "127.0.0.1:7897".to_string(),
            previous: prev.clone(),
            taken_at: 1_760_000_000,
        };
        write_guard_file(&guard_path, &rec).expect("write guard");
        let loaded = read_guard_file(&guard_path).expect("read guard");
        assert_eq!(loaded, rec);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
