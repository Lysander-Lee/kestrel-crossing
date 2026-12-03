use crate::proxy::core::{
    app_runtime_root, ensure_wintun_dll, inspect_core, is_elevated, resolve_country_mmdb,
    resolve_mihomo_executable, resolve_wintun_dll, CoreInfo,
};
use crate::proxy::sysproxy::{
    apply_system_proxy, read_os_proxy_snapshot, restore_system_proxy_if_guarded,
};
use crate::routing::{render_clash_yaml_with_overrides, ClashRuntimeOverrides};
use crate::secrets::LocalSecretStore;
use crate::workspace::{atomic_write_json, read_json_optional};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_MIXED_PORT: u16 = 7897;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySettings {
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub system_proxy: bool,
    #[serde(default)]
    pub tun_enabled: bool,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub identity_device_id: Option<String>,
    #[serde(default)]
    pub selected_choices: BTreeMap<String, String>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
}

fn default_mixed_port() -> u16 {
    DEFAULT_MIXED_PORT
}
fn default_mode() -> String {
    "rule".to_string()
}
fn default_true() -> bool {
    true
}
fn default_tun_stack() -> String {
    "mixed".to_string()
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            mixed_port: DEFAULT_MIXED_PORT,
            allow_lan: false,
            mode: "rule".to_string(),
            system_proxy: true,
            tun_enabled: false,
            tun_stack: "mixed".to_string(),
            identity_device_id: None,
            selected_choices: BTreeMap::new(),
            bypass_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProxySettingsPatch {
    pub mixed_port: Option<u16>,
    pub allow_lan: Option<bool>,
    pub mode: Option<String>,
    pub system_proxy: Option<bool>,
    pub tun_enabled: Option<bool>,
    pub tun_stack: Option<String>,
    pub identity_device_id: Option<Value>,
    pub bypass_domains: Option<Vec<String>>,
}

#[cfg(windows)]
struct JobGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for JobGuard {}

#[cfg(windows)]
impl JobGuard {
    fn attach_child(child: &Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            let proc_handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
            if AssignProcessToJobObject(job, proc_handle) == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

struct RunningInstance {
    child: Child,
    #[cfg(windows)]
    _job: Option<JobGuard>,
    controller_addr: String,
    secret: String,
    mixed_port: u16,
    config_path: PathBuf,
    log_path: PathBuf,
    started_at: u64,
    system_proxy_active: bool,
    tun_active: bool,
    foreign_proxy_warning: Option<String>,
    core_version: Option<String>,
    last_upload_total: u64,
    last_download_total: u64,
    last_sample_at: Option<Instant>,
}

#[derive(Default)]
struct RuntimeState {
    instance: Option<RunningInstance>,
    last_error: Option<String>,
}

#[derive(Clone)]
pub struct ProxyRuntimeManager {
    inner: Arc<Mutex<RuntimeState>>,
}

impl Default for ProxyRuntimeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyRuntimeManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RuntimeState::default())),
        }
    }

    pub fn is_running(&self) -> bool {
        let Ok(mut guard) = self.inner.lock() else {
            return false;
        };
        if let Some(inst) = guard.instance.as_mut() {
            if let Ok(Some(_)) = inst.child.try_wait() {
                cleanup_dead_instance(&mut guard);
                return false;
            }
            return true;
        }
        false
    }

    pub fn settings_path(ws: &Path) -> PathBuf {
        ws.join("proxy-settings.json")
    }

    pub fn load_settings(ws: &Path) -> ProxySettings {
        read_json_optional(&Self::settings_path(ws))
            .and_then(|v| serde_json::from_value::<ProxySettings>(v).ok())
            .map(sanitize_settings)
            .unwrap_or_default()
    }

    pub fn save_settings(ws: &Path, settings: &ProxySettings) -> Result<(), String> {
        let clean = sanitize_settings(settings.clone());
        let val = serde_json::to_value(&clean)
            .map_err(|e| format!("序列化代理配置失败: {e}"))?;
        atomic_write_json(&Self::settings_path(ws), &val)
    }

    pub fn clear_service_group_choices(ws: &Path, group_names: &[String]) -> Result<(), String> {
        if group_names.is_empty() {
            return Ok(());
        }
        let mut settings = Self::load_settings(ws);
        let mut changed = false;
        for name in group_names {
            if name != "Personal VPN" && settings.selected_choices.remove(name).is_some() {
                changed = true;
            }
        }
        if changed {
            Self::save_settings(ws, &settings)?;
        }
        Ok(())
    }

    pub async fn start(&self, ws: &Path, store: &LocalSecretStore) -> Result<Value, String> {
        if self.is_running() {
            return self.status(ws).await;
        }

        let core = resolve_mihomo_executable()
            .map_err(|e| format!("CORE_MISSING: {e}"))?;
        let mut settings = Self::load_settings(ws);
        // If tun_enabled was saved from an earlier elevated run but we are currently unelevated,
        // gracefully fall back to non-TUN start unless explicitly toggled via takeover/TUN.
        let tun_active = if settings.tun_enabled {
            if !is_elevated() {
                settings.tun_enabled = false;
                let _ = Self::save_settings(ws, &settings);
                false
            } else {
                true
            }
        } else {
            false
        };
        validate_mixed_port_available(settings.mixed_port)?;

        let ctrl_port = pick_free_loopback_port()?;
        let controller_addr = format!("127.0.0.1:{ctrl_port}");
        let secret = generate_random_hex_32();

        let runtime_dir = app_runtime_root().join("runtime");
        std::fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("创建代理运行时目录失败: {e}"))?;
        if let Some(mmdb) = resolve_country_mmdb() {
            let dest = runtime_dir.join("Country.mmdb");
            if !dest.exists() {
                let _ = std::fs::copy(&mmdb, &dest);
            }
        }
        if let Some(wt_src) = resolve_wintun_dll() {
            let wt_dest = runtime_dir.join("wintun.dll");
            if !wt_dest.exists() {
                let _ = std::fs::copy(&wt_src, &wt_dest);
            }
        }
        if tun_active {
            if let Some(wt_src) = ensure_wintun_dll().await? {
                let wt_dest = runtime_dir.join("wintun.dll");
                if !wt_dest.exists() {
                    let _ = std::fs::copy(&wt_src, &wt_dest);
                }
            }
        }

        let yaml = render_runtime_yaml(ws, store, &settings, &controller_addr, &secret)?;
        let config_path = runtime_dir.join("mihomo-active.yaml");
        write_restricted_file(&config_path, yaml.as_bytes())?;

        let log_path = runtime_dir.join("mihomo.log");
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .map_err(|e| format!("创建 Mihomo 运行日志失败: {e}"))?;
        let log_file_err = log_file
            .try_clone()
            .map_err(|e| format!("复制日志句柄失败: {e}"))?;

        let mut cmd = Command::new(&core.path);
        cmd.current_dir(&runtime_dir)
            .arg("-d")
            .arg(&runtime_dir)
            .arg("-f")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_file_err));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }

        let mut child = cmd.spawn().map_err(|e| {
            secure_remove_file(&config_path);
            format!("启动内置 Mihomo 内核失败: {e}")
        })?;
        #[cfg(windows)]
        let job = JobGuard::attach_child(&child);

        // Wait up to 6s for Controller API /version readiness
        let client = build_no_proxy_client(Duration::from_secs(2))?;
        let version_url = format!("http://{controller_addr}/version");
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut core_version: Option<String> = None;
        let mut ready = false;

        while Instant::now() < deadline {
            if let Ok(Some(exit_status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                secure_remove_file(&config_path);
                return Err(format!(
                    "Mihomo 内核启动后意外退出（status={exit_status}）：{tail}"
                ));
            }
            if let Ok(resp) = client
                .get(&version_url)
                .header("Authorization", format!("Bearer {secret}"))
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(v) = resp.json::<Value>().await {
                        core_version = v
                            .get("version")
                            .and_then(|x| x.as_str())
                            .map(ToOwned::to_owned);
                    }
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let tail = read_log_tail(&log_path);
            secure_remove_file(&config_path);
            return Err(format!("等待 Mihomo 控制接口就绪超时：{tail}"));
        }

        // Ensure Mihomo's built-in GLOBAL group always delegates to "Personal VPN"
        // so switching to "global" mode genuinely routes through the user's active outbound.
        let _ = put_proxy_choice(&client, &controller_addr, &secret, "GLOBAL", "Personal VPN").await;

        // If TUN was requested, poll Mihomo's log until the TUN adapter binds or reports an error
        // (Mihomo keeps running even if WinTun fails to bind, so never report fake-green TUN!).
        if tun_active {
            if let Err(tun_err) =
                wait_for_tun_ready_or_error(&log_path, 0, Duration::from_millis(1500)).await
            {
                let _ = child.kill();
                let _ = child.wait();
                secure_remove_file(&config_path);
                return Err(format!(
                    "TUN 虚拟网卡启动失败（请确认未与其他代理软件的 TUN 冲突）：{tun_err}"
                ));
            }
        }

        // Restore user's previously chosen nodes per group (best-effort)
        for (group, choice) in &settings.selected_choices {
            let _ = put_proxy_choice(&client, &controller_addr, &secret, group, choice).await;
        }

        // Apply OS system proxy if enabled
        let mut system_proxy_active = false;
        let mut foreign_proxy_warning = None;
        if settings.system_proxy {
            let vps_ips = collect_workspace_vps_endpoints(ws);
            match apply_system_proxy(
                "127.0.0.1",
                settings.mixed_port,
                &settings.bypass_domains,
                &vps_ips,
            ) {
                Ok(warn) => {
                    system_proxy_active = true;
                    foreign_proxy_warning = warn;
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    secure_remove_file(&config_path);
                    return Err(format!("启用系统代理失败：{e}"));
                }
            }
        }

        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "proxy runtime lock poisoned".to_string())?;
            guard.last_error = None;
            guard.instance = Some(RunningInstance {
                child,
                #[cfg(windows)]
                _job: job,
                controller_addr,
                secret,
                mixed_port: settings.mixed_port,
                config_path,
                log_path,
                started_at: unix_now(),
                system_proxy_active,
                tun_active,
                foreign_proxy_warning,
                core_version,
                last_upload_total: 0,
                last_download_total: 0,
                last_sample_at: None,
            });
        }

        self.status(ws).await
    }

    pub fn stop_sync(&self) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "proxy runtime lock poisoned".to_string())?;
        if let Some(mut inst) = guard.instance.take() {
            let _ = inst.child.kill();
            let _ = inst.child.wait();
            secure_remove_file(&inst.config_path);
        }
        let _ = restore_system_proxy_if_guarded();
        Ok(())
    }

    pub async fn stop(&self, ws: &Path) -> Result<Value, String> {
        self.stop_sync()?;
        self.status(ws).await
    }

    pub async fn reload_if_running(
        &self,
        ws: &Path,
        store: &LocalSecretStore,
    ) -> Result<bool, String> {
        let snapshot = {
            let Ok(mut guard) = self.inner.lock() else {
                return Ok(false);
            };
            let Some(inst) = guard.instance.as_mut() else {
                return Ok(false);
            };
            if let Ok(Some(_)) = inst.child.try_wait() {
                cleanup_dead_instance(&mut guard);
                return Ok(false);
            }
            (
                inst.controller_addr.clone(),
                inst.secret.clone(),
                inst.config_path.clone(),
                inst.log_path.clone(),
                inst.system_proxy_active,
                inst.mixed_port,
            )
        };

        let (ctrl_addr, secret, config_path, log_path, sys_active, running_port) = snapshot;
        let settings = Self::load_settings(ws);
        // If port changed, perform full stop + start
        if settings.mixed_port != running_port {
            self.stop_sync()?;
            self.start(ws, store).await?;
            return Ok(true);
        }

        if settings.tun_enabled {
            if !is_elevated() {
                return Err("ELEVATION_REQUIRED: 开启 TUN 模式需要管理员权限。".to_string());
            }
            if let Some(wt_src) = ensure_wintun_dll().await? {
                if let Some(rt_dir) = config_path.parent() {
                    let wt_dest = rt_dir.join("wintun.dll");
                    if !wt_dest.exists() {
                        let _ = std::fs::copy(&wt_src, &wt_dest);
                    }
                }
            }
        }

        let log_offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let yaml = render_runtime_yaml(ws, store, &settings, &ctrl_addr, &secret)?;
        write_restricted_file(&config_path, yaml.as_bytes())?;

        let client = build_no_proxy_client(Duration::from_secs(4))?;
        let url = format!("http://{ctrl_addr}/configs?force=true");
        let resp = client
            .put(&url)
            .header("Authorization", format!("Bearer {secret}"))
            .json(&json!({ "path": config_path.display().to_string() }))
            .send()
            .await
            .map_err(|e| format!("热重载 Mihomo 配置请求失败: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("热重载 Mihomo 配置失败 ({status}): {body}"));
        }

        if settings.tun_enabled {
            if let Err(tun_err) =
                wait_for_tun_ready_or_error(&log_path, log_offset, Duration::from_millis(1500)).await
            {
                return Err(format!(
                    "TUN 虚拟网卡启用失败（请检查是否与本机其他 TUN 冲突）：{tun_err}"
                ));
            }
        }

        if let Ok(mut guard) = self.inner.lock() {
            if let Some(inst) = guard.instance.as_mut() {
                inst.tun_active = settings.tun_enabled;
            }
        }

        let mut choice_tasks = tokio::task::JoinSet::new();
        {
            let c = client.clone();
            let addr = ctrl_addr.clone();
            let sec = secret.clone();
            choice_tasks.spawn(async move {
                let _ = put_proxy_choice(&c, &addr, &sec, "GLOBAL", "Personal VPN").await;
            });
        }
        for (group, choice) in &settings.selected_choices {
            let c = client.clone();
            let addr = ctrl_addr.clone();
            let sec = secret.clone();
            let g = group.clone();
            let ch = choice.clone();
            choice_tasks.spawn(async move {
                let _ = put_proxy_choice(&c, &addr, &sec, &g, &ch).await;
            });
        }
        while choice_tasks.join_next().await.is_some() {}

        if sys_active {
            let vps_ips = collect_workspace_vps_endpoints(ws);
            let _ = apply_system_proxy(
                "127.0.0.1",
                settings.mixed_port,
                &settings.bypass_domains,
                &vps_ips,
            );
        }

        Ok(true)
    }

    pub async fn update_settings(
        &self,
        ws: &Path,
        store: &LocalSecretStore,
        patch: ProxySettingsPatch,
    ) -> Result<Value, String> {
        let mut settings = Self::load_settings(ws);
        let prev = settings.clone();

        if let Some(p) = patch.mixed_port {
            if p < 1024 {
                return Err("本地代理端口必须位于 1024–65535 之间。".to_string());
            }
            settings.mixed_port = p;
        }
        if let Some(al) = patch.allow_lan {
            settings.allow_lan = al;
        }
        if let Some(mode) = patch.mode {
            let normalized = match mode.trim().to_ascii_lowercase().as_str() {
                "rule" => "rule",
                "global" => "global",
                "direct" => "direct",
                other => return Err(format!("不支持的代理模式：{other}")),
            };
            settings.mode = normalized.to_string();
        }
        if let Some(sp) = patch.system_proxy {
            settings.system_proxy = sp;
        }
        if let Some(tun) = patch.tun_enabled {
            if tun && !is_elevated() {
                return Err("ELEVATION_REQUIRED: 开启 TUN 虚拟网卡需要管理员权限，请以管理员身份重启。".to_string());
            }
            settings.tun_enabled = tun;
        }
        if let Some(stack) = patch.tun_stack {
            settings.tun_stack = match stack.trim().to_ascii_lowercase().as_str() {
                "system" => "system".to_string(),
                "gvisor" => "gvisor".to_string(),
                _ => "mixed".to_string(),
            };
        }
        if let Some(dev_val) = patch.identity_device_id {
            settings.identity_device_id = dev_val
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
        }
        if let Some(bypass) = patch.bypass_domains {
            settings.bypass_domains = bypass
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }

        Self::save_settings(ws, &settings)?;

        if self.is_running() {
            let needs_reload = settings.mixed_port != prev.mixed_port
                || settings.allow_lan != prev.allow_lan
                || settings.identity_device_id != prev.identity_device_id
                || settings.tun_enabled != prev.tun_enabled
                || settings.tun_stack != prev.tun_stack;

            if needs_reload {
                let _ = self.reload_if_running(ws, store).await?;
            } else {
                if settings.mode != prev.mode {
                    let (ctrl_addr, secret) = self.controller_creds()?;
                    let client = build_no_proxy_client(Duration::from_secs(3))?;
                    let resp = client
                        .patch(format!("http://{ctrl_addr}/configs"))
                        .header("Authorization", format!("Bearer {secret}"))
                        .json(&json!({ "mode": settings.mode }))
                        .send()
                        .await
                        .map_err(|e| format!("切换运行模式失败: {e}"))?;
                    if !resp.status().is_success() {
                        return Err(format!("切换运行模式失败 ({})", resp.status()));
                    }
                    if settings.mode == "global" {
                        let _ = put_proxy_choice(&client, &ctrl_addr, &secret, "GLOBAL", "Personal VPN").await;
                    }
                }
                if settings.system_proxy != prev.system_proxy
                    || settings.bypass_domains != prev.bypass_domains
                {
                    if settings.system_proxy {
                        let vps_ips = collect_workspace_vps_endpoints(ws);
                        let warn = apply_system_proxy(
                            "127.0.0.1",
                            settings.mixed_port,
                            &settings.bypass_domains,
                            &vps_ips,
                        )?;
                        if let Ok(mut guard) = self.inner.lock() {
                            if let Some(inst) = guard.instance.as_mut() {
                                inst.system_proxy_active = true;
                                inst.foreign_proxy_warning = warn;
                            }
                        }
                    } else {
                        let _ = restore_system_proxy_if_guarded();
                        if let Ok(mut guard) = self.inner.lock() {
                            if let Some(inst) = guard.instance.as_mut() {
                                inst.system_proxy_active = false;
                                inst.foreign_proxy_warning = None;
                            }
                        }
                    }
                }
            }
        }

        self.status(ws).await
    }

    /// Directly controls a live traffic takeover channel ("sysproxy" or "tun").
    /// Turning either channel ON while stopped automatically starts the built-in proxy;
    /// turning OFF the last active takeover channel automatically stops the built-in proxy
    /// so the main power state and sidebar capsule stay 100% in sync with user intent.
    pub async fn set_takeover(
        &self,
        ws: &Path,
        store: &LocalSecretStore,
        target: &str,
        enabled: bool,
    ) -> Result<Value, String> {
        let mut settings = Self::load_settings(ws);
        let was_running = self.is_running();
        match target {
            "sysproxy" => {
                if !enabled && was_running {
                    let tun_still_on = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|g| g.instance.as_ref().map(|i| i.tun_active))
                        .unwrap_or(false);
                    if !tun_still_on {
                        return self.stop(ws).await;
                    }
                }
                settings.system_proxy = enabled;
                if enabled && !was_running {
                    // Explicitly clicking "System Proxy" while stopped must ONLY start System Proxy,
                    // never silently re-enable TUN from a previous session.
                    settings.tun_enabled = false;
                }
                Self::save_settings(ws, &settings)?;
                if enabled && !was_running {
                    return self.start(ws, store).await;
                }
                if was_running {
                    if enabled {
                        let vps_ips = collect_workspace_vps_endpoints(ws);
                        let warn = apply_system_proxy(
                            "127.0.0.1",
                            settings.mixed_port,
                            &settings.bypass_domains,
                            &vps_ips,
                        )?;
                        if let Ok(mut guard) = self.inner.lock() {
                            if let Some(inst) = guard.instance.as_mut() {
                                inst.system_proxy_active = true;
                                inst.foreign_proxy_warning = warn;
                            }
                        }
                    } else {
                        let _ = restore_system_proxy_if_guarded();
                        if let Ok(mut guard) = self.inner.lock() {
                            if let Some(inst) = guard.instance.as_mut() {
                                inst.system_proxy_active = false;
                                inst.foreign_proxy_warning = None;
                            }
                        }
                    }
                }
                self.status(ws).await
            }
            "tun" => {
                if enabled && !is_elevated() {
                    return Err(
                        "ELEVATION_REQUIRED: 开启 TUN 虚拟网卡需要管理员权限，请点击「以管理员身份重启并开启 TUN」。"
                            .to_string(),
                    );
                }
                if !enabled && was_running {
                    let sys_still_on = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|g| g.instance.as_ref().map(|i| i.system_proxy_active))
                        .unwrap_or(false);
                    if !sys_still_on {
                        return self.stop(ws).await;
                    }
                }
                settings.tun_enabled = enabled;
                if enabled && !was_running {
                    // Explicitly clicking "TUN Mode" while stopped must ONLY start TUN,
                    // without unexpectedly hijacking OS System Proxy.
                    settings.system_proxy = false;
                }
                Self::save_settings(ws, &settings)?;
                if enabled && !was_running {
                    return self.start(ws, store).await;
                }
                if was_running {
                    let runtime_meta = {
                        let Ok(guard) = self.inner.lock() else {
                            return Err("proxy runtime lock poisoned".to_string());
                        };
                        guard.instance.as_ref().map(|inst| {
                            (
                                inst.controller_addr.clone(),
                                inst.secret.clone(),
                                inst.config_path.clone(),
                                inst.log_path.clone(),
                            )
                        })
                    };
                    if enabled {
                        if let Some(wt_src) = ensure_wintun_dll().await? {
                            if let Some((_, _, ref cfg_path, _)) = runtime_meta {
                                if let Some(rt_dir) = cfg_path.parent() {
                                    let wt_dest = rt_dir.join("wintun.dll");
                                    if !wt_dest.exists() {
                                        let _ = std::fs::copy(&wt_src, &wt_dest);
                                    }
                                }
                            }
                        }
                    }
                    let mut patched = false;
                    let can_patch = crate::routing::load_routing_config(ws).dns_mode == "fake-ip";
                    if can_patch {
                        if let Some((ctrl_addr, secret, _, log_path)) = runtime_meta {
                            let log_offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
                            if let Ok(client) = build_no_proxy_client(Duration::from_secs(3)) {
                                let url = format!("http://{ctrl_addr}/configs");
                                if let Ok(resp) = client
                                    .patch(&url)
                                    .header("Authorization", format!("Bearer {secret}"))
                                    .json(&json!({ "tun": { "enable": enabled } }))
                                    .send()
                                    .await
                                {
                                    if resp.status().is_success() {
                                        if enabled {
                                            if let Err(tun_err) = wait_for_tun_ready_or_error(
                                                &log_path,
                                                log_offset,
                                                Duration::from_millis(1500),
                                            )
                                            .await
                                            {
                                                return Err(format!(
                                                    "TUN 虚拟网卡启用失败（请检查是否与本机其他 TUN 冲突）：{tun_err}"
                                                ));
                                            }
                                        }
                                        if let Ok(mut guard) = self.inner.lock() {
                                            if let Some(inst) = guard.instance.as_mut() {
                                                inst.tun_active = enabled;
                                            }
                                        }
                                        patched = true;
                                    }
                                }
                            }
                        }
                    }
                    if !patched {
                        let _ = self.reload_if_running(ws, store).await?;
                    }
                }
                self.status(ws).await
            }
            other => Err(format!("未知流量接管类型：{other}")),
        }
    }

    pub async fn select_proxy(
        &self,
        ws: &Path,
        group: &str,
        proxy_name: &str,
    ) -> Result<Value, String> {
        let mut settings = Self::load_settings(ws);
        settings
            .selected_choices
            .insert(group.to_string(), proxy_name.to_string());
        Self::save_settings(ws, &settings)?;

        if self.is_running() {
            let (ctrl_addr, secret) = self.controller_creds()?;
            let client = build_no_proxy_client(Duration::from_secs(3))?;
            put_proxy_choice(&client, &ctrl_addr, &secret, group, proxy_name).await?;
        }
        self.status(ws).await
    }

    pub async fn test_group_delay(
        &self,
        group: &str,
        test_url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let (ctrl_addr, secret) = self.controller_creds()?;
        let effective_timeout = timeout_ms.clamp(1000, 10_000);
        let client = build_no_proxy_client(Duration::from_millis(effective_timeout + 3000))?;
        let url = format!(
            "http://{ctrl_addr}/group/{}/delay?url={}&timeout={}",
            url_encode_segment(group),
            url_encode_segment(test_url.unwrap_or("http://www.gstatic.com/generate_204")),
            effective_timeout
        );
        let resp = client
            .get(&url)
            .header("Authorization", format!("Bearer {secret}"))
            .send()
            .await
            .map_err(|e| format!("调用 Mihomo 节点测速失败: {e}"))?;
        let delays: Value = if resp.status() == reqwest::StatusCode::GATEWAY_TIMEOUT {
            // Mihomo returns 504 when every member in the group timed out;
            // it still records delay=0 in proxy history so return a structured empty map.
            json!({})
        } else if !resp.status().is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("节点测速返回异常：{body}"));
        } else {
            resp.json()
                .await
                .map_err(|e| format!("解析节点测速结果失败: {e}"))?
        };

        let proxies_raw = match client
            .get(format!("http://{ctrl_addr}/proxies"))
            .header("Authorization", format!("Bearer {secret}"))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r.json::<Value>().await.unwrap_or(Value::Null),
            _ => Value::Null,
        };
        let (tested_count, ok_count, timeout_nodes) =
            summarize_group_delay_results(&proxies_raw, group, &delays);

        Ok(json!({
            "ok": true,
            "group": group,
            "delays": delays,
            "tested_count": tested_count,
            "ok_count": ok_count,
            "timeout_count": timeout_nodes.len(),
            "timeout_nodes": timeout_nodes,
        }))
    }

    pub async fn connections(&self) -> Result<Value, String> {
        if !self.is_running() {
            return Ok(json!({
                "ok": true,
                "upload_total": 0,
                "download_total": 0,
                "connections": [],
            }));
        }
        let (ctrl_addr, secret) = self.controller_creds()?;
        let client = build_no_proxy_client(Duration::from_secs(3))?;
        let resp = client
            .get(format!("http://{ctrl_addr}/connections"))
            .header("Authorization", format!("Bearer {secret}"))
            .send()
            .await
            .map_err(|e| format!("读取活跃连接失败: {e}"))?;
        let raw: Value = resp
            .json()
            .await
            .map_err(|e| format!("解析活跃连接失败: {e}"))?;

        let items: Vec<Value> = raw
            .get("connections")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .take(120)
                    .map(|c| {
                        let meta = &c["metadata"];
                        let host = meta["host"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .or_else(|| meta["destinationIP"].as_str())
                            .unwrap_or("unknown");
                        let port = meta["destinationPort"].as_str().unwrap_or("");
                        let target = if port.is_empty() {
                            host.to_string()
                        } else {
                            format!("{host}:{port}")
                        };
                        let chains: Vec<String> = c["chains"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        json!({
                            "id": c["id"].as_str().unwrap_or(""),
                            "target": target,
                            "network": meta["network"].as_str().unwrap_or("tcp"),
                            "rule": c["rule"].as_str().unwrap_or(""),
                            "rule_payload": c["rulePayload"].as_str().unwrap_or(""),
                            "chains": chains,
                            "upload": c["upload"].as_u64().unwrap_or(0),
                            "download": c["download"].as_u64().unwrap_or(0),
                            "start": c["start"].as_str().unwrap_or(""),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(json!({
            "ok": true,
            "upload_total": raw["uploadTotal"].as_u64().unwrap_or(0),
            "download_total": raw["downloadTotal"].as_u64().unwrap_or(0),
            "connections": items,
        }))
    }

    pub async fn close_connections(&self, conn_id: Option<&str>) -> Result<Value, String> {
        if !self.is_running() {
            return Ok(json!({ "ok": true }));
        }
        let (ctrl_addr, secret) = self.controller_creds()?;
        let client = build_no_proxy_client(Duration::from_secs(3))?;
        let url = match conn_id.filter(|s| !s.trim().is_empty()) {
            Some(id) => format!("http://{ctrl_addr}/connections/{}", url_encode_segment(id)),
            None => format!("http://{ctrl_addr}/connections"),
        };
        let resp = client
            .delete(&url)
            .header("Authorization", format!("Bearer {secret}"))
            .send()
            .await
            .map_err(|e| format!("断开连接失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("断开连接返回错误 ({})", resp.status()));
        }
        Ok(json!({ "ok": true }))
    }

    pub async fn status(&self, ws: &Path) -> Result<Value, String> {
        let settings = Self::load_settings(ws);
        let core: CoreInfo = inspect_core();
        let os_proxy = read_os_proxy_snapshot();
        let terminal_commands = build_terminal_proxy_commands(settings.mixed_port);

        let running_meta = {
            let Ok(mut guard) = self.inner.lock() else {
                return Err("proxy runtime lock poisoned".to_string());
            };
            if let Some(inst) = guard.instance.as_mut() {
                if let Ok(Some(code)) = inst.child.try_wait() {
                    let tail = read_log_tail(&inst.log_path);
                    guard.last_error = Some(format!(
                        "Mihomo 进程已意外退出 ({code})，系统代理已自动还原。{tail}"
                    ));
                    cleanup_dead_instance(&mut guard);
                    None
                } else {
                    Some((
                        inst.controller_addr.clone(),
                        inst.secret.clone(),
                        inst.mixed_port,
                        inst.started_at,
                        inst.system_proxy_active,
                        inst.tun_active,
                        inst.foreign_proxy_warning.clone(),
                        inst.core_version.clone(),
                    ))
                }
            } else {
                None
            }
        };

        let last_error = self
            .inner
            .lock()
            .ok()
            .and_then(|g| g.last_error.clone());

        let Some((
            ctrl_addr,
            secret,
            mixed_port,
            started_at,
            system_proxy_active,
            tun_active,
            foreign_proxy_warning,
            core_version,
        )) = running_meta
        else {
            return Ok(json!({
                "ok": true,
                "running": false,
                "lifecycle": if last_error.is_some() { "degraded" } else { "stopped" },
                "mixed_port": settings.mixed_port,
                "mode": settings.mode,
                "system_proxy_active": false,
                "tun_active": false,
                "is_elevated": core.is_elevated,
                "started_at": null,
                "core_version": core.version,
                "core": core,
                "settings": settings,
                "os_proxy": os_proxy,
                "foreign_proxy_warning": null,
                "last_error": last_error,
                "groups": [],
                "active_node": null,
                "upload_total": 0,
                "download_total": 0,
                "up_bps": 0,
                "down_bps": 0,
                "active_connections": 0,
                "terminal_commands": terminal_commands,
            }));
        };

        // Query live proxies + connection counters concurrently from running Mihomo controller
        let client = build_no_proxy_client(Duration::from_secs(2))?;
        let mut groups = Vec::new();
        let mut active_node: Option<String> = None;

        let proxies_fut = async {
            match client
                .get(format!("http://{ctrl_addr}/proxies"))
                .header("Authorization", format!("Bearer {secret}"))
                .send()
                .await
            {
                Ok(resp) => resp.json::<Value>().await.ok(),
                Err(_) => None,
            }
        };
        let connections_fut = async {
            match client
                .get(format!("http://{ctrl_addr}/connections"))
                .header("Authorization", format!("Bearer {secret}"))
                .send()
                .await
            {
                Ok(resp) => resp.json::<Value>().await.ok(),
                Err(_) => None,
            }
        };
        let (proxies_body, connections_body) = tokio::join!(proxies_fut, connections_fut);

        if let Some(body) = proxies_body {
            let (parsed_groups, main_now) = extract_proxy_groups(&body);
            groups = parsed_groups;
            active_node = main_now;
        }

        let mut upload_total = 0u64;
        let mut download_total = 0u64;
        let mut active_connections = 0usize;
        let mut up_bps = 0u64;
        let mut down_bps = 0u64;

        if let Some(body) = connections_body {
            upload_total = body["uploadTotal"].as_u64().unwrap_or(0);
            download_total = body["downloadTotal"].as_u64().unwrap_or(0);
            active_connections = body["connections"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            if let Ok(mut guard) = self.inner.lock() {
                if let Some(inst) = guard.instance.as_mut() {
                    let now = Instant::now();
                    if let Some(prev_at) = inst.last_sample_at {
                        let elapsed = now.duration_since(prev_at).as_secs_f64();
                        if elapsed >= 0.25 {
                            up_bps = (upload_total.saturating_sub(inst.last_upload_total)
                                as f64
                                / elapsed) as u64;
                            down_bps = (download_total
                                .saturating_sub(inst.last_download_total)
                                as f64
                                / elapsed) as u64;
                        }
                    }
                    inst.last_upload_total = upload_total;
                    inst.last_download_total = download_total;
                    inst.last_sample_at = Some(now);
                }
            }
        }

        Ok(json!({
            "ok": true,
            "running": true,
            "lifecycle": "running",
            "mixed_port": mixed_port,
            "mode": settings.mode,
            "system_proxy_active": system_proxy_active,
            "tun_active": tun_active,
            "is_elevated": core.is_elevated,
            "started_at": started_at,
            "core_version": core_version.or(core.version.clone()),
            "core": core,
            "settings": settings,
            "os_proxy": os_proxy,
            "foreign_proxy_warning": foreign_proxy_warning,
            "last_error": last_error,
            "groups": groups,
            "active_node": active_node,
            "upload_total": upload_total,
            "download_total": download_total,
            "up_bps": up_bps,
            "down_bps": down_bps,
            "active_connections": active_connections,
            "terminal_commands": terminal_commands,
        }))
    }

    fn controller_creds(&self) -> Result<(String, String), String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| "proxy runtime lock poisoned".to_string())?;
        let inst = guard
            .instance
            .as_ref()
            .ok_or_else(|| "内置代理尚未启动。".to_string())?;
        Ok((inst.controller_addr.clone(), inst.secret.clone()))
    }
}

impl Drop for ProxyRuntimeManager {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) <= 1 {
            let _ = self.stop_sync();
        }
    }
}

fn cleanup_dead_instance(guard: &mut RuntimeState) {
    if let Some(inst) = guard.instance.take() {
        secure_remove_file(&inst.config_path);
    }
    let _ = restore_system_proxy_if_guarded();
}

fn render_runtime_yaml(
    ws: &Path,
    store: &LocalSecretStore,
    settings: &ProxySettings,
    controller_addr: &str,
    secret: &str,
) -> Result<String, String> {
    let tun_exclude_cidrs = build_tun_exclude_cidrs(&collect_workspace_vps_endpoints(ws));
    let overrides = ClashRuntimeOverrides {
        mixed_port: settings.mixed_port,
        allow_lan: settings.allow_lan,
        bind_address: if settings.allow_lan {
            "*".to_string()
        } else {
            "127.0.0.1".to_string()
        },
        mode: settings.mode.clone(),
        external_controller: Some(controller_addr.to_string()),
        secret: Some(secret.to_string()),
        interface_name: crate::probe::detect_physical_interface(),
        tun_enabled: settings.tun_enabled,
        tun_stack: settings.tun_stack.clone(),
        tun_exclude_cidrs,
    };
    render_clash_yaml_with_overrides(
        ws,
        store,
        None,
        Some("url-test"),
        settings.identity_device_id.as_deref(),
        None,
        Some(&overrides),
    )
}

pub fn build_tun_exclude_cidrs(vps_endpoints: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for ep in vps_endpoints {
        let trimmed = ep.trim();
        if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
            let cidr = match ip {
                std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                std::net::IpAddr::V6(v6) => format!("{v6}/128"),
            };
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

fn sanitize_settings(mut s: ProxySettings) -> ProxySettings {
    if s.mixed_port < 1024 {
        s.mixed_port = DEFAULT_MIXED_PORT;
    }
    s.mode = match s.mode.as_str() {
        "global" => "global".to_string(),
        "direct" => "direct".to_string(),
        _ => "rule".to_string(),
    };
    s.tun_stack = match s.tun_stack.as_str() {
        "system" => "system".to_string(),
        "gvisor" => "gvisor".to_string(),
        _ => "mixed".to_string(),
    };
    s
}

fn collect_workspace_vps_endpoints(ws: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let nodes_dir = ws.join("nodes");
    if let Ok(entries) = std::fs::read_dir(nodes_dir) {
        for entry in entries.filter_map(Result::ok) {
            if let Some(spec) = read_json_optional(&entry.path().join("spec.json")) {
                if let Some(ep) = spec.get("endpoint").and_then(|v| v.as_str()) {
                    let clean = ep.trim();
                    if !clean.is_empty() {
                        out.push(clean.to_string());
                    }
                }
            }
        }
    }
    out
}

pub fn proxy_choice_to_routing_target(choice: &str) -> String {
    let trimmed = choice.trim();
    match trimmed {
        "自动测速" => "AUTO".to_string(),
        "Personal VPN" => "Personal VPN".to_string(),
        "DIRECT" => "DIRECT".to_string(),
        "REJECT" => "REJECT".to_string(),
        _ => {
            if let Some(group_name) = trimmed.strip_prefix("分组 · ") {
                format!("group:{group_name}")
            } else {
                format!("node:{trimmed}")
            }
        }
    }
}

pub fn build_terminal_proxy_commands(port: u16) -> Value {
    json!({
        "powershell": format!(
            "$env:HTTP_PROXY=\"http://127.0.0.1:{port}\"; $env:HTTPS_PROXY=\"http://127.0.0.1:{port}\"; $env:ALL_PROXY=\"socks5://127.0.0.1:{port}\""
        ),
        "bash": format!(
            "export http_proxy=http://127.0.0.1:{port} https_proxy=http://127.0.0.1:{port} all_proxy=socks5://127.0.0.1:{port}"
        ),
        "cmd": format!(
            "set HTTP_PROXY=http://127.0.0.1:{port} && set HTTPS_PROXY=http://127.0.0.1:{port}"
        ),
    })
}

fn validate_mixed_port_available(port: u16) -> Result<(), String> {
    TcpListener::bind(("127.0.0.1", port)).map_err(|_| {
        format!(
            "本地端口 127.0.0.1:{port} 已被占用（可能已有其他代理软件正在运行），请在「运行设置」中更换端口或关闭冲突程序。"
        )
    })?;
    Ok(())
}

fn pick_free_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("分配本地控制端口失败: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("读取本地控制端口失败: {e}"))
}

fn generate_random_hex_32() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn build_no_proxy_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| format!("初始化本地控制客户端失败: {e}"))
}

async fn put_proxy_choice(
    client: &reqwest::Client,
    ctrl_addr: &str,
    secret: &str,
    group: &str,
    choice: &str,
) -> Result<(), String> {
    let url = format!(
        "http://{ctrl_addr}/proxies/{}",
        url_encode_segment(group)
    );
    let resp = client
        .put(&url)
        .header("Authorization", format!("Bearer {secret}"))
        .json(&json!({ "name": choice }))
        .send()
        .await
        .map_err(|e| format!("切换策略组「{group}」失败: {e}"))?;
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("切换策略组「{group}」失败：{body}"));
    }
    Ok(())
}

fn is_builtin_or_group_proxy(name: &str, proxy_type: &str) -> bool {
    matches!(
        name,
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    ) || matches!(
        proxy_type,
        "Direct"
            | "Reject"
            | "RejectDrop"
            | "Pass"
            | "Compatible"
            | "Selector"
            | "URLTest"
            | "Fallback"
            | "LoadBalance"
    )
}

pub fn summarize_group_delay_results(
    proxies_raw: &Value,
    group: &str,
    delays_raw: &Value,
) -> (usize, usize, Vec<String>) {
    let Some(map) = proxies_raw.get("proxies").and_then(|v| v.as_object()) else {
        return (0, 0, Vec::new());
    };
    let mut visited = BTreeSet::new();
    let mut stack = vec![group.to_string()];
    let mut leaf_nodes: Vec<String> = Vec::new();
    let mut leaf_seen = BTreeSet::new();

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        let Some(obj) = map.get(&cur) else {
            continue;
        };
        let ptype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(members) = obj.get("all").and_then(|v| v.as_array()) {
            for mem in members.iter().filter_map(|v| v.as_str()) {
                let mtype = map
                    .get(mem)
                    .and_then(|o| o.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if matches!(mtype, "Selector" | "URLTest" | "Fallback" | "LoadBalance") {
                    stack.push(mem.to_string());
                } else if !is_builtin_or_group_proxy(mem, mtype)
                    && leaf_seen.insert(mem.to_string())
                {
                    leaf_nodes.push(mem.to_string());
                }
            }
        } else if !is_builtin_or_group_proxy(&cur, ptype) && leaf_seen.insert(cur.clone()) {
            leaf_nodes.push(cur);
        }
    }

    let delays_obj = delays_raw.as_object();
    let mut ok_count = 0usize;
    let mut timeout_nodes = Vec::new();
    for nid in &leaf_nodes {
        let from_resp = delays_obj
            .and_then(|m| m.get(nid))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if from_resp > 0 {
            ok_count += 1;
        } else {
            timeout_nodes.push(nid.clone());
        }
    }
    (leaf_nodes.len(), ok_count, timeout_nodes)
}

pub fn extract_proxy_groups(raw: &Value) -> (Vec<Value>, Option<String>) {
    let Some(map) = raw.get("proxies").and_then(|v| v.as_object()) else {
        return (Vec::new(), None);
    };

    let mut delays_by_name: BTreeMap<String, Option<u64>> = BTreeMap::new();
    for (name, obj) in map {
        // Keep delay == 0 (timeout recorded by Mihomo) distinct from None (untested / empty history).
        let delay = obj
            .get("history")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.last())
            .and_then(|item| item.get("delay"))
            .and_then(|d| d.as_u64());
        delays_by_name.insert(name.clone(), delay);
    }

    let mut groups = Vec::new();
    for (name, obj) in map {
        let gtype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !matches!(gtype, "Selector" | "URLTest" | "Fallback") {
            continue;
        }
        if name == "GLOBAL" {
            continue;
        }
        let now = obj.get("now").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let members: Vec<Value> = obj
            .get("all")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .map(|m| {
                        let d = delays_by_name.get(m).copied().flatten();
                        let mtype = map
                            .get(m)
                            .and_then(|o| o.get("type"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        json!({
                            "name": m,
                            "type": mtype,
                            "delay_ms": d,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        groups.push(json!({
            "name": name,
            "type": gtype,
            "selectable": gtype == "Selector",
            "now": now,
            "members": members,
        }));
    }

    // Sort "Personal VPN" first, then "自动测速", then alphabetical
    groups.sort_by(|a, b| {
        let rank = |n: &str| match n {
            "Personal VPN" => 0,
            "自动测速" => 1,
            _ if n.starts_with("分组 ·") => 2,
            _ => 3,
        };
        let na = a["name"].as_str().unwrap_or("");
        let nb = b["name"].as_str().unwrap_or("");
        rank(na).cmp(&rank(nb)).then_with(|| na.cmp(nb))
    });

    // Resolve concrete active node by following Personal VPN -> 自动测速 -> leaf
    let mut cur = map
        .get("Personal VPN")
        .and_then(|v| v.get("now"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    for _ in 0..4 {
        let Some(ref name) = cur else { break };
        if let Some(next) = map
            .get(name)
            .and_then(|v| v.get("now"))
            .and_then(|v| v.as_str())
        {
            if !next.is_empty() && next != name {
                cur = Some(next.to_string());
                continue;
            }
        }
        break;
    }

    (groups, cur)
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建运行时目录失败: {e}"))?;
    }
    std::fs::write(path, bytes).map_err(|e| format!("写入运行时配置失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn secure_remove_file(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len().min(512 * 1024) as usize;
        if len > 0 {
            let _ = std::fs::write(path, vec![0u8; len]);
        }
    }
    let _ = std::fs::remove_file(path);
}

fn read_log_tail(path: &Path) -> String {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = raw.lines().rev().take(6).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join(" | ")
}

fn find_tun_error_in_log(path: &Path, byte_offset: u64) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let start = (byte_offset as usize).min(bytes.len());
    let text = String::from_utf8_lossy(&bytes[start..]);
    for line in text.lines() {
        if line.contains("Start TUN listening error") || line.contains("configure tun interface") {
            return Some(line.trim().to_string());
        }
    }
    None
}

fn check_tun_log_status(path: &Path, byte_offset: u64) -> Option<Result<(), String>> {
    if let Some(err) = find_tun_error_in_log(path, byte_offset) {
        return Some(Err(err));
    }
    let bytes = std::fs::read(path).ok()?;
    let start = (byte_offset as usize).min(bytes.len());
    let text = String::from_utf8_lossy(&bytes[start..]);
    if text.contains("Tun adapter listening at:") {
        return Some(Ok(()));
    }
    None
}

async fn wait_for_tun_ready_or_error(
    path: &Path,
    byte_offset: u64,
    max_wait: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + max_wait;
    loop {
        if let Some(status) = check_tun_log_status(path, byte_offset) {
            return status;
        }
        if Instant::now() >= deadline {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

fn url_encode_segment(input: &str) -> String {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_settings_roundtrip_and_terminal_commands() {
        let dir = std::env::temp_dir().join(format!("pvm-proxy-settings-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = ProxySettings::default();
        assert_eq!(s.mixed_port, 7897);
        s.mixed_port = 7899;
        s.mode = "global".to_string();
        s.selected_choices
            .insert("Personal VPN".to_string(), "us-01".to_string());
        ProxyRuntimeManager::save_settings(&dir, &s).expect("save settings");
        let loaded = ProxyRuntimeManager::load_settings(&dir);
        assert_eq!(loaded.mixed_port, 7899);
        assert_eq!(loaded.mode, "global");
        assert_eq!(
            loaded.selected_choices.get("Personal VPN").map(String::as_str),
            Some("us-01")
        );

        let cmds = build_terminal_proxy_commands(7899);
        assert!(cmds["powershell"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1:7899"));
        assert!(cmds["bash"].as_str().unwrap().contains("127.0.0.1:7899"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bidirectional_routing_sync_helpers() {
        assert_eq!(proxy_choice_to_routing_target("自动测速"), "AUTO");
        assert_eq!(proxy_choice_to_routing_target("Personal VPN"), "Personal VPN");
        assert_eq!(proxy_choice_to_routing_target("DIRECT"), "DIRECT");
        assert_eq!(proxy_choice_to_routing_target("REJECT"), "REJECT");
        assert_eq!(proxy_choice_to_routing_target("分组 · 主力"), "group:主力");
        assert_eq!(proxy_choice_to_routing_target("us-gcp-01"), "node:us-gcp-01");

        let dir = std::env::temp_dir().join(format!("pvm-sync-choices-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = ProxySettings::default();
        s.selected_choices
            .insert("Personal VPN".to_string(), "us-gcp-01".to_string());
        s.selected_choices
            .insert("AI 服务".to_string(), "sg-02".to_string());
        s.selected_choices
            .insert("流媒体".to_string(), "jp-03".to_string());
        ProxyRuntimeManager::save_settings(&dir, &s).unwrap();

        ProxyRuntimeManager::clear_service_group_choices(
            &dir,
            &["AI 服务".to_string(), "流媒体".to_string(), "Personal VPN".to_string()],
        )
        .unwrap();
        let loaded = ProxyRuntimeManager::load_settings(&dir);
        assert_eq!(
            loaded.selected_choices.get("Personal VPN").map(String::as_str),
            Some("us-gcp-01")
        );
        assert!(!loaded.selected_choices.contains_key("AI 服务"));
        assert!(!loaded.selected_choices.contains_key("流媒体"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_extract_proxy_groups_resolves_nested_active_node() {
        let raw = json!({
            "proxies": {
                "Personal VPN": {
                    "type": "Selector",
                    "now": "自动测速",
                    "all": ["自动测速", "us-01", "DIRECT"]
                },
                "自动测速": {
                    "type": "URLTest",
                    "now": "us-01",
                    "all": ["us-01"]
                },
                "us-01": {
                    "type": "Vless",
                    "history": [{"delay": 142}]
                },
                "GLOBAL": {
                    "type": "Selector",
                    "now": "Personal VPN",
                    "all": ["Personal VPN"]
                }
            }
        });
        let (groups, active) = extract_proxy_groups(&raw);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "Personal VPN");
        assert_eq!(groups[1]["name"], "自动测速");
        assert_eq!(groups[1]["members"][0]["delay_ms"], 142);
        assert_eq!(active.as_deref(), Some("us-01"));
    }

    #[test]
    fn test_extract_proxy_groups_preserves_timeout_zero_and_summarizes_delays() {
        let raw = json!({
            "proxies": {
                "Personal VPN": {
                    "type": "Selector",
                    "now": "us-gcp-01",
                    "all": ["自动测速", "us-gcp-01", "sg-02", "DIRECT"]
                },
                "自动测速": {
                    "type": "URLTest",
                    "now": "sg-02",
                    "all": ["us-gcp-01", "sg-02"]
                },
                "us-gcp-01": {
                    "type": "Vless",
                    "history": [{"delay": 0}]
                },
                "sg-02": {
                    "type": "Vless",
                    "history": []
                },
                "DIRECT": {
                    "type": "Direct",
                    "history": [{"delay": 35}]
                }
            }
        });
        let (groups, _) = extract_proxy_groups(&raw);
        let main_members = groups[0]["members"].as_array().unwrap();
        let gcp = main_members.iter().find(|m| m["name"] == "us-gcp-01").unwrap();
        let sg = main_members.iter().find(|m| m["name"] == "sg-02").unwrap();
        assert_eq!(gcp["delay_ms"], 0, "timed-out node must preserve delay_ms=0");
        assert!(sg["delay_ms"].is_null(), "untested node must remain delay_ms=null");

        // When only DIRECT responded in Mihomo /group/Personal VPN/delay, real nodes must report timeout
        let delays_only_direct = json!({ "DIRECT": 35 });
        let (tested, ok, timeouts) =
            summarize_group_delay_results(&raw, "Personal VPN", &delays_only_direct);
        assert_eq!(tested, 2);
        assert_eq!(ok, 0);
        assert_eq!(timeouts, vec!["us-gcp-01".to_string(), "sg-02".to_string()]);

        // Partial success
        let delays_partial = json!({ "DIRECT": 35, "sg-02": 88 });
        let (tested2, ok2, timeouts2) =
            summarize_group_delay_results(&raw, "Personal VPN", &delays_partial);
        assert_eq!(tested2, 2);
        assert_eq!(ok2, 1);
        assert_eq!(timeouts2, vec!["us-gcp-01".to_string()]);
    }

    #[test]
    fn test_tun_exclude_cidrs_and_yaml_block() {
        let cidrs = build_tun_exclude_cidrs(&[
            "198.51.100.10".to_string(),
            "198.51.100.10".to_string(),
            "2001:db8::1".to_string(),
            "not-an-ip.example".to_string(),
        ]);
        assert_eq!(cidrs, vec!["198.51.100.10/32", "2001:db8::1/128"]);

        let ws = std::env::temp_dir().join(format!("pvm-tun-yaml-{}", uuid::Uuid::new_v4()));
        let sec = std::env::temp_dir().join(format!("pvm-tun-sec-{}", uuid::Uuid::new_v4()));
        let store = LocalSecretStore::new(&sec);
        crate::workspace::create_node_in_workspace(
            &ws,
            &store,
            &crate::workspace::CreateNodePayload {
                name: "us-tun-01".to_string(),
                protocol: "vless-reality".to_string(),
                ip: "198.51.100.25".to_string(),
                port: None,
                sni: None,
                provider: Some("manual".to_string()),
                region: Some("美国".to_string()),
                group: Some("日常".to_string()),
                ssh_user: None,
                ssh_port: None,
                ssh_auth_mode: None,
                ssh_key_path: None,
                ssh_password: None,
                host_key: None,
            },
        )
        .expect("create node");

        let settings = ProxySettings {
            tun_enabled: true,
            tun_stack: "mixed".to_string(),
            ..Default::default()
        };
        let yaml = render_runtime_yaml(&ws, &store, &settings, "127.0.0.1:19999", "deadbeef")
            .expect("render tun yaml");
        assert!(yaml.contains("tun:\n  enable: true\n  stack: mixed\n  device: KestrelTun"));
        assert!(yaml.contains("enhanced-mode: fake-ip"));
        assert!(yaml.contains("\"198.51.100.25/32\""));

        let disabled_settings = ProxySettings {
            tun_enabled: false,
            tun_stack: "mixed".to_string(),
            ..Default::default()
        };
        let disabled_yaml =
            render_runtime_yaml(&ws, &store, &disabled_settings, "127.0.0.1:19999", "deadbeef")
                .expect("render tun disabled yaml");
        assert!(disabled_yaml
            .contains("tun:\n  enable: false\n  stack: mixed\n  device: KestrelTun"));
        assert!(disabled_yaml.contains("\"198.51.100.25/32\""));

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&sec);
    }

    #[tokio::test]
    async fn test_wait_for_tun_ready_or_error() {
        let dir = std::env::temp_dir().join(format!("pvm-tun-log-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let ok_log = dir.join("ok.log");
        std::fs::write(
            &ok_log,
            "time=\"2026-01-01T00:00:00Z\" level=info msg=\"Tun adapter listening at: KestrelTun([198.19.0.1/30])\"\n",
        )
        .unwrap();
        let t0 = Instant::now();
        assert!(
            wait_for_tun_ready_or_error(&ok_log, 0, Duration::from_millis(1000))
                .await
                .is_ok()
        );
        assert!(t0.elapsed() < Duration::from_millis(400));

        let err_log = dir.join("err.log");
        std::fs::write(
            &err_log,
            "time=\"2026-01-01T00:00:00Z\" level=error msg=\"Start TUN listening error: access denied\"\n",
        )
        .unwrap();
        let err = wait_for_tun_ready_or_error(&err_log, 0, Duration::from_millis(1000))
            .await
            .expect_err("must detect TUN startup error");
        assert!(err.contains("Start TUN listening error"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[ignore]
    #[tokio::test]
    async fn live_verify_builtin_proxy_lifecycle() {
        let real_ws = crate::default_workspace_path();
        assert!(real_ws.is_dir(), "workspace missing");
        let node_id = std::env::var("PVM_LIVE_NODE_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                std::fs::read_dir(real_ws.join("nodes"))
                    .expect("nodes dir")
                    .flatten()
                    .filter(|e| e.path().join("spec.json").is_file())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .next()
                    .expect("no node spec.json")
            });
        let orig_spec = read_json_optional(&real_ws.join("nodes").join(&node_id).join("spec.json"))
            .expect("node spec");
        let vps_ip = orig_spec["endpoint"].as_str().expect("endpoint").to_string();

        let iso_ws = std::env::temp_dir().join(format!("pvm-proxy-live-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(iso_ws.join("nodes").join(&node_id)).unwrap();
        atomic_write_json(&iso_ws.join("nodes").join(&node_id).join("spec.json"), &orig_spec).unwrap();

        let test_port = pick_free_loopback_port().expect("free port");
        let settings = ProxySettings {
            mixed_port: test_port,
            allow_lan: false,
            mode: "rule".to_string(),
            system_proxy: false,
            ..Default::default()
        };
        ProxyRuntimeManager::save_settings(&iso_ws, &settings).expect("save proxy settings");

        let store = LocalSecretStore::open_default().expect("open store");
        let mgr = ProxyRuntimeManager::new();
        let st = mgr.start(&iso_ws, &store).await.expect("start built-in mihomo");
        assert_eq!(st["running"].as_bool(), Some(true));
        println!(
            "[LIVE 1] Built-in Mihomo started on 127.0.0.1:{test_port} core={} active_node={}",
            st["core_version"], st["active_node"]
        );

        let build_proxy_client = |port: u16| {
            reqwest::Client::builder()
                .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).expect("proxy"))
                .timeout(Duration::from_secs(12))
                .build()
                .expect("proxy client")
        };
        let fetch_ip = |port: u16| async move {
            // Use fresh client per call so keep-alive pools do not mask routing hot-reloads
            let c = build_proxy_client(port);
            let resp = c
                .get("https://api.ipify.org?format=json")
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = resp.status();
            let v: Value = resp.json().await.map_err(|e| e.to_string())?;
            Ok::<(u16, String), String>((
                status.as_u16(),
                v["ip"].as_str().unwrap_or("").to_string(),
            ))
        };

        let fetch_ip_ipip = |port: u16| async move {
            // Dual-reachable IPv4 echo endpoint accessible from both mainland CN DIRECT and overseas VPS
            let c = build_proxy_client(port);
            let resp = c
                .get("https://myip.ipip.net/json")
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = resp.status();
            let v: Value = resp.json().await.map_err(|e| e.to_string())?;
            let ip = v["data"]["ip"].as_str().unwrap_or("").trim().to_string();
            Ok::<(u16, String), String>((status.as_u16(), ip))
        };

        // 1. Default rule mode: gstatic -> 204, api.ipify.org -> VPS IP, CN .com & myip.ipip.net -> DIRECT!
        let resp_204 = build_proxy_client(test_port)
            .get("https://www.gstatic.com/generate_204")
            .send()
            .await
            .expect("gstatic 204 through Mihomo");
        assert_eq!(resp_204.status().as_u16(), 204);

        let (st_proxy, ip_proxy) = fetch_ip(test_port).await.expect("fetch overseas ipify ip");
        assert_eq!(st_proxy, 200);
        assert_eq!(
            ip_proxy, vps_ip,
            "Default overseas traffic must exit via VPS IP"
        );
        let resp_cn_com = build_proxy_client(test_port)
            .get("https://connect.rom.miui.com/generate_204")
            .send()
            .await
            .expect("CN .com GeoIP direct probe");
        assert_eq!(resp_cn_com.status().as_u16(), 204);
        let log_after_cn = std::fs::read_to_string(app_runtime_root().join("runtime").join("mihomo.log"))
            .unwrap_or_default();
        assert!(
            log_after_cn.contains("connect.rom.miui.com:443") && log_after_cn.contains("using DIRECT"),
            "Chinese .com domain must match GEOIP,CN,DIRECT (not leak to proxy): {log_after_cn}"
        );
        let (st_cn_ip, ip_cn_default) = fetch_ip_ipip(test_port)
            .await
            .expect("fetch myip.ipip.net under default CN GeoIP direct");
        assert_eq!(st_cn_ip, 200);
        assert!(!ip_cn_default.is_empty());
        assert_ne!(
            ip_cn_default, vps_ip,
            "Chinese-hosted myip.ipip.net must exit DIRECT (not VPS IP)"
        );
        println!("[LIVE 2] Default bypass-cn-lan routing verified: overseas==VPS, CN .com (GeoIP)==DIRECT, CN ipip!=VPS");

        // 2. Live Routing Hot-Reload 3-Way Proof on myip.ipip.net: Personal VPN -> DIRECT -> REJECT
        let mut rcfg = crate::routing::preset_routing_config("bypass-cn-lan");
        rcfg.custom_rules.push(crate::routing::CustomRuleEntry {
            id: "live-rule-ipip".to_string(),
            rule_type: "DOMAIN".to_string(),
            value: "myip.ipip.net".to_string(),
            target: "Personal VPN".to_string(),
            enabled: true,
            note: "live test".to_string(),
        });
        crate::routing::save_routing_config(&iso_ws, &rcfg).expect("save PROXY rule");
        assert!(mgr.reload_if_running(&iso_ws, &store).await.expect("reload PROXY"));
        let _ = mgr.close_connections(None).await;
        let (_, ip_custom_proxy) = fetch_ip_ipip(test_port)
            .await
            .expect("fetch myip.ipip.net under custom PROXY rule");
        assert_eq!(
            ip_custom_proxy, vps_ip,
            "DOMAIN,myip.ipip.net,Personal VPN must override CN GeoIP direct and exit via VPS IP"
        );

        rcfg.custom_rules[0].target = "DIRECT".to_string();
        crate::routing::save_routing_config(&iso_ws, &rcfg).expect("save DIRECT rule");
        assert!(mgr.reload_if_running(&iso_ws, &store).await.expect("reload DIRECT"));
        let _ = mgr.close_connections(None).await;
        let (_, ip_custom_direct) = fetch_ip_ipip(test_port)
            .await
            .expect("fetch myip.ipip.net under custom DIRECT rule");
        assert_ne!(
            ip_custom_direct, vps_ip,
            "DOMAIN,myip.ipip.net,DIRECT must exit locally (not VPS IP)"
        );

        rcfg.custom_rules[0].target = "REJECT".to_string();
        crate::routing::save_routing_config(&iso_ws, &rcfg).expect("save REJECT rule");
        assert!(mgr.reload_if_running(&iso_ws, &store).await.expect("reload REJECT"));
        let _ = mgr.close_connections(None).await;
        let rej = fetch_ip_ipip(test_port).await;
        assert!(
            rej.is_err(),
            "DOMAIN,myip.ipip.net,REJECT must reject connection, got: {rej:?}"
        );
        println!("[LIVE 3] Custom routing hot-reload 3-way proof PASSED: PROXY==VPS, DIRECT!=VPS, REJECT blocked!");

        // 3. Mode hot-switch proof: direct bypasses REJECT/PROXY rules; global proxies all
        let st_direct = mgr
            .update_settings(
                &iso_ws,
                &store,
                ProxySettingsPatch {
                    mode: Some("direct".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("switch to direct mode");
        assert_eq!(st_direct["mode"].as_str(), Some("direct"));
        let _ = mgr.close_connections(None).await;
        let (_, ip_mode_direct) = fetch_ip_ipip(test_port).await.expect("direct mode fetch");
        assert_ne!(ip_mode_direct, vps_ip, "direct mode must bypass VPS and REJECT rule");

        let st_global = mgr
            .update_settings(
                &iso_ws,
                &store,
                ProxySettingsPatch {
                    mode: Some("global".to_string()),
                    ..Default::default()
                },
            )
            .await
            .expect("switch to global mode");
        assert_eq!(st_global["mode"].as_str(), Some("global"));
        let _ = mgr.close_connections(None).await;
        let (_, ip_mode_global) = fetch_ip_ipip(test_port).await.expect("global mode fetch");
        assert_eq!(ip_mode_global, vps_ip, "global mode must route even CN host via VPS");
        println!("[LIVE 4] Mode hot-switch verified: direct!=VPS, global==VPS (via auto-wired GLOBAL->Personal VPN)");

        // 4. Real OS System Proxy Takeover & Exact Restore (plus lockstep stop!)
        let orig_os_proxy = read_os_proxy_snapshot();
        let st_sys_on = mgr
            .set_takeover(&iso_ws, &store, "sysproxy", true)
            .await
            .expect("enable sysproxy takeover");
        assert_eq!(st_sys_on["system_proxy_active"].as_bool(), Some(true));
        assert_eq!(st_sys_on["tun_active"].as_bool(), Some(false));
        let cur_os = read_os_proxy_snapshot();
        assert!(cur_os.enabled, "OS ProxyEnable must be true");
        assert_eq!(cur_os.server, format!("127.0.0.1:{test_port}"));
        assert!(
            cur_os.bypass.contains(&vps_ip),
            "OS ProxyOverride must include VPS IP for management bypass"
        );

        let st_sys_off = mgr
            .set_takeover(&iso_ws, &store, "sysproxy", false)
            .await
            .expect("disable last takeover channel -> lockstep stop");
        assert_eq!(st_sys_off["running"].as_bool(), Some(false));
        assert_eq!(st_sys_off["system_proxy_active"].as_bool(), Some(false));
        let restored_os = read_os_proxy_snapshot();
        assert_eq!(
            restored_os, orig_os_proxy,
            "OS system proxy must restore identically to pre-test snapshot"
        );
        let config_path = app_runtime_root().join("runtime").join("mihomo-active.yaml");
        assert!(!config_path.exists(), "ephemeral runtime yaml must be deleted on stop");
        println!("[LIVE 5] Real OS System Proxy takeover + VPS bypass + lockstep stop + exact restore PASSED");

        // 5. TUN verification: real Mihomo `-t` config validation + elevation/live TUN test
        let core = resolve_mihomo_executable().expect("resolve mihomo");
        let tun_settings = ProxySettings {
            mixed_port: test_port,
            tun_enabled: true,
            tun_stack: "mixed".to_string(),
            ..Default::default()
        };
        let tun_yaml = render_runtime_yaml(&iso_ws, &store, &tun_settings, "127.0.0.1:19991", "deadbeef")
            .expect("render tun yaml");
        let tun_test_dir = app_runtime_root().join("runtime");
        std::fs::create_dir_all(&tun_test_dir).unwrap();
        let tun_yaml_path = tun_test_dir.join("mihomo-tun-validate.yaml");
        std::fs::write(&tun_yaml_path, tun_yaml.as_bytes()).unwrap();
        let mut check_cmd = Command::new(&core.path);
        check_cmd
            .current_dir(&tun_test_dir)
            .args(["-t", "-d"])
            .arg(&tun_test_dir)
            .arg("-f")
            .arg(&tun_yaml_path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            check_cmd.creation_flags(0x0800_0000);
        }
        let check_out = check_cmd.output().expect("run mihomo -t");
        let _ = std::fs::remove_file(&tun_yaml_path);
        assert!(
            check_out.status.success(),
            "mihomo -t rejected generated TUN YAML: {} {}",
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );
        println!("[LIVE 6a] Real Mihomo binary `mihomo -t` accepted generated TUN YAML (exit 0)");

        if is_elevated() {
            // Reset routing & mode back to clean rule + bypass-cn-lan before live TUN test
            crate::routing::save_routing_config(
                &iso_ws,
                &crate::routing::preset_routing_config("bypass-cn-lan"),
            )
            .unwrap();
            let mut s_rule = ProxyRuntimeManager::load_settings(&iso_ws);
            s_rule.mode = "rule".to_string();
            ProxyRuntimeManager::save_settings(&iso_ws, &s_rule).unwrap();

            let st_tun = mgr
                .set_takeover(&iso_ws, &store, "tun", true)
                .await
                .expect("start real TUN while elevated");
            assert_eq!(st_tun["running"].as_bool(), Some(true));
            assert_eq!(st_tun["tun_active"].as_bool(), Some(true));
            assert_eq!(st_tun["system_proxy_active"].as_bool(), Some(false));
            tokio::time::sleep(Duration::from_millis(800)).await;

            // Verify KestrelTun virtual adapter actually exists and is UP in Windows/OS!
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let out = Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "(Get-NetAdapter -Name 'KestrelTun' -ErrorAction SilentlyContinue).Status",
                    ])
                    .creation_flags(0x0800_0000)
                    .output()
                    .expect("query KestrelTun adapter");
                let status_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
                assert_eq!(status_str, "Up", "KestrelTun adapter must be Up in Windows");

                let tun_log = std::fs::read_to_string(
                    app_runtime_root().join("runtime").join("mihomo.log"),
                )
                .unwrap_or_default();
                assert!(
                    tun_log.contains("Tun adapter listening at: KestrelTun([198.19.0.1/30]"),
                    "mihomo.log must confirm KestrelTun listening: {tun_log}"
                );

                // Check whether another foreign TUN (like Clash Verge 'Meta') is also running simultaneously
                let meta_out = Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        "(Get-NetAdapter -Name 'Meta' -ErrorAction SilentlyContinue).Status",
                    ])
                    .creation_flags(0x0800_0000)
                    .output()
                    .ok();
                let meta_up = meta_out
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("Up"))
                    .unwrap_or(false);

                if !meta_up {
                    let no_proxy_client = build_no_proxy_client(Duration::from_secs(12)).unwrap();
                    let tun_ip_val: Value = no_proxy_client
                        .get("https://api.ipify.org?format=json")
                        .send()
                        .await
                        .expect("no-proxy HTTPS via TUN")
                        .json()
                        .await
                        .expect("json");
                    let observed_ip = tun_ip_val["ip"].as_str().unwrap_or("");
                    assert_eq!(
                        observed_ip,
                        vps_ip.as_str(),
                        "Without foreign TUN, transparent traffic must exit via VPS"
                    );
                    println!("[LIVE 6b] Elevated LIVE KestrelTun adapter UP + transparent no-proxy traffic == VPS verified!");
                } else {
                    println!(
                        "[LIVE 6b] Elevated LIVE KestrelTun adapter UP (198.19.0.1/30) & capturing system traffic; foreign 'Meta' TUN is also active so cross-TUN Fake-IP probe skipped"
                    );
                }
            }

            let st_tun_off = mgr
                .set_takeover(&iso_ws, &store, "tun", false)
                .await
                .expect("stop TUN");
            assert_eq!(st_tun_off["running"].as_bool(), Some(false));
            assert_eq!(st_tun_off["tun_active"].as_bool(), Some(false));
            println!("[LIVE 6c] KestrelTun cleanly stopped and torn down");
        } else {
            let err = mgr
                .set_takeover(&iso_ws, &store, "tun", true)
                .await
                .expect_err("unelevated TUN must return ELEVATION_REQUIRED");
            assert!(err.starts_with("ELEVATION_REQUIRED:"));
            println!("[LIVE 6b] Non-admin shell: verified ELEVATION_REQUIRED guard (live TUN adapter requires admin session)");
        }

        let _ = std::fs::remove_dir_all(&iso_ws);
    }
}
