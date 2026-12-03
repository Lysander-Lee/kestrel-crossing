use serde_json::Value;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const IFACE_CACHE_TTL: Duration = Duration::from_secs(120);
static CACHED_IFACE: OnceLock<Mutex<Option<(Instant, String)>>> = OnceLock::new();

const VIRTUAL_NIC_KEYWORDS: &[&str] = &[
    "meta",
    "mihomo",
    "clash",
    "kestrel",
    "wintun",
    "wireguard",
    "tailscale",
    "zerotier",
    "sing-box",
    "tap-windows",
    "vmware",
    "virtualbox",
    "hyper-v",
    "vethernet",
    "docker",
    "loopback",
    "wsl",
];

pub fn select_physical_interface(candidates: &[Value]) -> Option<String> {
    let mut ranked: Vec<(i64, String)> = Vec::new();
    for item in candidates {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let alias = obj
            .get("Alias")
            .or_else(|| obj.get("alias"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let desc = obj
            .get("Desc")
            .or_else(|| obj.get("desc"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let status = obj
            .get("Status")
            .or_else(|| obj.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let next_hop = obj
            .get("NextHop")
            .or_else(|| obj.get("next_hop"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let is_virtual = obj
            .get("Virtual")
            .or_else(|| obj.get("virtual"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if alias.is_empty() || status != "up" || is_virtual || next_hop.is_empty() || next_hop == "0.0.0.0" {
            continue;
        }
        let haystack = format!("{} {}", alias.to_ascii_lowercase(), desc.to_ascii_lowercase());
        if VIRTUAL_NIC_KEYWORDS.iter().any(|kw| haystack.contains(kw)) {
            continue;
        }
        let metric = obj
            .get("Metric")
            .or_else(|| obj.get("metric"))
            .and_then(|v| v.as_i64())
            .unwrap_or(999_999);
        ranked.push((metric, alias));
    }
    ranked.sort_by_key(|(metric, _)| *metric);
    ranked.into_iter().next().map(|(_, alias)| alias)
}

const MACOS_VIRTUAL_IFACE_PREFIXES: &[&str] = &[
    "utun", "lo", "bridge", "awdl", "llw", "gif", "stf", "ipsec", "tap", "tun", "anpi", "ap",
];

fn is_virtual_macos_interface(iface: &str) -> bool {
    let lower = iface.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if MACOS_VIRTUAL_IFACE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    VIRTUAL_NIC_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Extracts the primary physical IPv4 default-gateway interface from macOS `netstat -rn -f inet`
/// or `route -n get default` output while skipping `utun`/virtual tunnel interfaces.
pub fn select_macos_physical_interface(route_output: &str, ifconfig_output: Option<&str>) -> Option<String> {
    let mut ranked: Vec<(usize, String)> = Vec::new();
    for line in route_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let iface = rest.trim();
            if !is_virtual_macos_interface(iface) {
                ranked.push((0, iface.to_string()));
            }
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" {
            let iface = cols.last().copied().unwrap_or("").trim();
            if !is_virtual_macos_interface(iface) {
                let flags = cols.get(2).copied().unwrap_or("");
                let priority = if flags.contains('G') { 1 } else { 2 };
                ranked.push((priority, iface.to_string()));
            }
        }
    }
    if let Some(ifconfig) = ifconfig_output {
        ranked.retain(|(_, iface)| {
            let marker = format!("{iface}:");
            ifconfig.contains(&marker)
        });
    }
    ranked.sort_by_key(|(prio, _)| *prio);
    ranked.into_iter().next().map(|(_, iface)| iface)
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(windows)]
fn detect_physical_interface_win32() -> Option<Vec<Value>> {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    #[derive(Clone)]
    struct AdapterMeta {
        alias: String,
        desc: String,
        up: bool,
        is_virtual: bool,
        if_metric: i64,
    }

    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW {
        buf.resize(buf_len as usize, 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
    }
    if rc != NO_ERROR {
        return None;
    }

    let mut adapters: HashMap<u32, AdapterMeta> = HashMap::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let a = unsafe { &*cur };
        let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let alias = unsafe { pwstr_to_string(a.FriendlyName) };
        let desc = unsafe { pwstr_to_string(a.Description) };
        let up = a.OperStatus == IfOperStatusUp;
        // 24 = IF_TYPE_SOFTWARE_LOOPBACK, 131 = IF_TYPE_TUNNEL
        let is_virtual = a.IfType == 24 || a.IfType == 131;
        adapters.insert(
            if_index,
            AdapterMeta {
                alias,
                desc,
                up,
                is_virtual,
                if_metric: i64::from(a.Ipv4Metric),
            },
        );
        cur = a.Next;
    }

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let tbl_rc = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if tbl_rc != NO_ERROR || table.is_null() {
        return None;
    }

    let mut candidates = Vec::new();
    let num = unsafe { (*table).NumEntries } as usize;
    let rows_ptr = unsafe { (*table).Table.as_ptr() };
    for i in 0..num {
        let row = unsafe { &*rows_ptr.add(i) };
        if row.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        let Some(meta) = adapters.get(&row.InterfaceIndex) else {
            continue;
        };
        let next_hop_raw = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
        let next_hop = Ipv4Addr::from(u32::from_be(next_hop_raw)).to_string();
        candidates.push(serde_json::json!({
            "Alias": meta.alias,
            "NextHop": next_hop,
            "Metric": meta.if_metric + i64::from(row.Metric),
            "Desc": meta.desc,
            "Virtual": meta.is_virtual,
            "Status": if meta.up { "Up" } else { "Down" },
        }));
    }
    unsafe { FreeMibTable(table as *const _) };
    Some(candidates)
}

fn detect_physical_interface_uncached() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let netstat_out = Command::new("netstat")
            .args(["-rn", "-f", "inet"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
        if let Some(raw) = netstat_out {
            if let Some(iface) = select_macos_physical_interface(&raw, None) {
                return Some(iface);
            }
        }
        let route_out = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())?;
        return select_macos_physical_interface(&route_out, None);
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        return None;
    }
    #[cfg(windows)]
    {
        if let Some(list) = detect_physical_interface_win32() {
            if let Some(selected) = select_physical_interface(&list) {
                return Some(selected);
            }
        }
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps_script = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
            $routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
            $out = foreach ($r in $routes) { \
                $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue; \
                $ipif = Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
                $ifMetric = if ($ipif) { [int]$ipif.InterfaceMetric } else { 0 }; \
                if ($a) { [PSCustomObject]@{ Alias = $r.InterfaceAlias; NextHop = $r.NextHop; Metric = ([int]$r.RouteMetric + $ifMetric); Desc = $a.InterfaceDescription; Virtual = [bool]$a.Virtual; Status = [string]$a.Status } } \
            }; \
            @($out) | ConvertTo-Json -Compress";
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let parsed: Value = serde_json::from_str(raw.trim()).ok()?;
        let list = match parsed {
            Value::Array(arr) => arr,
            obj @ Value::Object(_) => vec![obj],
            _ => return None,
        };
        select_physical_interface(&list)
    }
}

pub fn detect_physical_interface() -> Option<String> {
    let cache = CACHED_IFACE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((cached_at, cached_val)) = guard.as_ref() {
            if cached_at.elapsed() < IFACE_CACHE_TTL {
                return Some(cached_val.clone());
            }
        }
    }
    let detected = detect_physical_interface_uncached();
    if let Some(ref val) = detected {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), val.clone()));
        }
    }
    detected
}

fn is_usable_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !(ip.octets()[0] == 198 && (ip.octets()[1] == 18 || ip.octets()[1] == 19))
}

pub fn detect_lan_ipv4() -> Option<String> {
    #[cfg(windows)]
    {
        if let Some(alias) = detect_physical_interface() {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let escaped = alias.replace('\'', "''");
            let ps_script = format!(
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
                Get-NetIPAddress -InterfaceAlias '{escaped}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | \
                Select-Object -ExpandProperty IPAddress"
            );
            if let Ok(output) = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if output.status.success() {
                    let raw = String::from_utf8_lossy(&output.stdout);
                    for line in raw.lines() {
                        if let Ok(ip) = line.trim().parse::<std::net::Ipv4Addr>() {
                            if is_usable_lan_ipv4(ip) {
                                return Some(ip.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(iface) = detect_physical_interface() {
            if let Ok(output) = Command::new("ipconfig").args(["getifaddr", &iface]).output() {
                if output.status.success() {
                    let raw = String::from_utf8_lossy(&output.stdout);
                    if let Ok(ip) = raw.trim().parse::<std::net::Ipv4Addr>() {
                        if is_usable_lan_ipv4(ip) {
                            return Some(ip.to_string());
                        }
                    }
                }
            }
        }
    }

    for target in ["223.5.5.5:80", "8.8.8.8:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(std::net::SocketAddr::V4(addr)) = sock.local_addr() {
                    let ip = *addr.ip();
                    if is_usable_lan_ipv4(ip) {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn find_mihomo_executable() -> Result<PathBuf, String> {
    crate::proxy::core::resolve_mihomo_executable().map(|c| c.path)
}

fn find_country_mmdb() -> Option<PathBuf> {
    crate::proxy::core::resolve_country_mmdb()
}

fn yaml_quote(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn build_isolated_probe_config(
    spec: &Value,
    client_secret: &[u8],
    port: u16,
    interface_name: Option<&str>,
) -> Result<String, String> {
    if port == 0 {
        return Err("Invalid loopback probe port.".to_string());
    }
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let node_id = spec
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing node_id in spec.".to_string())?;
    let endpoint = spec
        .get("endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing endpoint in spec.".to_string())?;
    let quoted_id = yaml_quote(node_id);

    let proxy_block = match protocol {
        "vless-reality" => {
            let uuid_raw = std::str::from_utf8(client_secret)
                .map_err(|_| "Invalid VLESS client UUID format.".to_string())?
                .trim();
            Uuid::parse_str(uuid_raw).map_err(|_| "Invalid VLESS client UUID.".to_string())?;
            let listen_port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(443);
            let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("www.apple.com");
            let r_pub = spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("");
            let r_sid = spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or("");
            let flow = spec
                .get("flow")
                .and_then(|v| v.as_str())
                .unwrap_or("xtls-rprx-vision");
            let flow_line = if flow.is_empty() {
                String::new()
            } else {
                format!("    flow: {flow}\n")
            };
            format!(
                "  - name: \"{quoted_id}\"\n\
                 \x20   type: vless\n\
                 \x20   server: {endpoint}\n\
                 \x20   port: {listen_port}\n\
                 \x20   uuid: \"{uuid_raw}\"\n\
                 \x20   network: tcp\n\
                 \x20   tls: true\n\
                 \x20   udp: true\n\
                 {flow_line}\
                 \x20   servername: {sni}\n\
                 \x20   client-fingerprint: chrome\n\
                 \x20   reality-opts:\n\
                 \x20     public-key: \"{r_pub}\"\n\
                 \x20     short-id: \"{r_sid}\"\n"
            )
        }
        "hysteria2" => {
            let pw = std::str::from_utf8(client_secret)
                .map_err(|_| "Invalid Hysteria2 password format.".to_string())?
                .trim();
            if pw.is_empty() {
                return Err("Hysteria2 password cannot be empty.".to_string());
            }
            let listen_port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(8443);
            let sni = spec.get("sni").and_then(|v| v.as_str()).unwrap_or("bing.com");
            let skip = spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true);
            format!(
                "  - name: \"{quoted_id}\"\n\
                 \x20   type: hysteria2\n\
                 \x20   server: {endpoint}\n\
                 \x20   port: {listen_port}\n\
                 \x20   password: \"{}\"\n\
                 \x20   sni: {sni}\n\
                 \x20   skip-cert-verify: {skip}\n",
                yaml_quote(pw)
            )
        }
        "wireguard" => {
            if client_secret.len() != 32 {
                return Err("Invalid client WireGuard private key.".to_string());
            }
            use base64::Engine;
            let priv_b64 = base64::engine::general_purpose::STANDARD.encode(client_secret);
            let peer_cidr = spec.get("peer_address").and_then(|v| v.as_str()).unwrap_or("10.0.0.2/32");
            let peer_ip = peer_cidr.split('/').next().unwrap_or("10.0.0.2");
            let listen_port = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
            let server_pub = spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("");
            format!(
                "  - name: \"{quoted_id}\"\n\
                 \x20   type: wireguard\n\
                 \x20   server: {endpoint}\n\
                 \x20   port: {listen_port}\n\
                 \x20   ip: {peer_ip}\n\
                 \x20   public-key: \"{server_pub}\"\n\
                 \x20   private-key: \"{priv_b64}\"\n\
                 \x20   mtu: 1420\n\
                 \x20   udp: true\n\
                 \x20   remote-dns-resolve: true\n\
                 \x20   dns:\n\
                 \x20     - 1.1.1.1\n\
                 \x20     - 8.8.8.8\n"
            )
        }
        other => return Err(format!("Unsupported protocol for isolated probe: {other}")),
    };

    let iface_line = match interface_name.map(|s| s.replace('"', "").trim().to_string()) {
        Some(clean) if !clean.is_empty() => format!("interface-name: \"{clean}\"\n"),
        _ => String::new(),
    };

    Ok(format!(
        "{iface_line}mixed-port: {port}\n\
         allow-lan: false\n\
         mode: rule\n\
         log-level: info\n\
         ipv6: false\n\
         dns:\n\
         \x20 enable: true\n\
         \x20 enhanced-mode: redir-host\n\
         \x20 nameserver:\n\
         \x20   - 223.5.5.5\n\
         \x20   - 119.29.29.29\n\
         \x20 fallback:\n\
         \x20   - 1.1.1.1\n\
         \x20   - 8.8.8.8\n\
         proxies:\n\
         {proxy_block}proxy-groups:\n\
         \x20 - name: \"Personal VPN\"\n\
         \x20   type: select\n\
         \x20   proxies:\n\
         \x20     - \"{quoted_id}\"\n\
         rules:\n\
         \x20 - MATCH,Personal VPN\n"
    ))
}

fn free_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("local_addr failed: {e}"))?.port();
    Ok(port)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn format_probe_error(protocol: &str, endpoint: &str, mihomo_err: &str, raw_err: &str) -> String {
    let combined = format!("{mihomo_err} {raw_err}").to_ascii_lowercase();
    let is_reality_auth = protocol == "vless-reality"
        && (combined.contains("reality authentication failed") || combined.contains("connect error: eof"));
    let is_timeout = [
        "context deadline exceeded",
        "deadline exceeded",
        "i/o timeout",
        "timed out",
    ]
    .iter()
    .any(|k| combined.contains(k));
    let is_net = ["unexpected_eof_while_reading", "connection reset", "eof", "refused"]
        .iter()
        .any(|k| combined.contains(k));
    if !mihomo_err.is_empty() {
        let hint = if is_reality_auth {
            "；Reality 握手校验未通过，请检查伪装域名 (SNI) 是否与节点网络环境兼容（建议改为 www.apple.com 后重新生成计划并收敛）".to_string()
        } else if is_timeout {
            format!("；连接 {endpoint} 超时，请确认云厂商防火墙/安全组已放行该端口、远端服务已运行、source_cidr 包含当前出口 IP，且本地网络到该节点链路未被阻断")
        } else if is_net {
            format!("；请确认云厂商防火墙已放行 {endpoint} 且远端服务已运行")
        } else {
            String::new()
        };
        return format!("代理隧道建立失败（{mihomo_err}{hint}）");
    }
    if combined.contains("unexpected_eof_while_reading") || combined.contains("eof") {
        return format!("代理隧道连接在握手阶段被关闭（请确认云厂商防火墙已放行 {endpoint} 且远端服务已部署运行）：{raw_err}");
    }
    raw_err.to_string()
}

fn is_timeout_hint(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["timed out", "i/o timeout", "deadline exceeded", "context deadline exceeded"]
        .iter()
        .any(|k| lower.contains(k))
}

fn should_retry_probe_timeout(err: &str, log_path: &Path) -> bool {
    if is_timeout_hint(err) {
        return true;
    }
    std::fs::read_to_string(log_path)
        .map(|raw| is_timeout_hint(&raw))
        .unwrap_or(false)
}

pub async fn probe_node_async(spec: &Value, client_secret: &[u8], speed_test: bool) -> Result<Value, String> {
    let node_id = spec.get("node_id").and_then(|v| v.as_str()).unwrap_or("unknown");
    let protocol = spec.get("protocol").and_then(|v| v.as_str()).unwrap_or("wireguard");
    let default_port = if protocol == "wireguard" { 51820 } else if protocol == "vless-reality" { 443 } else { 8443 };
    let port_num = spec.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(default_port);
    let host = spec.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    let endpoint = format!("{host}:{port_num}");

    let exe = find_mihomo_executable()?;
    let port = free_loopback_port()?;
    let iface = tokio::task::spawn_blocking(detect_physical_interface)
        .await
        .ok()
        .flatten();
    let cfg_yaml = build_isolated_probe_config(spec, client_secret, port, iface.as_deref())?;

    let tmp_dir = std::env::temp_dir().join(format!("pvm-rust-probe-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("create temp dir failed: {e}"))?;
    if let Some(mmdb) = find_country_mmdb() {
        let dst = tmp_dir.join("Country.mmdb");
        if std::fs::hard_link(&mmdb, &dst).is_err() {
            let _ = std::fs::copy(&mmdb, &dst);
        }
    }
    let cfg_path = tmp_dir.join("config.yaml");
    std::fs::write(&cfg_path, cfg_yaml).map_err(|e| format!("write probe config failed: {e}"))?;
    let log_path = tmp_dir.join("mihomo.log");
    let log_file = std::fs::File::create(&log_path).map_err(|e| format!("create probe log failed: {e}"))?;

    let mut cmd = Command::new(&exe);
    cmd.arg("-d").arg(&tmp_dir).arg("-f").arg(&cfg_path)
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn mihomo failed: {e}"))?;

    let mut ready = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        if std::net::TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().expect("valid loopback addr"),
            Duration::from_millis(150),
        )
        .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let result = if !ready {
        serde_json::json!({
            "ok": false,
            "node_id": node_id,
            "endpoint": endpoint,
            "egress_ip": Value::Null,
            "latency_ms": Value::Null,
            "download_mbps": Value::Null,
            "download_mibs": Value::Null,
            "probed_at": unix_now(),
            "error": "Isolated Mihomo probe process did not open its local port."
        })
    } else {
        let meta_proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("build proxy failed: {e}"))?;
        let meta_client = reqwest::Client::builder()
            .proxy(meta_proxy)
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("build reqwest meta client failed: {e}"))?;
        let dl_proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("build proxy failed: {e}"))?;
        let dl_client = reqwest::Client::builder()
            .proxy(dl_proxy)
            .connect_timeout(Duration::from_secs(6))
            .build()
            .map_err(|e| format!("build reqwest download client failed: {e}"))?;

        let probe_res: Result<Value, String> = async {
            let ip_fut = async {
                let mut attempt = 0;
                loop {
                    let res = async {
                        meta_client
                            .get("https://api.ipify.org")
                            .send()
                            .await
                            .map_err(|e| e.to_string())?
                            .text()
                            .await
                            .map_err(|e| e.to_string())
                            .map(|s| s.trim().to_string())
                    }
                    .await;
                    match res {
                        Ok(ip) => return Ok(ip),
                        Err(e) if attempt == 0 && should_retry_probe_timeout(&e, &log_path) => {
                            attempt += 1;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
            };

            let latency_fut = async {
                let mut attempt = 0;
                loop {
                    let res = async {
                        let warm_t0 = Instant::now();
                        meta_client
                            .get("https://www.google.com/generate_204")
                            .send()
                            .await
                            .map_err(|e| e.to_string())?
                            .bytes()
                            .await
                            .map_err(|e| e.to_string())?;
                        let warm_ms = warm_t0.elapsed().as_secs_f64() * 1000.0;
                        let sample_count = if warm_ms > 2500.0 { 1 } else { 2 };
                        let mut samples_ms: Vec<f64> = Vec::with_capacity(sample_count);
                        for _ in 0..sample_count {
                            let t0 = Instant::now();
                            meta_client
                                .get("https://www.google.com/generate_204")
                                .send()
                                .await
                                .map_err(|e| e.to_string())?
                                .bytes()
                                .await
                                .map_err(|e| e.to_string())?;
                            samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                        }
                        Ok::<i64, String>(
                            (samples_ms.iter().sum::<f64>() / samples_ms.len() as f64).round()
                                as i64,
                        )
                    }
                    .await;
                    match res {
                        Ok(ms) => return Ok(ms),
                        Err(e) if attempt == 0 && should_retry_probe_timeout(&e, &log_path) => {
                            attempt += 1;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
            };

            let (ip_res, lat_res) = tokio::join!(ip_fut, latency_fut);
            let egress_ip = ip_res?;
            let latency_ms = lat_res?;

            let (dl_mbps, dl_mibs) = if speed_test {
                const DL_STREAMS: usize = 4;
                const DL_WINDOW: Duration = Duration::from_secs(5);
                let total = Arc::new(AtomicUsize::new(0));
                let first_byte_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
                let last_byte_ms = Arc::new(AtomicU64::new(0));
                let window_end = Instant::now() + DL_WINDOW;

                let mut set = tokio::task::JoinSet::new();
                for _ in 0..DL_STREAMS {
                    let client = dl_client.clone();
                    let total_ref = Arc::clone(&total);
                    let first_ref = Arc::clone(&first_byte_at);
                    let last_ref = Arc::clone(&last_byte_ms);
                    set.spawn(async move {
                        let remaining = window_end.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Ok(());
                        }
                        let resp = tokio::time::timeout(
                            remaining,
                            client
                                .get("https://speed.cloudflare.com/__down?bytes=10000000")
                                .header("User-Agent", "curl/8.7.1")
                                .send(),
                        )
                        .await
                        .map_err(|_| "下载测速连接超时".to_string())?
                        .map_err(|e| e.to_string())?;
                        let mut resp = resp.error_for_status().map_err(|e| e.to_string())?;
                        loop {
                            let rem = window_end.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            let chunk_wait = rem.min(Duration::from_millis(2500));
                            match tokio::time::timeout(chunk_wait, resp.chunk()).await {
                                Ok(Ok(Some(chunk))) => {
                                    let now = Instant::now();
                                    let started = match first_ref.lock() {
                                        Ok(mut guard) => *guard.get_or_insert(now),
                                        Err(poisoned) => *poisoned.into_inner().get_or_insert(now),
                                    };
                                    let rel_ms = now
                                        .saturating_duration_since(started)
                                        .as_millis()
                                        .min(u64::MAX as u128)
                                        as u64;
                                    last_ref.fetch_max(rel_ms, Ordering::Relaxed);
                                    total_ref.fetch_add(chunk.len(), Ordering::Relaxed);
                                }
                                Ok(Ok(None)) | Err(_) => break,
                                Ok(Err(e)) => return Err(e.to_string()),
                            }
                        }
                        Ok::<(), String>(())
                    });
                }

                let mut first_err: Option<String> = None;
                while let Some(joined) = set.join_next().await {
                    match joined {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e.to_string());
                            }
                        }
                    }
                }

                let bytes = total.load(Ordering::Relaxed);
                if bytes == 0 {
                    if let Some(err) = first_err {
                        return Err(err);
                    }
                }
                let elapsed = (last_byte_ms.load(Ordering::Relaxed) as f64 / 1000.0).max(0.2);
                let mibs = ((bytes as f64 / (1024.0 * 1024.0)) / elapsed * 100.0).round() / 100.0;
                let mbps = ((bytes as f64 * 8.0 / 1_000_000.0) / elapsed * 100.0).round() / 100.0;
                (Some(mbps), Some(mibs))
            } else {
                (None, None)
            };

            Ok(serde_json::json!({
                "ok": true,
                "node_id": node_id,
                "endpoint": endpoint,
                "egress_ip": egress_ip,
                "latency_ms": latency_ms,
                "download_mbps": dl_mbps,
                "download_mibs": dl_mibs,
                "probed_at": unix_now(),
                "error": Value::Null,
            }))
        }
        .await;

        let _ = child.kill();
        let _ = child.wait();
        let log_raw = std::fs::read_to_string(&log_path).unwrap_or_default();
        let mihomo_err = log_raw
            .lines()
            .rev()
            .find(|l| l.contains("level=warning") || l.contains("level=error"))
            .unwrap_or("");

        match probe_res {
            Ok(v) => v,
            Err(raw_err) => serde_json::json!({
                "ok": false,
                "node_id": node_id,
                "endpoint": endpoint,
                "egress_ip": Value::Null,
                "latency_ms": Value::Null,
                "download_mbps": Value::Null,
                "download_mibs": Value::Null,
                "probed_at": unix_now(),
                "error": format_probe_error(protocol, &endpoint, mihomo_err, &raw_err),
            }),
        }
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(result)
}

pub fn save_probe_result(ws: &Path, node_id: &str, result: &Value) -> Result<(), String> {
    let p = ws.join("nodes").join(node_id).join("probe.json");
    let text = serde_json::to_string_pretty(result).map_err(|e| format!("serialize probe failed: {e}"))?;
    std::fs::write(p, format!("{text}\n")).map_err(|e| format!("write probe.json failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_macos_physical_interface_skips_utun_and_picks_en0() {
        let netstat_sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            198.18.0.1         UGScg               utun4
default            192.168.1.1        UGScIg                en0
127                127.0.0.1          UCS                   lo0
";
        assert_eq!(
            select_macos_physical_interface(netstat_sample, None).as_deref(),
            Some("en0")
        );

        let route_get_sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en1
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
";
        assert_eq!(
            select_macos_physical_interface(route_get_sample, None).as_deref(),
            Some("en1")
        );

        let utun_only = "\
default            198.18.0.1         UGScg               utun3
";
        assert_eq!(select_macos_physical_interface(utun_only, None), None);
    }

    #[test]
    fn test_format_probe_error_handles_context_deadline_exceeded() {
        let msg = format_probe_error(
            "vless-reality",
            "198.51.100.10:443",
            "level=warning msg=\"[TCP] dial Personal VPN --> www.google.com:443 error: 198.51.100.10:443 connect error: context deadline exceeded\"",
            "error sending request",
        );
        assert!(msg.contains("连接 198.51.100.10:443 超时"));
        assert!(msg.contains("防火墙"));
    }
}
