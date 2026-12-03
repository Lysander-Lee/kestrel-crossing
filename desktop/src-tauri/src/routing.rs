use crate::clash::resolve_client_secret_for_node;
use crate::devices::{load_devices, DeviceRecord};
use crate::secrets::LocalSecretStore;
use crate::workspace::{atomic_write_json, read_json_optional};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

const ROUTING_FILE: &str = "routing.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceGroupRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub target: String, // "AUTO" | "DIRECT" | "REJECT" | "group:<name>" | "node:<id>"
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub ip_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleEntry {
    pub id: String,
    pub rule_type: String, // DOMAIN | DOMAIN-SUFFIX | DOMAIN-KEYWORD | IP-CIDR | IP-CIDR6 | GEOIP
    pub value: String,
    pub target: String, // "AUTO" | "Personal VPN" | "DIRECT" | "REJECT" | "group:<name>" | "node:<id>"
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    pub preset: String,       // "bypass-cn-lan" | "global" | "ai-streaming" | "custom"
    pub final_action: String, // "Personal VPN" | "DIRECT"
    pub bypass_lan: bool,
    pub bypass_cn: bool,
    pub dns_mode: String, // "fake-ip" | "redir-host"
    pub service_groups: Vec<ServiceGroupRule>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRuleEntry>,
}

fn default_true() -> bool {
    true
}

fn default_service_groups(preset: &str) -> Vec<ServiceGroupRule> {
    let ai_enabled = preset == "ai-streaming";
    let stream_enabled = preset == "ai-streaming";
    let dev_enabled = preset == "ai-streaming";
    let ads_enabled = preset != "global";
    let cn_enabled = preset != "global";

    vec![
        ServiceGroupRule {
            id: "ai".to_string(),
            name: "AI 服务".to_string(),
            enabled: ai_enabled,
            target: "AUTO".to_string(),
            domains: vec![
                "openai.com".into(),
                "chatgpt.com".into(),
                "oaistatic.com".into(),
                "oaiusercontent.com".into(),
                "anthropic.com".into(),
                "claude.ai".into(),
                "gemini.google.com".into(),
                "generativelanguage.googleapis.com".into(),
                "aistudio.google.com".into(),
                "perplexity.ai".into(),
                "x.ai".into(),
                "cursor.sh".into(),
                "cursor.com".into(),
            ],
            keywords: vec![],
            ip_cidrs: vec![],
        },
        ServiceGroupRule {
            id: "streaming".to_string(),
            name: "流媒体".to_string(),
            enabled: stream_enabled,
            target: "AUTO".to_string(),
            domains: vec![
                "youtube.com".into(),
                "googlevideo.com".into(),
                "ytimg.com".into(),
                "netflix.com".into(),
                "nflxvideo.net".into(),
                "disneyplus.com".into(),
                "spotify.com".into(),
                "twitch.tv".into(),
            ],
            keywords: vec![],
            ip_cidrs: vec![],
        },
        ServiceGroupRule {
            id: "dev".to_string(),
            name: "开发者服务".to_string(),
            enabled: dev_enabled,
            target: "AUTO".to_string(),
            domains: vec![
                "github.com".into(),
                "githubusercontent.com".into(),
                "githubassets.com".into(),
                "docker.io".into(),
                "docker.com".into(),
                "npmjs.org".into(),
                "pypi.org".into(),
                "crates.io".into(),
                "stackoverflow.com".into(),
            ],
            keywords: vec![],
            ip_cidrs: vec![],
        },
        ServiceGroupRule {
            id: "ads".to_string(),
            name: "广告与追踪拦截".to_string(),
            enabled: ads_enabled,
            target: "REJECT".to_string(),
            domains: vec![
                "doubleclick.net".into(),
                "googlesyndication.com".into(),
                "googleadservices.com".into(),
                "app-measurement.com".into(),
                "adservice.google.com".into(),
            ],
            keywords: vec![],
            ip_cidrs: vec![],
        },
        ServiceGroupRule {
            id: "cn-direct".to_string(),
            name: "国内高频直连".to_string(),
            enabled: cn_enabled,
            target: "DIRECT".to_string(),
            domains: vec![
                "qq.com".into(),
                "weixin.qq.com".into(),
                "wechat.com".into(),
                "baidu.com".into(),
                "taobao.com".into(),
                "tmall.com".into(),
                "alipay.com".into(),
                "aliyun.com".into(),
                "jd.com".into(),
                "bilibili.com".into(),
                "zhihu.com".into(),
                "163.com".into(),
                "douyin.com".into(),
                "xiaohongshu.com".into(),
                "icloud.com.cn".into(),
            ],
            keywords: vec![],
            ip_cidrs: vec![],
        },
    ]
}

pub fn preset_routing_config(preset: &str) -> RoutingConfig {
    let norm = match preset.trim() {
        "global" => "global",
        "ai-streaming" => "ai-streaming",
        "custom" => "custom",
        _ => "bypass-cn-lan",
    };
    RoutingConfig {
        preset: norm.to_string(),
        final_action: "Personal VPN".to_string(),
        bypass_lan: norm != "global",
        bypass_cn: norm != "global",
        dns_mode: "fake-ip".to_string(),
        service_groups: default_service_groups(norm),
        custom_rules: vec![],
    }
}

pub fn load_routing_config(ws: &Path) -> RoutingConfig {
    read_json_optional(&ws.join(ROUTING_FILE))
        .and_then(|v| serde_json::from_value::<RoutingConfig>(v).ok())
        .unwrap_or_else(|| preset_routing_config("bypass-cn-lan"))
}

fn validate_cidr(raw: &str, v6_only: bool) -> Result<(), String> {
    let Some((ip_part, prefix_part)) = raw.split_once('/') else {
        return Err(format!("CIDR 格式缺少前缀长度：{raw}"));
    };
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("CIDR 包含非法 IP 地址：{raw}"))?;
    let prefix: u8 = prefix_part
        .parse()
        .map_err(|_| format!("CIDR 包含非法掩码位：{raw}"))?;
    match ip {
        IpAddr::V4(_) if !v6_only && prefix <= 32 => Ok(()),
        IpAddr::V6(_) if prefix <= 128 => Ok(()),
        _ => Err(format!("CIDR 掩码或地址族非法：{raw}")),
    }
}

pub fn validate_routing_config(cfg: &RoutingConfig) -> Result<(), String> {
    if !matches!(
        cfg.preset.as_str(),
        "bypass-cn-lan" | "global" | "ai-streaming" | "custom"
    ) {
        return Err(format!("不支持的分流预设：{}", cfg.preset));
    }
    if !matches!(cfg.final_action.as_str(), "Personal VPN" | "DIRECT") {
        return Err("默认兜底出站必须是 Personal VPN 或 DIRECT。".to_string());
    }
    if !matches!(cfg.dns_mode.as_str(), "fake-ip" | "redir-host") {
        return Err("DNS 模式必须是 fake-ip 或 redir-host。".to_string());
    }

    for rule in &cfg.custom_rules {
        let val = rule.value.trim();
        if val.is_empty() {
            return Err("自定义规则匹配值不能为空。".to_string());
        }
        if val.contains('\n') || val.contains('\r') || val.contains(',') {
            return Err(format!("规则匹配值包含非法分隔字符：{val}"));
        }
        match rule.rule_type.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" => {
                if val.contains(char::is_whitespace) {
                    return Err(format!("域名规则不能包含空白字符：{val}"));
                }
            }
            "IP-CIDR" => validate_cidr(val, false)?,
            "IP-CIDR6" => validate_cidr(val, true)?,
            "GEOIP" => {
                if !val.chars().all(|c| c.is_ascii_alphabetic()) || val.len() < 2 || val.len() > 8 {
                    return Err(format!("GEOIP 国家代码非法：{val}"));
                }
            }
            other => return Err(format!("不支持的自定义规则类型：{other}")),
        }
        let target = rule.target.trim();
        if target.is_empty() || target.contains('\n') || target.contains('\r') || target.contains(',') {
            return Err(format!("规则出站目标非法：{target}"));
        }
    }
    Ok(())
}

pub fn save_routing_config(ws: &Path, cfg: &RoutingConfig) -> Result<RoutingConfig, String> {
    validate_routing_config(cfg)?;
    let val = serde_json::to_value(cfg).map_err(|e| format!("serialize routing config failed: {e}"))?;
    atomic_write_json(&ws.join(ROUTING_FILE), &val)?;
    Ok(cfg.clone())
}

#[derive(Debug, Clone)]
struct ResolvedNode {
    id: String,
    group: String,
    protocol: String,
    endpoint: String,
    port: u16,
    sni: String,
    flow: String,
    reality_pub: String,
    short_id: String,
    skip_cert_verify: bool,
    server_pub: String,
    peer_ip: String,
    credential: String,
}

fn collect_resolved_nodes(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    device_id: Option<&str>,
) -> Result<Vec<ResolvedNode>, String> {
    let device: Option<DeviceRecord> = match device_id.map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
        Some(id) => {
            let found = load_devices(ws)
                .into_iter()
                .find(|d| d.id == id)
                .ok_or_else(|| format!("未找到设备 {id}。"))?;
            if found.status == "revoked" {
                return Err(format!("设备「{}」已吊销，无法导出配置。", found.name));
            }
            Some(found)
        }
        None => None,
    };

    let nodes_dir = ws.join("nodes");
    if !nodes_dir.is_dir() {
        return Err("当前工作区尚无可用节点。".to_string());
    }
    let mut dirs: Vec<_> = std::fs::read_dir(&nodes_dir)
        .map_err(|e| format!("读取节点目录失败: {e}"))?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    let scope = group_filter.map(str::trim).filter(|s| !s.is_empty() && *s != "all");
    let mut out = Vec::new();
    for entry in dirs {
        let Some(spec) = read_json_optional(&entry.path().join("spec.json")) else {
            continue;
        };
        let Some(node_id) = spec.get("node_id").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(dev) = device.as_ref() {
            if !dev.node_ids.iter().any(|n| n == node_id) {
                continue;
            }
        }
        let node_group = spec
            .get("group")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("未分组")
            .to_string();
        if let Some(target_group) = scope {
            if node_group != target_group {
                continue;
            }
        }
        let protocol = spec
            .get("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or("wireguard")
            .to_string();
        let default_port = match protocol.as_str() {
            "vless-reality" => 443,
            "hysteria2" => 8443,
            _ => 51820,
        };
        let port = spec
            .get("listen_port")
            .and_then(|v| v.as_u64())
            .unwrap_or(default_port) as u16;
        let credential = resolve_client_secret_for_node(store, &spec, node_id, &protocol, device.as_ref())?;
        let raw_peer_ip = device
            .as_ref()
            .and_then(|d| d.wg_ips.get(node_id).map(String::as_str))
            .or_else(|| spec.get("peer_address").and_then(|v| v.as_str()))
            .unwrap_or("10.0.0.2/32");
        let peer_ip = raw_peer_ip.split('/').next().unwrap_or("10.0.0.2").to_string();

        out.push(ResolvedNode {
            id: node_id.to_string(),
            group: node_group,
            protocol,
            endpoint: spec.get("endpoint").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            port,
            sni: spec.get("sni").and_then(|v| v.as_str()).unwrap_or("www.apple.com").to_string(),
            flow: spec.get("flow").and_then(|v| v.as_str()).unwrap_or("xtls-rprx-vision").to_string(),
            reality_pub: spec.get("reality_public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            short_id: spec.get("reality_short_id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            skip_cert_verify: spec.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(true),
            server_pub: spec.get("server_public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            peer_ip,
            credential,
        });
    }

    if out.is_empty() {
        return Err("没有可导出的节点配置。".to_string());
    }
    Ok(out)
}

fn yaml_quote(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

fn resolve_clash_target(
    raw_target: &str,
    has_auto: bool,
    group_names: &BTreeSet<String>,
    node_ids: &BTreeSet<String>,
) -> String {
    match raw_target.trim() {
        "DIRECT" => "DIRECT".to_string(),
        "REJECT" => "REJECT".to_string(),
        "Personal VPN" => "Personal VPN".to_string(),
        "AUTO" => {
            if has_auto {
                "自动测速".to_string()
            } else {
                "Personal VPN".to_string()
            }
        }
        other => {
            if let Some(g) = other.strip_prefix("group:") {
                if group_names.contains(g) {
                    return format!("分组 · {g}");
                }
            }
            if let Some(nid) = other.strip_prefix("node:") {
                if node_ids.contains(nid) {
                    return nid.to_string();
                }
            }
            if node_ids.contains(other) {
                return other.to_string();
            }
            "Personal VPN".to_string()
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClashRuntimeOverrides {
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub bind_address: String,
    pub mode: String,
    pub external_controller: Option<String>,
    pub secret: Option<String>,
    pub interface_name: Option<String>,
    pub tun_enabled: bool,
    pub tun_stack: String,
    pub tun_exclude_cidrs: Vec<String>,
}

/// Compiler 1: Clash Meta / Mihomo YAML
pub fn render_clash_yaml(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    strategy: Option<&str>,
    device_id: Option<&str>,
    routing_override: Option<&RoutingConfig>,
) -> Result<String, String> {
    render_clash_yaml_with_overrides(
        ws,
        store,
        group_filter,
        strategy,
        device_id,
        routing_override,
        None,
    )
}

pub fn render_clash_yaml_with_overrides(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    strategy: Option<&str>,
    device_id: Option<&str>,
    routing_override: Option<&RoutingConfig>,
    runtime_overrides: Option<&ClashRuntimeOverrides>,
) -> Result<String, String> {
    let nodes = collect_resolved_nodes(ws, store, group_filter, device_id)?;
    let routing = routing_override
        .cloned()
        .unwrap_or_else(|| load_routing_config(ws));
    validate_routing_config(&routing)?;

    let group_type = match strategy.unwrap_or("url-test") {
        "select" => "select",
        "fallback" => "fallback",
        _ => "url-test",
    };
    let has_auto = group_type != "select";

    let mut proxy_blocks = Vec::new();
    let mut proxy_names = Vec::new();
    let mut by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut node_id_set = BTreeSet::new();

    for n in &nodes {
        let quoted = yaml_quote(&n.id);
        node_id_set.insert(n.id.clone());
        by_group.entry(n.group.clone()).or_default().push(n.id.clone());
        proxy_names.push(format!("      - \"{quoted}\""));

        let block = match n.protocol.as_str() {
            "vless-reality" => format!(
                "  - name: \"{quoted}\"\n    type: vless\n    server: {}\n    port: {}\n    uuid: \"{}\"\n    network: tcp\n    tls: true\n    udp: true\n    flow: {}\n    servername: {}\n    client-fingerprint: chrome\n    reality-opts:\n      public-key: \"{}\"\n      short-id: \"{}\"",
                n.endpoint, n.port, n.credential, n.flow, n.sni, n.reality_pub, n.short_id
            ),
            "hysteria2" => format!(
                "  - name: \"{quoted}\"\n    type: hysteria2\n    server: {}\n    port: {}\n    password: \"{}\"\n    sni: {}\n    skip-cert-verify: {}",
                n.endpoint,
                n.port,
                yaml_quote(&n.credential),
                n.sni,
                n.skip_cert_verify
            ),
            _ => format!(
                "  - name: \"{quoted}\"\n    type: wireguard\n    server: {}\n    port: {}\n    ip: {}\n    public-key: \"{}\"\n    private-key: \"{}\"\n    mtu: 1420\n    udp: true\n    remote-dns-resolve: true\n    dns:\n      - 1.1.1.1\n      - 8.8.8.8",
                n.endpoint, n.port, n.peer_ip, n.server_pub, n.credential
            ),
        };
        proxy_blocks.push(block);
    }

    let group_names: BTreeSet<String> = by_group.keys().cloned().collect();
    let names_block = proxy_names.join("\n");

    let mut group_blocks = Vec::new();
    let mut main_choices = Vec::new();
    if has_auto {
        main_choices.push("      - \"自动测速\"".to_string());
    }
    for gname in &group_names {
        if by_group.len() > 1 {
            main_choices.push(format!("      - \"分组 · {}\"", yaml_quote(gname)));
        }
    }
    main_choices.extend(proxy_names.iter().cloned());
    main_choices.push("      - \"DIRECT\"".to_string());

    group_blocks.push(format!(
        "  - name: \"Personal VPN\"\n    type: select\n    proxies:\n{}",
        main_choices.join("\n")
    ));

    if has_auto {
        group_blocks.push(format!(
            "  - name: \"自动测速\"\n    type: {group_type}\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    tolerance: 50\n    proxies:\n{names_block}"
        ));
    }

    // Per-node-group sub-groups (when >1 group OR explicitly referenced by routing)
    let referenced_groups: BTreeSet<String> = routing
        .service_groups
        .iter()
        .filter(|s| s.enabled)
        .filter_map(|s| s.target.strip_prefix("group:").map(ToOwned::to_owned))
        .chain(
            routing
                .custom_rules
                .iter()
                .filter(|r| r.enabled)
                .filter_map(|r| r.target.strip_prefix("group:").map(ToOwned::to_owned)),
        )
        .collect();

    for (gname, members) in &by_group {
        if by_group.len() > 1 || referenced_groups.contains(gname) {
            let member_lines: Vec<String> = members
                .iter()
                .map(|m| format!("      - \"{}\"", yaml_quote(m)))
                .collect();
            let sub_type = if has_auto { group_type } else { "select" };
            let extra = if has_auto {
                "\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    tolerance: 50"
            } else {
                ""
            };
            group_blocks.push(format!(
                "  - name: \"分组 · {}\"\n    type: {sub_type}{extra}\n    proxies:\n{}",
                yaml_quote(gname),
                member_lines.join("\n")
            ));
        }
    }

    // Per-enabled service selector groups (for non-DIRECT/non-REJECT targets)
    let mut service_group_targets: BTreeMap<String, String> = BTreeMap::new();
    for sg in &routing.service_groups {
        if !sg.enabled {
            continue;
        }
        let resolved = resolve_clash_target(&sg.target, has_auto, &group_names, &node_id_set);
        if matches!(resolved.as_str(), "DIRECT" | "REJECT") {
            service_group_targets.insert(sg.id.clone(), resolved);
        } else {
            let mut choices = vec![format!("      - \"{}\"", yaml_quote(&resolved))];
            if resolved != "Personal VPN" {
                choices.push("      - \"Personal VPN\"".to_string());
            }
            if has_auto && resolved != "自动测速" {
                choices.push("      - \"自动测速\"".to_string());
            }
            for nid in &node_id_set {
                if nid != &resolved {
                    choices.push(format!("      - \"{}\"", yaml_quote(nid)));
                }
            }
            choices.push("      - \"DIRECT\"".to_string());
            group_blocks.push(format!(
                "  - name: \"{}\"\n    type: select\n    proxies:\n{}",
                yaml_quote(&sg.name),
                choices.join("\n")
            ));
            service_group_targets.insert(sg.id.clone(), sg.name.clone());
        }
    }

    // Build ordered Clash rules
    let mut rules = Vec::new();
    for cr in &routing.custom_rules {
        if !cr.enabled {
            continue;
        }
        let target = resolve_clash_target(&cr.target, has_auto, &group_names, &node_id_set);
        let suffix = if matches!(cr.rule_type.as_str(), "IP-CIDR" | "IP-CIDR6") {
            ",no-resolve"
        } else {
            ""
        };
        rules.push(format!("  - {},{},{}{suffix}", cr.rule_type, cr.value.trim(), target));
    }

    if routing.bypass_lan {
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
        ] {
            rules.push(format!("  - IP-CIDR,{cidr},DIRECT,no-resolve"));
        }
        for cidr6 in ["::1/128", "fc00::/7", "fe80::/10"] {
            rules.push(format!("  - IP-CIDR6,{cidr6},DIRECT,no-resolve"));
        }
        rules.push("  - DOMAIN-SUFFIX,local,DIRECT".to_string());
    }

    for sg in &routing.service_groups {
        if !sg.enabled {
            continue;
        }
        let target = service_group_targets
            .get(&sg.id)
            .map(String::as_str)
            .unwrap_or("Personal VPN");
        for d in &sg.domains {
            let clean = d.trim();
            if !clean.is_empty() {
                rules.push(format!("  - DOMAIN-SUFFIX,{clean},{target}"));
            }
        }
        for kw in &sg.keywords {
            let clean = kw.trim();
            if !clean.is_empty() {
                rules.push(format!("  - DOMAIN-KEYWORD,{clean},{target}"));
            }
        }
        for cidr in &sg.ip_cidrs {
            let clean = cidr.trim();
            if !clean.is_empty() {
                let kind = if clean.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
                rules.push(format!("  - {kind},{clean},{target},no-resolve"));
            }
        }
    }

    if routing.bypass_cn {
        rules.push("  - DOMAIN-SUFFIX,cn,DIRECT".to_string());
        // Never add `,no-resolve` to GEOIP,CN so domestic .com domains (e.g. baidu.com, miui.com, bilibili.com)
        // resolve via domestic DNS and hit DIRECT instead of falling through to MATCH -> proxy.
        rules.push("  - GEOIP,CN,DIRECT".to_string());
    }

    rules.push(format!("  - MATCH,{}", routing.final_action));

    let force_fake_ip = runtime_overrides.map(|o| o.tun_enabled).unwrap_or(false);
    let effective_dns_mode = if force_fake_ip {
        "fake-ip"
    } else {
        routing.dns_mode.as_str()
    };
    let dns_block = format!(
        "dns:\n  enable: true\n  enhanced-mode: {effective_dns_mode}\n  fake-ip-range: 198.19.0.1/16\n  default-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29\n  proxy-server-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29\n  nameserver:\n    - 223.5.5.5\n    - 119.29.29.29\n    - https://dns.alidns.com/dns-query\n    - https://doh.pub/dns-query\n"
    );

    let tun_block = if let Some(ov) = runtime_overrides {
        let enable_val = ov.tun_enabled;
        let stack = match ov.tun_stack.as_str() {
            "system" => "system",
            "gvisor" => "gvisor",
            _ => "mixed",
        };
        let auto_detect = ov
            .interface_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none();
        let mut block = format!(
            "tun:\n  enable: {enable_val}\n  stack: {stack}\n  device: KestrelTun\n  inet4-address:\n    - 198.19.0.1/30\n  auto-route: true\n  auto-detect-interface: {auto_detect}\n  strict-route: true\n  dns-hijack:\n    - any:53\n"
        );
        if !ov.tun_exclude_cidrs.is_empty() {
            block.push_str("  route-exclude-address:\n");
            for cidr in &ov.tun_exclude_cidrs {
                let clean = cidr.trim();
                if !clean.is_empty() {
                    block.push_str(&format!("    - \"{clean}\"\n"));
                }
            }
        }
        block
    } else {
        String::new()
    };

    let mixed_port = runtime_overrides.map(|o| o.mixed_port).unwrap_or(7890);
    let allow_lan = runtime_overrides.map(|o| o.allow_lan).unwrap_or(false);
    let mode = runtime_overrides
        .map(|o| match o.mode.as_str() {
            "global" => "global",
            "direct" => "direct",
            _ => "rule",
        })
        .unwrap_or("rule");
    let mut header = String::new();
    if let Some(ov) = runtime_overrides {
        if let Some(iface) = ov.interface_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            header.push_str(&format!("interface-name: \"{}\"\n", yaml_quote(iface)));
        }
    }
    header.push_str(&format!(
        "mixed-port: {mixed_port}\nallow-lan: {allow_lan}\n"
    ));
    if let Some(ov) = runtime_overrides {
        let bind = if ov.allow_lan { "*" } else { ov.bind_address.as_str() };
        header.push_str(&format!("bind-address: \"{}\"\n", yaml_quote(bind)));
    }
    header.push_str(&format!(
        "mode: {mode}\nlog-level: info\nipv6: false\nunified-delay: true\n"
    ));
    if let Some(ov) = runtime_overrides {
        if let Some(ctrl) = &ov.external_controller {
            header.push_str(&format!(
                "external-controller: \"{}\"\n",
                yaml_quote(ctrl)
            ));
        }
        if let Some(sec) = &ov.secret {
            header.push_str(&format!("secret: \"{}\"\n", yaml_quote(sec)));
        }
    }

    Ok(format!(
        "{header}{dns_block}{tun_block}proxies:\n{}\nproxy-groups:\n{}\nrules:\n{}\n",
        proxy_blocks.join("\n"),
        group_blocks.join("\n"),
        rules.join("\n")
    ))
}

fn resolve_singbox_target(
    raw_target: &str,
    has_auto: bool,
    group_names: &BTreeSet<String>,
    node_ids: &BTreeSet<String>,
) -> String {
    match raw_target.trim() {
        "DIRECT" => "direct".to_string(),
        "REJECT" => "REJECT".to_string(),
        "Personal VPN" => "Personal VPN".to_string(),
        "AUTO" => {
            if has_auto {
                "auto".to_string()
            } else {
                "Personal VPN".to_string()
            }
        }
        other => {
            if let Some(g) = other.strip_prefix("group:") {
                if group_names.contains(g) {
                    return format!("group-{g}");
                }
            }
            if let Some(nid) = other.strip_prefix("node:") {
                if node_ids.contains(nid) {
                    return nid.to_string();
                }
            }
            if node_ids.contains(other) {
                return other.to_string();
            }
            "Personal VPN".to_string()
        }
    }
}

/// Compiler 2: sing-box 1.14.5 JSON (modern route action syntax, zero deprecated block/dns outbounds)
pub fn render_singbox_json(
    ws: &Path,
    store: &LocalSecretStore,
    group_filter: Option<&str>,
    strategy: Option<&str>,
    device_id: Option<&str>,
    routing_override: Option<&RoutingConfig>,
) -> Result<String, String> {
    let nodes = collect_resolved_nodes(ws, store, group_filter, device_id)?;
    let routing = routing_override
        .cloned()
        .unwrap_or_else(|| load_routing_config(ws));
    validate_routing_config(&routing)?;

    let has_auto = strategy.unwrap_or("url-test") != "select";
    let mut node_tags = Vec::new();
    let mut node_id_set = BTreeSet::new();
    let mut by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut node_outbounds = Vec::new();

    for n in &nodes {
        node_tags.push(n.id.clone());
        node_id_set.insert(n.id.clone());
        by_group.entry(n.group.clone()).or_default().push(n.id.clone());

        let ob = match n.protocol.as_str() {
            "vless-reality" => {
                let mut obj = json!({
                    "type": "vless",
                    "tag": n.id,
                    "server": n.endpoint,
                    "server_port": n.port,
                    "uuid": n.credential,
                    "tls": {
                        "enabled": true,
                        "server_name": n.sni,
                        "utls": {
                            "enabled": true,
                            "fingerprint": "chrome"
                        },
                        "reality": {
                            "enabled": true,
                            "public_key": n.reality_pub,
                            "short_id": n.short_id
                        }
                    }
                });
                if !n.flow.is_empty() {
                    obj["flow"] = json!(n.flow);
                }
                obj
            }
            "hysteria2" => json!({
                "type": "hysteria2",
                "tag": n.id,
                "server": n.endpoint,
                "server_port": n.port,
                "password": n.credential,
                "tls": {
                    "enabled": true,
                    "server_name": n.sni,
                    "insecure": n.skip_cert_verify
                }
            }),
            _ => json!({
                "type": "wireguard",
                "tag": n.id,
                "server": n.endpoint,
                "server_port": n.port,
                "local_address": [format!("{}/32", n.peer_ip)],
                "private_key": n.credential,
                "peer_public_key": n.server_pub,
                "mtu": 1420
            }),
        };
        node_outbounds.push(ob);
    }

    let group_names: BTreeSet<String> = by_group.keys().cloned().collect();
    let mut outbounds = Vec::new();

    let mut main_list = Vec::new();
    if has_auto {
        main_list.push("auto".to_string());
    }
    if by_group.len() > 1 {
        for g in &group_names {
            main_list.push(format!("group-{g}"));
        }
    }
    main_list.extend(node_tags.iter().cloned());
    main_list.push("direct".to_string());

    outbounds.push(json!({
        "type": "selector",
        "tag": "Personal VPN",
        "outbounds": main_list,
        "default": if has_auto { "auto" } else { node_tags[0].as_str() }
    }));

    if has_auto {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto",
            "outbounds": node_tags,
            "url": "https://www.google.com/generate_204",
            "interval": "5m",
            "tolerance": 50
        }));
    }

    for (gname, members) in &by_group {
        if by_group.len() > 1 {
            outbounds.push(json!({
                "type": if has_auto { "urltest" } else { "selector" },
                "tag": format!("group-{gname}"),
                "outbounds": members
            }));
        }
    }

    // Per-service selector outbounds
    let mut service_tags: BTreeMap<String, String> = BTreeMap::new();
    for sg in &routing.service_groups {
        if !sg.enabled {
            continue;
        }
        let resolved = resolve_singbox_target(&sg.target, has_auto, &group_names, &node_id_set);
        if resolved == "direct" || resolved == "REJECT" {
            service_tags.insert(sg.id.clone(), resolved);
        } else {
            let mut choices = vec![resolved.clone()];
            if resolved != "Personal VPN" {
                choices.push("Personal VPN".to_string());
            }
            if has_auto && resolved != "auto" {
                choices.push("auto".to_string());
            }
            choices.push("direct".to_string());
            outbounds.push(json!({
                "type": "selector",
                "tag": sg.name,
                "outbounds": choices,
                "default": resolved
            }));
            service_tags.insert(sg.id.clone(), sg.name.clone());
        }
    }

    outbounds.extend(node_outbounds);
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    // Build sing-box 1.14.5 route.rules
    let mut rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];

    for cr in &routing.custom_rules {
        if !cr.enabled {
            continue;
        }
        let target = resolve_singbox_target(&cr.target, has_auto, &group_names, &node_id_set);
        let mut r = serde_json::Map::new();
        match cr.rule_type.as_str() {
            "DOMAIN" => {
                r.insert("domain".to_string(), json!([cr.value.trim()]));
            }
            "DOMAIN-SUFFIX" => {
                r.insert("domain_suffix".to_string(), json!([cr.value.trim()]));
            }
            "DOMAIN-KEYWORD" => {
                r.insert("domain_keyword".to_string(), json!([cr.value.trim()]));
            }
            "IP-CIDR" | "IP-CIDR6" => {
                r.insert("ip_cidr".to_string(), json!([cr.value.trim()]));
            }
            "GEOIP" => {
                // sing-box 1.12+ removed built-in geoip db; map CN to common suffix fallback or note rule_set
                if cr.value.trim().eq_ignore_ascii_case("cn") {
                    r.insert("domain_suffix".to_string(), json!(["cn"]));
                } else {
                    continue;
                }
            }
            _ => continue,
        }
        if target == "REJECT" {
            r.insert("action".to_string(), json!("reject"));
        } else {
            r.insert("outbound".to_string(), json!(target));
        }
        rules.push(Value::Object(r));
    }

    if routing.bypass_lan {
        rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
        rules.push(json!({ "domain_suffix": ["local"], "outbound": "direct" }));
    }

    for sg in &routing.service_groups {
        if !sg.enabled {
            continue;
        }
        let target = service_tags
            .get(&sg.id)
            .map(String::as_str)
            .unwrap_or("Personal VPN");
        let mut r = serde_json::Map::new();
        if !sg.domains.is_empty() {
            r.insert("domain_suffix".to_string(), json!(sg.domains));
        }
        if !sg.keywords.is_empty() {
            r.insert("domain_keyword".to_string(), json!(sg.keywords));
        }
        if !sg.ip_cidrs.is_empty() {
            r.insert("ip_cidr".to_string(), json!(sg.ip_cidrs));
        }
        if r.is_empty() {
            continue;
        }
        if target == "REJECT" {
            r.insert("action".to_string(), json!("reject"));
        } else {
            r.insert("outbound".to_string(), json!(target));
        }
        rules.push(Value::Object(r));
    }

    if routing.bypass_cn {
        rules.push(json!({ "domain_suffix": ["cn"], "outbound": "direct" }));
    }

    let final_tag = if routing.final_action == "DIRECT" {
        "direct"
    } else {
        "Personal VPN"
    };

    let doc = json!({
        "log": { "level": "warn", "timestamp": true },
        "dns": {
            "servers": [
                { "tag": "dns-remote", "type": "https", "server": "1.1.1.1" },
                { "tag": "dns-local", "type": "udp", "server": "223.5.5.5" }
            ],
            "final": "dns-remote"
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 7890
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": final_tag,
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-local"
        }
    });

    serde_json::to_string_pretty(&doc).map_err(|e| format!("serialize sing-box json failed: {e}"))
}

fn map_shadowrocket_target(raw_target: &str) -> &'static str {
    match raw_target.trim() {
        "DIRECT" => "DIRECT",
        "REJECT" => "REJECT",
        _ => "PROXY",
    }
}

/// Compiler 3: Shadowrocket .conf configuration (General + Rule sections)
pub fn render_shadowrocket_conf(
    ws: &Path,
    routing_override: Option<&RoutingConfig>,
) -> Result<String, String> {
    let routing = routing_override
        .cloned()
        .unwrap_or_else(|| load_routing_config(ws));
    validate_routing_config(&routing)?;

    let mut lines = vec![
        "# Kestrel Crossing Shadowrocket Routing Profile".to_string(),
        format!("# Preset: {}", routing.preset),
        "".to_string(),
        "[General]".to_string(),
        "bypass-system = true".to_string(),
        "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 127.0.0.1, localhost, *.local".to_string(),
        "bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16".to_string(),
        "dns-server = 223.5.5.5, 119.29.29.29, 1.1.1.1".to_string(),
        "ipv6 = false".to_string(),
        "".to_string(),
        "[Rule]".to_string(),
    ];

    if !routing.custom_rules.is_empty() {
        lines.push("# Custom Rules".to_string());
        for cr in &routing.custom_rules {
            if !cr.enabled {
                continue;
            }
            let target = map_shadowrocket_target(&cr.target);
            let suffix = if matches!(cr.rule_type.as_str(), "IP-CIDR" | "IP-CIDR6") {
                ",no-resolve"
            } else {
                ""
            };
            lines.push(format!("{},{},{}{suffix}", cr.rule_type, cr.value.trim(), target));
        }
    }

    if routing.bypass_lan {
        lines.push("# LAN Direct".to_string());
        for cidr in ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"] {
            lines.push(format!("IP-CIDR,{cidr},DIRECT,no-resolve"));
        }
        lines.push("DOMAIN-SUFFIX,local,DIRECT".to_string());
    }

    for sg in &routing.service_groups {
        if !sg.enabled {
            continue;
        }
        let target = map_shadowrocket_target(&sg.target);
        lines.push(format!("# Service Group: {} (target={} -> {target})", sg.name, sg.target));
        for d in &sg.domains {
            let clean = d.trim();
            if !clean.is_empty() {
                lines.push(format!("DOMAIN-SUFFIX,{clean},{target}"));
            }
        }
        for kw in &sg.keywords {
            let clean = kw.trim();
            if !clean.is_empty() {
                lines.push(format!("DOMAIN-KEYWORD,{clean},{target}"));
            }
        }
        for cidr in &sg.ip_cidrs {
            let clean = cidr.trim();
            if !clean.is_empty() {
                let kind = if clean.contains(':') { "IP-CIDR6" } else { "IP-CIDR" };
                lines.push(format!("{kind},{clean},{target},no-resolve"));
            }
        }
    }

    if routing.bypass_cn {
        lines.push("# China Direct".to_string());
        lines.push("DOMAIN-SUFFIX,cn,DIRECT".to_string());
        lines.push("GEOIP,CN,DIRECT".to_string());
    }

    let final_sr = if routing.final_action == "DIRECT" {
        "DIRECT"
    } else {
        "PROXY"
    };
    lines.push(format!("FINAL,{final_sr}"));
    lines.push(String::new());
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{create_node_in_workspace, CreateNodePayload};
    use std::path::PathBuf;
    use uuid::Uuid;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pvm-routing-test-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[cfg(windows)]
    #[test]
    fn test_routing_three_client_compilers_and_validation() {
        let ws = temp_dir("ws");
        let sec = temp_dir("sec");
        let store = LocalSecretStore::new(&sec);

        for (name, proto, ip, group) in [
            ("us-ai-01", "vless-reality", "198.51.100.21", "AI专线"),
            ("jp-main-01", "hysteria2", "198.51.100.22", "日常"),
        ] {
            create_node_in_workspace(
                &ws,
                &store,
                &CreateNodePayload {
                    name: name.to_string(),
                    protocol: proto.to_string(),
                    ip: ip.to_string(),
                    port: None,
                    sni: None,
                    provider: Some("manual".to_string()),
                    region: None,
                    group: Some(group.to_string()),
                    ssh_user: None,
                    ssh_port: None,
                    ssh_auth_mode: None,
                    ssh_key_path: None,
                    ssh_password: None,
                    host_key: None,
                },
            )
            .expect("create node");
        }

        let mut cfg = preset_routing_config("ai-streaming");
        cfg.service_groups[0].target = "group:AI专线".to_string();
        cfg.custom_rules.push(CustomRuleEntry {
            id: "r-1".to_string(),
            rule_type: "DOMAIN-SUFFIX".to_string(),
            value: "corp.example.internal".to_string(),
            target: "DIRECT".to_string(),
            enabled: true,
            note: "Internal".to_string(),
        });
        save_routing_config(&ws, &cfg).expect("save routing");

        // 1. Clash Meta YAML
        let yaml = render_clash_yaml(&ws, &store, None, Some("url-test"), None, None).expect("clash yaml");
        assert!(yaml.contains("unified-delay: true"));
        assert!(yaml.contains("DOMAIN-SUFFIX,corp.example.internal,DIRECT"));
        assert!(yaml.contains("name: \"AI 服务\""));
        assert!(yaml.contains("分组 · AI专线"));
        assert!(yaml.contains("  - GEOIP,CN,DIRECT\n"));
        assert!(!yaml.contains("GEOIP,CN,DIRECT,no-resolve"));
        assert!(yaml.contains("MATCH,Personal VPN"));

        // 2. sing-box 1.14.5 JSON
        let sb_raw = render_singbox_json(&ws, &store, None, Some("url-test"), None, None).expect("singbox json");
        let sb: Value = serde_json::from_str(&sb_raw).expect("valid sing-box json");
        assert_eq!(sb["route"]["final"].as_str(), Some("Personal VPN"));
        assert!(sb["route"]["rules"].as_array().unwrap().iter().any(|r| r["action"] == "reject"));
        assert!(sb["route"]["rules"].as_array().unwrap().iter().any(|r| r["ip_is_private"] == true));
        assert!(sb["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "us-ai-01" && o["type"] == "vless"));
        assert!(sb["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "jp-main-01" && o["type"] == "hysteria2"));

        // 3. Shadowrocket .conf
        let sr = render_shadowrocket_conf(&ws, None).expect("shadowrocket conf");
        assert!(sr.contains("[General]"));
        assert!(sr.contains("[Rule]"));
        assert!(sr.contains("DOMAIN-SUFFIX,corp.example.internal,DIRECT"));
        assert!(sr.contains("DOMAIN-SUFFIX,openai.com,PROXY"));
        assert!(sr.contains("GEOIP,CN,DIRECT"));
        assert!(sr.contains("FINAL,PROXY"));

        // 4. Invalid CIDR rejected
        let mut bad = cfg.clone();
        bad.custom_rules.push(CustomRuleEntry {
            id: "bad".into(),
            rule_type: "IP-CIDR".into(),
            value: "999.1.1.1/99".into(),
            target: "DIRECT".into(),
            enabled: true,
            note: String::new(),
        });
        assert!(validate_routing_config(&bad).is_err());

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&sec);
    }
}
