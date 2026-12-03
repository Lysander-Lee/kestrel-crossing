import { Check, ChevronDown, Fingerprint, Plus, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { PillSelect } from "../components/PillSelect";
import { FlagIcon } from "../components/RegionBadge";
import { Locale, translate } from "../i18n";
import { apiJson } from "../lib/api";
import { formatGroupLabel, getNodeGroups, PRESET_GROUPS, resolveRegionMeta } from "../lib/region";
import { IpLookupResult, DiscoveredDeployment, NodeItem, NodeProtocol, SshAuthMode, ToastTone } from "../types/api";

export interface NodeFormSubmit {
  editingNodeId: string | null;
  protocol: NodeProtocol;
  name: string;
  ip: string;
  provider: string;
  region: string;
  sshAuthMode: SshAuthMode;
  sshUser: string;
  sshPort: number;
  sshKeyPath: string;
  sshPassword: string;
  port: number;
  sni: string;
  sourceCidr: string;
  group: string;
  hostKey: string;
  hostFp: string;
  snat: boolean;
  joinExisting?: boolean;
  forceReplace?: boolean;
  realityPublicKey?: string;
  realityShortId?: string;
  flow?: string;
  serverPublicKey?: string;
  serverAddress?: string;
  usedWgIps?: string[];
  initialObservation?: Record<string, unknown>;
}

interface NodeModalProps {
  open: boolean;
  editingNode: NodeItem | null;
  nodes: NodeItem[];
  customGroups: string[];
  defaultGroup: string;
  apiMode: boolean;
  cachedAuthCommand: string;
  lang: Locale;
  onCacheAuthCommand: (cmd: string, sshKeyPath?: string) => void;
  onAddCustomGroup: (name: string) => void;
  onToast: (msg: string, tone?: ToastTone) => void;
  onLog: (level: string, source: string, msg: string) => void;
  onClose: () => void;
  onSave: (data: NodeFormSubmit) => Promise<void> | void;
}

export function NodeModal({
  open,
  editingNode,
  nodes,
  customGroups,
  defaultGroup,
  apiMode,
  cachedAuthCommand,
  lang,
  onCacheAuthCommand,
  onAddCustomGroup,
  onToast,
  onLog,
  onClose,
  onSave,
}: NodeModalProps) {
  const [protocol, setProtocol] = useState<NodeProtocol>("vless-reality");
  const [name, setName] = useState("");
  const [ip, setIp] = useState("");
  const [provider, setProvider] = useState("");
  const [region, setRegion] = useState("");
  const [countryHint, setCountryHint] = useState("");
  const [sshAuthMode, setSshAuthMode] = useState<SshAuthMode>("managed-key");
  const [sshUser, setSshUser] = useState("pvm");
  const [customSshUser, setCustomSshUser] = useState("root");
  const [sshPort, setSshPort] = useState(22);
  const [sshKeyPath, setSshKeyPath] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [port, setPort] = useState(443);
  const [sni, setSni] = useState("www.apple.com");
  const [sourceCidr, setSourceCidr] = useState("0.0.0.0/0");
  const [group, setGroup] = useState("主力");
  const [hostKey, setHostKey] = useState("");
  const [hostFp, setHostFp] = useState("");
  const [snat, setSnat] = useState(true);

  const [groupMenuOpen, setGroupMenuOpen] = useState(false);
  const [newGroupOpen, setNewGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [ipLoading, setIpLoading] = useState(false);
  const [sshProbing, setSshProbing] = useState(false);
  const [scanningHostKey, setScanningHostKey] = useState(false);
  const [saving, setSaving] = useState(false);
  const [discovered, setDiscovered] = useState<DiscoveredDeployment | null>(null);
  const [joinExisting, setJoinExisting] = useState(false);
  const [forceReplace, setForceReplace] = useState(false);

  const lastLookedUpIpRef = useRef("");
  const groupDropdownRef = useRef<HTMLDivElement>(null);

  const allGroupOptions = (() => {
    const seen = new Set<string>();
    for (const g of getNodeGroups(nodes)) {
      if (g.name !== "未分组") seen.add(g.name);
    }
    for (const g of customGroups) {
      const clean = g.trim();
      if (clean && clean !== "未分组") seen.add(clean);
    }
    return Array.from(seen).sort((a, b) => {
      const ia = PRESET_GROUPS.indexOf(a);
      const ib = PRESET_GROUPS.indexOf(b);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.localeCompare(b, "zh-CN");
    });
  })();

  useEffect(() => {
    if (!open) return;
    setGroupMenuOpen(false);
    setNewGroupOpen(false);
    setNewGroupName("");
    setSshPassword("");
    setDiscovered(null);
    setJoinExisting(false);
    setForceReplace(false);
    if (editingNode) {
      const proto = (editingNode.protocol as NodeProtocol) || "wireguard";
      const inferredMode: SshAuthMode =
        editingNode.sshAuthMode ||
        (editingNode.hasSshPassword
          ? "password"
          : editingNode.sshKeyPath
            ? "custom-key"
            : "managed-key");
      const customU = editingNode.sshUser && editingNode.sshUser !== "pvm" ? editingNode.sshUser : "root";
      setProtocol(proto);
      setName(editingNode.name);
      setIp(editingNode.ip);
      lastLookedUpIpRef.current = editingNode.ip || "";
      setProvider(editingNode.provider || "");
      setCountryHint(editingNode.countryCode || "");
      setRegion(resolveRegionMeta(editingNode.region, editingNode.countryCode, lang).label);
      setCustomSshUser(customU);
      setSshAuthMode(inferredMode);
      setSshUser(inferredMode === "managed-key" ? "pvm" : customU);
      setSshPort(editingNode.sshPort || 22);
      setSshKeyPath(editingNode.sshKeyPath || "");
      setPort(editingNode.port || 51820);
      setSni(
        editingNode.sni ||
          (proto === "vless-reality" ? "www.apple.com" : proto === "hysteria2" ? "bing.com" : "")
      );
      setSourceCidr(editingNode.sourceCidr || "0.0.0.0/0");
      setGroup((editingNode.group || "").trim() || "未分组");
      setHostKey(editingNode.hostKey || "");
      setHostFp(editingNode.hostFp || "");
      setSnat(Boolean(editingNode.snat));
    } else {
      lastLookedUpIpRef.current = "";
      setProtocol("vless-reality");
      setName("");
      setIp("");
      setProvider("");
      setRegion("");
      setCountryHint("");
      setCustomSshUser("root");
      setSshAuthMode("managed-key");
      setSshUser("pvm");
      setSshPort(22);
      setSshKeyPath("");
      setPort(443);
      setSni("www.apple.com");
      setSourceCidr("0.0.0.0/0");
      const initGrp = defaultGroup || allGroupOptions[0] || "未分组";
      setGroup(initGrp);
      setHostKey("");
      setHostFp("");
      setSnat(true);
    }
  }, [open, editingNode]);

  useEffect(() => {
    if (!open || sshAuthMode !== "managed-key" || cachedAuthCommand) return;
    if (apiMode) {
      apiJson<{ auth_command?: string; private_key_path?: string }>("/api/v1/settings/generate-ssh-key", {
        method: "POST",
        body: {},
      })
        .then((res) => {
          onCacheAuthCommand(res.auth_command || "", res.private_key_path);
        })
        .catch(() => {});
    } else {
      const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthDemoOperatorKey0000000000000001 personal-vpn-manager";
      const cmd = `sudo sh -c 'id -u pvm >/dev/null 2>&1 || useradd -m -s /bin/bash pvm; mkdir -p /home/pvm/.ssh && chmod 700 /home/pvm/.ssh && (grep -qxF "${pub}" /home/pvm/.ssh/authorized_keys 2>/dev/null || echo "${pub}" >> /home/pvm/.ssh/authorized_keys) && chmod 600 /home/pvm/.ssh/authorized_keys && chown -R pvm:pvm /home/pvm/.ssh && echo "pvm ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/pvm && chmod 440 /etc/sudoers.d/pvm && visudo -cf /etc/sudoers.d/pvm >/dev/null && echo PVM_SSH_READY:pvm'`;
      onCacheAuthCommand(cmd);
    }
  }, [open, sshAuthMode, cachedAuthCommand, apiMode, onCacheAuthCommand]);

  useEffect(() => {
    if (!groupMenuOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (groupDropdownRef.current && !groupDropdownRef.current.contains(e.target as Node)) {
        setGroupMenuOpen(false);
      }
    };
    document.addEventListener("click", onDocClick);
    return () => document.removeEventListener("click", onDocClick);
  }, [groupMenuOpen]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const isValidHostOrIp = (raw: string): boolean => {
    if (!raw || /\s/.test(raw)) return false;
    if (/^\d+(\.\d+)*$/.test(raw)) {
      const parts = raw.split(".");
      if (parts.length !== 4) return false;
      return parts.every((p) => {
        if (!/^\d{1,3}$/.test(p)) return false;
        const n = Number(p);
        return n >= 0 && n <= 255;
      });
    }
    if (raw.includes(":")) {
      return /^[0-9a-fA-F:]+$/.test(raw) && raw.split(":").length >= 3;
    }
    return /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(
      raw
    );
  };

  const handleFillExample = () => {
    if (editingNode) return;
    setName("sg-vultr-01");
    setIp("198.51.100.42");
    setProvider("vultr");
    setRegion(lang === "en-US" ? "Singapore" : "新加坡");
    setCountryHint("SG");
  };

  const handleProtocolSelect = (nextProto: NodeProtocol) => {
    if (editingNode) return;
    setProtocol(nextProto);
    setPort(nextProto === "vless-reality" ? 443 : nextProto === "hysteria2" ? 8443 : 51820);
    if (nextProto !== "wireguard") {
      setSni(nextProto === "vless-reality" ? "www.apple.com" : "bing.com");
    }
  };

  const handleAuthModeSelect = (nextMode: SshAuthMode) => {
    if (sshAuthMode !== "managed-key" && sshUser.trim() && sshUser.trim() !== "pvm") {
      setCustomSshUser(sshUser.trim());
    }
    setSshAuthMode(nextMode);
    if (nextMode === "managed-key") {
      setSshUser("pvm");
    } else if (!sshUser.trim() || sshUser.trim() === "pvm") {
      setSshUser(customSshUser || "root");
    }
  };

  const lookupIp = async (silent: boolean) => {
    const cleanIp = ip.trim();
    if (!cleanIp) {
      if (!silent) onToast("请先输入公网 IPv4 地址", "warn");
      return;
    }
    if (ipLoading) return;
    setIpLoading(true);
    try {
      let info: IpLookupResult;
      if (apiMode) {
        info = await apiJson<IpLookupResult>("/api/v1/nodes/lookup-ip", {
          method: "POST",
          body: { ip: cleanIp },
        });
      } else {
        const isSynth = /^(10\.|127\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(
          cleanIp
        );
        info = isSynth
          ? {
              ip: cleanIp,
              is_public: false,
              provider: "manual",
              region: "本地测试",
              country_code: "XX",
              suggested_name: `lab-node-${cleanIp.split(".").pop()}`,
            }
          : {
              ip: cleanIp,
              is_public: true,
              provider: "vultr",
              region: "新加坡",
              country_code: "SG",
              suggested_name: "sg-vultr-01",
            };
      }
      lastLookedUpIpRef.current = cleanIp;
      setProvider(info.provider || "");
      setRegion(info.region || "");
      setCountryHint(info.country_code || "");
      if (!editingNode && !name.trim() && info.suggested_name) {
        setName(info.suggested_name);
      }
      if (!editingNode && sshAuthMode !== "managed-key" && info.suggested_ssh_user) {
        setSshUser(info.suggested_ssh_user);
      }
    } catch (err) {
      if (!silent) {
        onToast((err as Error)?.message || "IP 归属识别失败，请手动填写", "warn");
      }
    } finally {
      setIpLoading(false);
    }
  };

  const handleProbeSsh = async () => {
    const cleanIp = ip.trim();
    if (!cleanIp) {
      onToast("请先输入公网 IPv4 地址", "warn");
      return;
    }
    setSshProbing(true);
    try {
      if (apiMode) {
        const res = await apiJson<{
          ssh_user?: string;
          has_sudo?: boolean;
          host_key?: string;
          fingerprint?: string;
          discovered?: DiscoveredDeployment | null;
        }>("/api/v1/nodes/probe-ssh", {
          method: "POST",
          body: {
            ip: cleanIp,
            node_id: editingNode?.id || undefined,
            ssh_port: Number(sshPort) || 22,
            ssh_auth_mode: sshAuthMode,
            ssh_user: (sshAuthMode === "managed-key" ? "pvm" : sshUser.trim()) || undefined,
            host_key: hostKey.trim() || undefined,
            identity_file: sshAuthMode === "custom-key" ? sshKeyPath.trim() || undefined : undefined,
            ssh_password: sshAuthMode === "password" ? sshPassword || undefined : undefined,
          },
        });
        if (res.ssh_user && sshAuthMode !== "managed-key") {
          setSshUser(res.ssh_user);
        }
        if (!hostKey.trim() && res.host_key) {
          setHostKey(res.host_key);
          setHostFp(res.fingerprint || "");
        }
        if (!editingNode && res.discovered) {
          const dep = res.discovered;
          setDiscovered(dep);
          setJoinExisting(true);
          setForceReplace(false);
          if (dep.protocol === "vless-reality" || dep.protocol === "hysteria2" || dep.protocol === "wireguard") {
            setProtocol(dep.protocol);
          }
          if (dep.listen_port) setPort(dep.listen_port);
          if (dep.sni !== undefined) setSni(dep.sni || "");
          if (dep.source_cidr) setSourceCidr(dep.source_cidr);
          if (typeof dep.ipv4_egress === "boolean") setSnat(dep.ipv4_egress);
          onToast(
            `SSH 探测成功：发现现网 ${dep.protocol} 部署（已自动回填配置，将以增量加入模式接入）`,
            "accent"
          );
        } else if (res.has_sudo) {
          onToast(`SSH 探测成功：${res.ssh_user}（具备免密 sudo）`, "ok");
        } else {
          onToast(`已匹配用户 ${res.ssh_user}，但该用户尚无免密 sudo 权限`, "warn");
        }
      } else {
        const chosen = (sshAuthMode === "managed-key" ? "pvm" : sshUser.trim()) || "root";
        setSshUser(chosen);
        const demoDisc: DiscoveredDeployment = {
          protocol: "vless-reality",
          listen_port: 443,
          sni: "www.apple.com",
          source_cidr: "0.0.0.0/0",
          reality_public_key: "9vK3mP2vR8nQ4wT7yL1cB6zJ5hF0dG3sA",
          reality_short_id: "a1b2c3d4",
          flow: "xtls-rprx-vision",
          schema: 2,
          remote_node_id: "sg-office-02",
          controller_count: 1,
          controllers: [
            {
              id: "ctrl-office-demo",
              label: "MacBook-Pro-Office",
              nodeId: "sg-office-02",
              updatedAt: 1796316800,
              isSelf: false,
              credentialCount: 1,
              credentials: [
                { id: "ctrl-office-demo", name: "MacBook-Pro-Office (本机)", kind: "controller" },
              ],
            },
          ],
        };
        setDiscovered(demoDisc);
        setJoinExisting(true);
        setProtocol("vless-reality");
        setPort(443);
        setSni("www.apple.com");
        onToast(`演示探测成功：${chosen}（发现现网 vless-reality 部署，已自动回填）`, "accent");
      }
    } catch (err) {
      onToast((err as Error)?.message || "SSH 用户名探测失败", "danger");
    } finally {
      setSshProbing(false);
    }
  };

  const handleScanHostKey = async () => {
    const cleanIp = ip.trim();
    const sPort = Number(sshPort) || 22;
    if (apiMode) {
      if (!cleanIp) {
        onToast("请先输入公网 IPv4 地址", "warn");
        return;
      }
      setScanningHostKey(true);
      try {
        const res = await apiJson<{ host_key?: string; fingerprint?: string }>("/api/v1/nodes/scan-host-key", {
          method: "POST",
          body: { ip: cleanIp, ssh_port: sPort },
        });
        setHostKey(res.host_key || "");
        setHostFp(res.fingerprint || "");
        onToast("已抓取 SSH Ed25519 主机指纹", "accent");
      } catch (err) {
        onToast((err as Error)?.message || "抓取 SSH 主机指纹失败", "danger");
      } finally {
        setScanningHostKey(false);
      }
      return;
    }
    const targetIp = cleanIp || "198.51.100.42";
    const suffix = targetIp.replace(/[^0-9]/g, "").slice(-4).padStart(4, "0");
    setHostKey(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthScannedHostKey${suffix}`);
    setHostFp(`SHA256:SynthEd25519Fingerprint${suffix}DemoHash9xK2`);
    onLog("INFO", "ssh", `已抓取 ${targetIp}:${sPort} 的 Ed25519 主机公钥指纹`);
    onToast("已填充 SSH Ed25519 主机指纹", "accent");
  };

  const handleCopyAuthCmd = () => {
    if (!cachedAuthCommand) return;
    navigator.clipboard?.writeText(cachedAuthCommand).then(() => onToast("已复制授权命令", "ok")).catch(() => {});
  };

  const handleConfirmNewGroup = () => {
    const trimmed = newGroupName.trim();
    if (!trimmed || trimmed === "__new__") {
      onToast("请输入新分组名称", "warn");
      return;
    }
    if (trimmed !== "未分组") onAddCustomGroup(trimmed);
    setGroup(trimmed);
    setNewGroupOpen(false);
    setNewGroupName("");
    onToast(`已创建分组「${trimmed}」`, "ok");
  };

  const handleSubmit = async () => {
    const cleanName = name.trim();
    if (!cleanName) {
      onToast(translate(lang, "nodeModal.errNameRequired"), "warn");
      return;
    }
    const cleanIp = ip.trim();
    if (!cleanIp) {
      onToast(translate(lang, "nodeModal.errIpRequired"), "warn");
      return;
    }
    if (!isValidHostOrIp(cleanIp)) {
      onToast(translate(lang, "nodeModal.errIpInvalid"), "warn");
      return;
    }
    if (sshAuthMode === "custom-key" && !sshKeyPath.trim()) {
      onToast("独立私钥模式请填写私钥路径", "warn");
      return;
    }
    if (sshAuthMode === "password" && !sshPassword && !editingNode?.hasSshPassword) {
      onToast("账号密码模式请填写 SSH 密码", "warn");
      return;
    }
    let finalGroup = group || "未分组";
    if (newGroupOpen && newGroupName.trim()) {
      finalGroup = newGroupName.trim();
      if (finalGroup !== "未分组") onAddCustomGroup(finalGroup);
    }
    setSaving(true);
    try {
      await onSave({
        editingNodeId: editingNode?.id || null,
        protocol,
        name: cleanName,
        ip: cleanIp,
        provider: provider.trim() || "manual",
        region: region.trim() || (lang === "en-US" ? "Unknown Region" : "未知地区"),
        sshAuthMode,
        sshUser: sshAuthMode === "managed-key" ? "pvm" : sshUser.trim() || "root",
        sshPort: Number(sshPort) || 22,
        sshKeyPath: sshAuthMode === "custom-key" ? sshKeyPath.trim() : "",
        sshPassword: sshAuthMode === "password" ? sshPassword : "",
        port:
          Number(port) || (protocol === "vless-reality" ? 443 : protocol === "hysteria2" ? 8443 : 51820),
        sni:
          protocol === "wireguard"
            ? ""
            : sni.trim() || (protocol === "vless-reality" ? "www.apple.com" : "bing.com"),
        sourceCidr,
        group: finalGroup,
        hostKey: hostKey.trim(),
        hostFp: hostFp.trim() || "SHA256:SynthDefaultHostFingerprintDemo001",
        snat,
        joinExisting: !editingNode && joinExisting && !forceReplace,
        forceReplace: !editingNode && forceReplace,
        realityPublicKey: discovered?.reality_public_key,
        realityShortId: discovered?.reality_short_id,
        flow: discovered?.flow,
        serverPublicKey: discovered?.server_public_key,
        serverAddress: discovered?.server_address,
        usedWgIps: discovered?.used_wg_ips,
        initialObservation: discovered?.baseline,
      });
    } finally {
      setSaving(false);
    }
  };

  const hintMap: Record<NodeProtocol, string> = {
    "vless-reality": "TCP 443",
    hysteria2: "UDP 8443",
    wireguard: "UDP 51820",
  };
  const regionMeta = resolveRegionMeta(region, countryHint, lang);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="modal-mask absolute inset-0 z-40 flex items-center justify-center p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={
          editingNode
            ? translate(lang, "nodeModal.editTitle", { name: editingNode.name })
            : translate(lang, "nodeModal.addTitle")
        }
        className="sheet-glass w-full max-w-[520px] max-h-[calc(100vh-32px)] rounded-2xl overflow-hidden sheet-enter flex flex-col"
      >
        <div
          className="px-6 py-3.5 border-b rounded-t-2xl flex items-center justify-between shrink-0"
          style={{ borderColor: "var(--border)" }}
        >
          <h3 className="text-[15px] font-semibold tracking-[-0.015em]">
            {editingNode
              ? translate(lang, "nodeModal.editTitle", { name: editingNode.name })
              : translate(lang, "nodeModal.addTitle")}
          </h3>
          <button
            type="button"
            onClick={onClose}
            title={translate(lang, "common.close")}
            aria-label={translate(lang, "common.close")}
            className="icon-btn-sm rounded-full btn-spring"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="px-6 py-3.5 space-y-2.5 text-[12px] overflow-y-auto flex-1 min-h-0">
          {!editingNode && discovered ? (
            <div
              className="rounded-xl border px-3.5 py-2.5 space-y-2"
              style={{
                background: forceReplace ? "var(--warn-bg)" : "var(--accent-soft)",
                borderColor: forceReplace
                  ? "color-mix(in srgb, var(--warn) 32%, transparent)"
                  : "color-mix(in srgb, var(--accent) 28%, transparent)",
              }}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div
                    className="text-[12px] font-semibold"
                    style={{ color: forceReplace ? "var(--warn)" : "var(--accent)" }}
                  >
                    {forceReplace
                      ? "覆盖重部署模式（R3 高危 · 将清空远端现有配置）"
                      : "检测到现网部署 · 已切换为「增量加入模式」"}
                  </div>
                  <div className="text-[11px] mt-0.5 leading-snug" style={{ color: "var(--body-foreground)" }}>
                    远端正在运行 <span className="mono font-medium">{discovered.protocol}</span> · 端口{" "}
                    <span className="mono font-medium">{discovered.listen_port}</span>
                    {discovered.sni ? ` · SNI ${discovered.sni}` : ""} · 已有{" "}
                    <span className="font-semibold">{discovered.controller_count ?? 1}</span> 台控制端接入。
                    {forceReplace
                      ? " 执行后将重置服务端密钥并踢掉原有控制端与设备。"
                      : " 将保留现有服务端密钥与其他电脑/手机凭据不断连，仅为本机追加独立接入凭据。"}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    const nextForce = !forceReplace;
                    setForceReplace(nextForce);
                    setJoinExisting(!nextForce);
                  }}
                  className="btn-spring shrink-0 px-2.5 py-1 rounded-lg border text-[11px] font-medium"
                  style={{
                    background: "var(--card)",
                    borderColor: "var(--border)",
                    color: forceReplace ? "var(--accent)" : "var(--warn)",
                  }}
                >
                  {forceReplace ? "切回增量加入" : "改用覆盖重部署 (R3)"}
                </button>
              </div>
            </div>
          ) : null}

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.protocol")}
              </label>
              <span className="text-[11px] truncate mono" style={{ color: "var(--tertiary-foreground)" }}>
                {hintMap[protocol]}
              </span>
            </div>
            <div
              className="grid grid-cols-3 rounded-xl border p-0.5 gap-1"
              style={{ background: "var(--hover)", borderColor: "var(--border)" }}
            >
              {(["vless-reality", "hysteria2", "wireguard"] as const).map((p) => {
                const active = protocol === p;
                const disabled = Boolean(editingNode) && !active;
                return (
                  <button
                    key={p}
                    type="button"
                    disabled={disabled}
                    onClick={() => handleProtocolSelect(p)}
                    className={`btn-spring py-1.5 px-2 rounded-[9px] text-[11.5px] font-semibold ${
                      disabled ? "opacity-45" : ""
                    }`}
                    style={{
                      background: active ? "var(--card)" : "transparent",
                      color: active ? "var(--foreground)" : "var(--muted-foreground)",
                      boxShadow: active ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
                    }}
                  >
                    {p === "vless-reality" ? "VLESS + Reality" : p === "hysteria2" ? "Hysteria2" : "WireGuard"}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.name")}
              </label>
              <input
                type="text"
                disabled={Boolean(editingNode)}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="sg-vultr-01"
                className="field-input"
              />
            </div>
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.ip")}
              </label>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  onBlur={() => {
                    const clean = ip.trim();
                    if (!editingNode && /^\d{1,3}(\.\d{1,3}){3}$/.test(clean) && clean !== lastLookedUpIpRef.current) {
                      void lookupIp(true);
                    }
                  }}
                  placeholder="198.51.100.42"
                  className="field-input tabular-nums flex-1"
                />
                <button
                  type="button"
                  disabled={ipLoading}
                  onClick={() => void lookupIp(false)}
                  className="btn-spring shrink-0 px-2.5 rounded-lg border text-[11.5px] font-medium"
                  style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--accent)" }}
                >
                  {translate(lang, ipLoading ? "nodeModal.detecting" : "nodeModal.detect")}
                </button>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.provider")}
              </label>
              <input
                type="text"
                value={provider}
                onChange={(e) => setProvider(e.target.value)}
                placeholder="vultr"
                className="field-input"
              />
            </div>
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.region")}
              </label>
              <div className="relative">
                <span className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none inline-flex items-center">
                  <FlagIcon code={regionMeta.code} />
                </span>
                <input
                  type="text"
                  value={region}
                  onChange={(e) => {
                    setRegion(e.target.value);
                    setCountryHint("");
                  }}
                  placeholder={translate(lang, "nodeModal.regionPlaceholder")}
                  className="field-input pl-8"
                />
              </div>
            </div>
          </div>

          <div>
            <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "nodeModal.sshAuthMode")}
            </label>
            <div
              className="grid grid-cols-3 rounded-xl border p-0.5 gap-1"
              style={{ background: "var(--hover)", borderColor: "var(--border)" }}
            >
              {(
                [
                  { id: "managed-key", key: "nodeModal.sshModeManaged" },
                  { id: "custom-key", key: "nodeModal.sshModeCustom" },
                  { id: "password", key: "nodeModal.sshModePassword" },
                ] as const
              ).map((m) => {
                const active = sshAuthMode === m.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => handleAuthModeSelect(m.id)}
                    className="btn-spring py-1 px-2 rounded-[9px] text-[11.5px] font-semibold"
                    style={{
                      background: active ? "var(--card)" : "transparent",
                      color: active ? "var(--foreground)" : "var(--muted-foreground)",
                      boxShadow: active ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
                    }}
                  >
                    {translate(lang, m.key)}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-[1fr_110px] gap-3">
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.sshUser")}
              </label>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  list="ssh-user-presets"
                  disabled={sshAuthMode === "managed-key"}
                  value={sshUser}
                  onChange={(e) => setSshUser(e.target.value)}
                  placeholder="root / ubuntu / admin"
                  className={`field-input mono flex-1 ${
                    sshAuthMode === "managed-key" ? "opacity-65 cursor-not-allowed" : ""
                  }`}
                />
                <button
                  type="button"
                  disabled={sshProbing}
                  onClick={() => void handleProbeSsh()}
                  title={translate(lang, "nodeModal.probeSshTitle")}
                  className="btn-spring shrink-0 px-2.5 rounded-lg border text-[11.5px] font-medium"
                  style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--accent)" }}
                >
                  {translate(lang, sshProbing ? "nodeModal.probingSsh" : "nodeModal.probeSsh")}
                </button>
              </div>
              <datalist id="ssh-user-presets">
                <option value="root" />
                <option value="ubuntu" />
                <option value="debian" />
                <option value="admin" />
                <option value="opc" />
              </datalist>
            </div>
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.sshPort")}
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                value={sshPort}
                onChange={(e) => setSshPort(Number(e.target.value) || 22)}
                className="field-input tabular-nums"
              />
            </div>
          </div>

          {sshAuthMode === "managed-key" ? (
            <div className="p-2 rounded-xl border space-y-1" style={{ background: "var(--hover)", borderColor: "var(--border)" }}>
              <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: "var(--body-foreground)" }}>
                <span>{translate(lang, "nodeModal.cloudAuthCmd")}</span>
                <button
                  type="button"
                  onClick={handleCopyAuthCmd}
                  className="btn-spring shrink-0 font-semibold"
                  style={{ color: "var(--accent)" }}
                >
                  {translate(lang, "nodeModal.copyCmd")}
                </button>
              </div>
              <input
                type="text"
                readOnly
                value={cachedAuthCommand}
                placeholder={lang === "en-US" ? "Check SSH key path in Settings" : "请在设置中检查 SSH 私钥路径"}
                className="field-input mono text-[10.5px]"
              />
            </div>
          ) : null}

          {sshAuthMode === "custom-key" ? (
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.sshKeyPath")}
              </label>
              <input
                type="text"
                value={sshKeyPath}
                onChange={(e) => setSshKeyPath(e.target.value)}
                placeholder="~/.ssh/aws-sg.pem"
                className="field-input mono"
              />
            </div>
          ) : null}

          {sshAuthMode === "password" ? (
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.sshPassword")}
              </label>
              <input
                type="password"
                autoComplete="new-password"
                value={sshPassword}
                onChange={(e) => setSshPassword(e.target.value)}
                placeholder={translate(
                  lang,
                  editingNode?.hasSshPassword
                    ? "nodeModal.sshPasswordSavedPlaceholder"
                    : "nodeModal.sshPasswordPlaceholder"
                )}
                className="field-input"
              />
            </div>
          ) : null}

          <div className="grid grid-cols-[110px_1fr] gap-3">
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "nodeModal.port")}
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(Number(e.target.value) || 443)}
                className="field-input tabular-nums"
              />
            </div>
            {protocol !== "wireguard" ? (
              <div>
                <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "nodeModal.sni")}
                </label>
                <input
                  type="text"
                  value={sni}
                  onChange={(e) => setSni(e.target.value)}
                  placeholder="www.apple.com"
                  className="field-input"
                />
              </div>
            ) : (
              <div>
                <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                  {translate(lang, "nodeModal.udpSource")}
                </label>
                <PillSelect
                  value={sourceCidr}
                  options={[
                    { value: "0.0.0.0/0", label: "0.0.0.0/0" },
                    { value: "203.0.113.244/32", label: "203.0.113.244/32" },
                  ]}
                  alignRight={false}
                  openUpward
                  minWidth="100%"
                  ariaLabel={translate(lang, "nodeModal.udpSource")}
                  onChange={setSourceCidr}
                />
              </div>
            )}
          </div>

          <div>
            <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "nodeModal.group")}
            </label>
            <div className="flex gap-2">
              <div ref={groupDropdownRef} className="relative flex-1">
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setGroupMenuOpen((v) => !v);
                  }}
                  aria-expanded={groupMenuOpen}
                  className="field-input flex items-center justify-between gap-2 text-left cursor-pointer"
                >
                  <span className="truncate">{formatGroupLabel(group, lang)}</span>
                  <ChevronDown className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--muted-foreground)" }} />
                </button>
                {groupMenuOpen ? (
                  <div className="absolute left-0 right-0 bottom-[calc(100%+6px)] rounded-xl sheet-glass p-1.5 z-50 max-h-48 overflow-y-auto space-y-0.5">
                    {[...allGroupOptions, "未分组"].map((gOpt) => (
                      <button
                        key={gOpt}
                        type="button"
                        onClick={() => {
                          setGroup(gOpt);
                          setGroupMenuOpen(false);
                          setNewGroupOpen(false);
                        }}
                        className="dropdown-option btn-spring"
                      >
                        <span className="truncate">{formatGroupLabel(gOpt, lang)}</span>
                        {group === gOpt ? (
                          <Check className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
                        ) : null}
                      </button>
                    ))}
                    <div className="my-1 border-t" style={{ borderColor: "var(--border)" }} />
                    <button
                      type="button"
                      onClick={() => {
                        setGroupMenuOpen(false);
                        setNewGroupOpen(true);
                        setNewGroupName("");
                      }}
                      className="dropdown-option btn-spring"
                      style={{ color: "var(--accent)", fontWeight: 600 }}
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <Plus className="w-3.5 h-3.5" />
                        <span>{translate(lang, "nodeModal.addGroupMenu")}</span>
                      </span>
                    </button>
                  </div>
                ) : null}
              </div>
              <button
                type="button"
                onClick={() => {
                  setGroupMenuOpen(false);
                  setNewGroupOpen(true);
                  setNewGroupName("");
                }}
                title={translate(lang, "nodeModal.addGroupTitle")}
                aria-label={translate(lang, "nodeModal.addGroupTitle")}
                className="icon-btn btn-spring"
                style={{ color: "var(--accent)" }}
              >
                <Plus className="w-4 h-4" />
              </button>
            </div>
            {newGroupOpen ? (
              <div className="mt-2 flex items-center gap-2">
                <input
                  type="text"
                  autoFocus
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder={translate(lang, "nodeModal.newGroupPlaceholder")}
                  className="field-input flex-1"
                />
                <button
                  type="button"
                  onClick={handleConfirmNewGroup}
                  className="btn-spring px-3 py-1.5 rounded-lg text-[11.5px] font-semibold text-white shrink-0"
                  style={{ background: "var(--accent)" }}
                >
                  {translate(lang, "common.add")}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setNewGroupOpen(false);
                    setNewGroupName("");
                  }}
                  className="btn-spring px-2.5 py-1.5 rounded-lg border text-[11.5px] font-medium shrink-0"
                  style={{ background: "var(--card)", borderColor: "var(--border)" }}
                >
                  {translate(lang, "common.cancel")}
                </button>
              </div>
            ) : null}
          </div>

          <div>
            <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "nodeModal.hostKey")}
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={hostKey}
                onChange={(e) => setHostKey(e.target.value)}
                placeholder="ssh-ed25519 AAAA..."
                className="field-input mono flex-1 text-[11px]"
              />
              <button
                type="button"
                disabled={scanningHostKey}
                onClick={() => void handleScanHostKey()}
                title={translate(lang, "nodeModal.scanHostKeyTitle")}
                aria-label={translate(lang, "nodeModal.scanHostKeyTitle")}
                className="icon-btn btn-spring"
                style={{ color: "var(--accent)" }}
              >
                <Fingerprint className="w-4 h-4" />
              </button>
            </div>
            {hostFp ? (
              <div className="mt-1.5 text-[11px] mono" style={{ color: "var(--tertiary-foreground)" }}>
                {hostFp}
              </div>
            ) : null}
          </div>

          <label className="inline-flex items-center gap-2 pt-1 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={snat}
              onChange={(e) => setSnat(e.target.checked)}
              className="accent-[#0071e3]"
            />
            <span style={{ color: "var(--body-foreground)" }}>{translate(lang, "nodeModal.enableSnat")}</span>
          </label>
        </div>

        <div
          className="px-6 py-3.5 border-t rounded-b-2xl flex items-center justify-between gap-2 shrink-0"
          style={{ background: "var(--surface-footer)", borderColor: "var(--border)" }}
        >
          {!editingNode ? (
            <button
              type="button"
              onClick={handleFillExample}
              className="btn-spring px-3 py-1.5 rounded-lg border text-[11.5px] font-medium"
              style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--accent)" }}
            >
              {translate(lang, "common.fillExample")}
            </button>
          ) : (
            <span />
          )}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium"
              style={{ background: "var(--card)", borderColor: "var(--border)" }}
            >
              {translate(lang, "common.cancel")}
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSubmit()}
              className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white disabled:opacity-50"
              style={{ background: "var(--accent)" }}
            >
              {translate(lang, saving ? "common.processing" : "common.save")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
