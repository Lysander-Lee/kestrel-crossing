export type ViewKey = "workspace" | "proxy" | "nodes" | "devices" | "routing" | "changes" | "backups";
export type ChangesTab = "plans" | "migration";
export type SettingsTab = "general" | "proxy" | "network" | "updates";
export type ThemePreference = "system" | "light" | "dark";
export type NodeClassifyBy = "group" | "region" | "flat";
export type NodeProtocol = "vless-reality" | "hysteria2" | "wireguard";
export type SshAuthMode = "managed-key" | "custom-key" | "password";
export type ToastTone = "ok" | "warn" | "danger" | "accent";

export interface ToastMessage {
  id: number;
  msg: string;
  tone: ToastTone;
}

export interface RemoteCredentialMeta {
  id: string;
  name: string;
  kind: "controller" | "device" | "legacy" | string;
  allowedIps?: string;
}

export interface RemoteControllerInfo {
  id: string;
  label: string;
  nodeId: string;
  updatedAt: number;
  isSelf: boolean;
  credentialCount: number;
  credentials: RemoteCredentialMeta[];
}

export interface RemoteDriftItem {
  field: string;
  local: string;
  remote: string;
}

export interface RemoteDriftInfo {
  hasDrift: boolean;
  serverKeyChanged: boolean;
  changes: RemoteDriftItem[];
}

export interface DiscoveredDeployment {
  protocol: NodeProtocol | string;
  listen_port: number;
  sni: string;
  source_cidr: string;
  reality_public_key?: string;
  reality_short_id?: string;
  flow?: string;
  skip_cert_verify?: boolean;
  server_public_key?: string;
  server_address?: string;
  ipv4_egress?: boolean;
  port_listening?: boolean;
  schema?: number;
  remote_node_id?: string;
  controllers?: RemoteControllerInfo[];
  controller_count?: number;
  used_wg_ips?: string[];
  baseline?: Record<string, unknown>;
}

export interface NodeItem {
  id: string;
  name: string;
  protocol: NodeProtocol | string;
  sni?: string;
  realityPub?: string;
  shortId?: string;
  provider: string;
  region: string;
  countryCode?: string;
  group: string;
  ip: string;
  port: number;
  sshUser?: string;
  sshPort?: number;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
  hasSshPassword?: boolean;
  subnet: string;
  sourceCidr: string;
  snat: boolean;
  status: "ok" | "blocked" | "partial" | "pending" | string;
  latencyMs: number | null;
  bandwidthMbps: number | null;
  exitIp: string;
  probeError?: string;
  revision: number | string;
  hostKey: string;
  hostFp: string;
  wgPub: string;
  remoteOwner?: string;
  remoteSchema?: number;
  remoteControllers?: RemoteControllerInfo[];
  otherControllerCount?: number;
  remoteDrift?: RemoteDriftInfo;
  localControllerRegistered?: boolean;
  lastProbe: string;
  lastObserved: string;
}

export interface DeviceItem {
  id: string;
  name: string;
  platform: "desktop" | "laptop" | "mobile" | string;
  nodeId: string;
  nodeIds?: string[];
  tunnelIp: string;
  wgIps?: Record<string, string>;
  status: "online" | "offline" | "revoked" | string;
  lastHandshake: string;
  pubKey: string;
  wgCustody?: string;
  keyVersion?: number;
  pendingNodes?: string[];
}

export interface PlanDiff {
  field: string;
  before: string;
  after: string;
}

export interface PlanItem {
  id: string;
  nodeId: string;
  nodeName: string;
  action: "install" | "update" | "destroy" | "uninstall" | "rotate-server-key" | "revoke-remote" | string;
  risk: string;
  requiresR3Confirm?: boolean;
  r3Warning?: string;
  affectedControllers?: string[];
  affectedCredentialCount?: number;
  status: "pending" | "applied" | "cancelled" | string;
  createdAt: string;
  summary: string;
  digest: string;
  diffs: PlanDiff[];
}

export interface MigrationState {
  id: string;
  sourceNodeId: string;
  sourceName: string;
  targetNodeId: string;
  targetName: string;
  step: number;
  rolledBack: boolean;
  retentionStartedAt: string | null;
  destroyPlanId: string | null;
  steps: string[];
}

export interface BackupItem {
  id: string;
  filename: string;
  path?: string;
  createdAt: string;
  size: string;
  generation: number;
  encryptionMode?: "x25519" | "passphrase" | string;
  sigStatus: "verified" | "pending" | "revoked" | string;
  digest: string;
  signingPubKey?: string;
  verifiedAt: string;
}

export interface AuthorityPublic {
  initialized: boolean;
  workspace_id?: string;
  device_id?: string;
  controller_label?: string;
  generation?: number;
  age_recipient?: string;
  signing_public_key_hex?: string;
}

export interface RestorePreview {
  ok: boolean;
  backup_id: string;
  workspace_id: string;
  generation: number;
  current_generation: number;
  encryption_mode: string;
  nodes_count: number;
  devices_count: number;
  secrets_count: number;
  sqlite_integrity: string;
  has_pending_attempts: boolean;
  warnings: string[];
}

export interface LogEntry {
  ts: string;
  level: "INFO" | "OK" | "WARN" | "ERROR" | string;
  source: string;
  msg: string;
}

export interface AppSettings {
  wsDir?: string;
  sshKeyPath: string;
  subPort: number;
  subTtl: number;
  clashMode: "url-test" | "select" | "fallback" | string;
  theme: ThemePreference;
  language: "zh-CN" | "en-US" | string;
  autoCheckUpdates: boolean;
  updateRepo: string;
  appVersion: string;
}

export interface NodeShareUri {
  id: string;
  name: string;
  protocol: string;
  uri: string;
}

export interface SubscriptionStatus {
  active: boolean;
  url?: string;
  lan_enabled?: boolean;
  lan_url?: string;
  shadowrocket_sub_uri?: string;
  remaining_seconds?: number;
  remaining_hits?: number;
  served_count?: number;
  client_links?: Record<string, string>;
}

export interface ServiceGroupRule {
  id: string;
  name: string;
  enabled: boolean;
  target: string;
  domains: string[];
  keywords: string[];
  ipCidrs: string[];
}

export interface CustomRuleEntry {
  id: string;
  ruleType: "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "GEOIP" | string;
  value: string;
  target: string;
  enabled: boolean;
  note: string;
}

export interface RoutingConfig {
  preset: "bypass-cn-lan" | "global" | "ai-streaming" | "custom" | string;
  finalAction: "Personal VPN" | "DIRECT" | string;
  bypassLan: boolean;
  bypassCn: boolean;
  dnsMode: "fake-ip" | "redir-host" | string;
  serviceGroups: ServiceGroupRule[];
  customRules: CustomRuleEntry[];
}

export interface RoutingPreviewResult {
  ok: boolean;
  clash_yaml: string;
  singbox_json: string;
  shadowrocket_conf: string;
}

export interface WorkspaceSnapshot {
  demo_mode?: boolean;
  workspace_path?: string;
  workspace_kind?: string;
  gate_blocked?: boolean;
  blocked_node_id?: string | null;
  generation?: number;
  converged_count?: number;
  groups?: Array<{ name: string; count: number }>;
  nodes: NodeItem[];
  devices?: DeviceItem[];
  plans?: PlanItem[];
  migration?: MigrationState | null;
  backups?: BackupItem[];
  authority?: AuthorityPublic;
  routing?: RoutingConfig;
  logs?: LogEntry[];
  settings?: Partial<AppSettings>;
  warnings?: string[];
  subscription?: SubscriptionStatus;
}

export interface UpdateCheckResult {
  ok: boolean;
  status: "up_to_date" | "update_available" | "no_release" | string;
  current_version: string;
  latest_version: string;
  has_update: boolean;
  repo: string;
  release_url: string;
  notes?: string;
  published_at?: string;
  asset_name?: string;
  asset_url?: string;
  asset_size?: number;
  sha256_url?: string;
}

export interface DownloadedUpdate {
  ok: boolean;
  file_path: string;
  sha256?: string;
  verified?: boolean;
}

export interface ProbeNodeResult {
  ok: boolean;
  node_id?: string;
  endpoint?: string;
  egress_ip?: string | null;
  latency_ms?: number | null;
  download_mbps?: number | null;
  download_mibs?: number | null;
  error?: string | null;
}

export interface IpLookupResult {
  ip: string;
  is_public?: boolean;
  provider?: string;
  region?: string;
  country_code?: string;
  asn?: string;
  org?: string;
  suggested_name?: string;
  suggested_ssh_user?: string;
}

export interface ProxyCoreInfo {
  available: boolean;
  path: string | null;
  source: "managed" | "bundled" | "env-override" | "system-installed" | string | null;
  version: string | null;
  mmdb_path: string | null;
  wintun_path?: string | null;
  is_elevated?: boolean;
  managed_dir: string;
}

export interface ProxySettings {
  mixed_port: number;
  allow_lan: boolean;
  mode: "rule" | "global" | "direct" | string;
  system_proxy: boolean;
  tun_enabled?: boolean;
  tun_stack?: "mixed" | "system" | "gvisor" | string;
  identity_device_id: string | null;
  selected_choices: Record<string, string>;
  bypass_domains: string[];
}

export interface ProxyGroupMember {
  name: string;
  type: string;
  delay_ms: number | null;
}

export interface ProxyGroupInfo {
  name: string;
  type: string;
  selectable: boolean;
  now: string;
  members: ProxyGroupMember[];
}

export interface ProxyConnectionItem {
  id: string;
  target: string;
  network: string;
  rule: string;
  rule_payload: string;
  chains: string[];
  upload: number;
  download: number;
  start: string;
}

export interface ProxyStatusSnapshot {
  ok: boolean;
  running: boolean;
  lifecycle: "stopped" | "running" | "degraded" | string;
  mixed_port: number;
  mode: "rule" | "global" | "direct" | string;
  system_proxy_active: boolean;
  tun_active?: boolean;
  is_elevated?: boolean;
  started_at: number | null;
  core_version: string | null;
  core: ProxyCoreInfo;
  settings: ProxySettings;
  os_proxy?: {
    enabled: boolean;
    server: string;
    bypass: string;
  };
  foreign_proxy_warning: string | null;
  last_error: string | null;
  groups: ProxyGroupInfo[];
  active_node: string | null;
  upload_total: number;
  download_total: number;
  up_bps: number;
  down_bps: number;
  active_connections: number;
  terminal_commands?: {
    powershell: string;
    bash: string;
    cmd: string;
  };
}
