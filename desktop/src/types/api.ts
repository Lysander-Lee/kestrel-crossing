export type ViewKey = "workspace" | "nodes" | "devices" | "changes" | "backups";
export type ChangesTab = "plans" | "migration";
export type SettingsTab = "general" | "network" | "updates";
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
  lastProbe: string;
  lastObserved: string;
}

export interface DeviceItem {
  id: string;
  name: string;
  platform: "desktop" | "laptop" | "mobile" | string;
  nodeId: string;
  tunnelIp: string;
  status: "online" | "offline" | "revoked" | string;
  lastHandshake: string;
  pubKey: string;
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
  action: "install" | "update" | "destroy" | "uninstall" | string;
  risk: string;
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
  createdAt: string;
  size: string;
  generation: number;
  sigStatus: "verified" | "pending" | "revoked" | string;
  digest: string;
  verifiedAt: string;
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
