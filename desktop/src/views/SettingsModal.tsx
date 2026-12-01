import {
  Check,
  Cpu,
  Download,
  ExternalLink,
  Loader2,
  Monitor,
  Moon,
  Power,
  RefreshCw,
  Sliders,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { BrandMark } from "../components/BrandMark";
import { PillSelect } from "../components/PillSelect";
import { Locale, translate } from "../i18n";
import { formatBytes } from "../lib/region";
import {
  AppSettings,
  DownloadedUpdate,
  ProxyStatusSnapshot,
  SettingsTab,
  ThemePreference,
  ToastTone,
  UpdateCheckResult,
} from "../types/api";

export interface UpdatePanelState {
  checking: boolean;
  downloading: boolean;
  result: UpdateCheckResult | null;
  downloaded: DownloadedUpdate | null;
  error: string | null;
}

interface SettingsModalProps {
  open: boolean;
  tab: SettingsTab;
  settings: AppSettings;
  proxyStatus: ProxyStatusSnapshot | null;
  proxyBusy: boolean;
  installingCore: boolean;
  updateState: UpdatePanelState;
  cachedAuthCommand: string;
  lang: Locale;
  onSwitchTab: (tab: SettingsTab) => void;
  onPatchSettings: (patch: Partial<AppSettings>, toastKey?: string) => void;
  onUpdateProxySettings: (patch: Record<string, unknown>) => Promise<void>;
  onInstallProxyCore: () => Promise<void>;
  onGenerateSshKey: () => Promise<void>;
  onCheckUpdates: (silent: boolean) => Promise<void>;
  onDownloadUpdate: () => Promise<void>;
  onLaunchInstaller: () => Promise<void>;
  onOpenProjectRepo: () => Promise<void>;
  onOpenReleasePage: () => Promise<void>;
  onToast: (msg: string, tone?: ToastTone) => void;
  onClose: () => void;
}

export function SettingsModal({
  open,
  tab,
  settings,
  proxyStatus,
  proxyBusy,
  installingCore,
  updateState,
  cachedAuthCommand,
  lang,
  onSwitchTab,
  onPatchSettings,
  onUpdateProxySettings,
  onInstallProxyCore,
  onGenerateSshKey,
  onCheckUpdates,
  onDownloadUpdate,
  onLaunchInstaller,
  onOpenProjectRepo,
  onOpenReleasePage,
  onToast,
  onClose,
}: SettingsModalProps) {
  const [sshKeyPath, setSshKeyPath] = useState(settings.sshKeyPath || "");
  const [subPort, setSubPort] = useState(settings.subPort || 54312);
  const [subTtl, setSubTtl] = useState(settings.subTtl || 180);
  const [clashMode, setClashMode] = useState(settings.clashMode || "url-test");
  const [genKeyBusy, setGenKeyBusy] = useState(false);
  const [proxyPort, setProxyPort] = useState(String(proxyStatus?.settings.mixed_port ?? 7897));
  const [proxyBypass, setProxyBypass] = useState((proxyStatus?.settings.bypass_domains ?? []).join(", "));

  useEffect(() => {
    if (!open) return;
    setSshKeyPath(settings.sshKeyPath || "");
    setSubPort(settings.subPort || 54312);
    setSubTtl(settings.subTtl || 180);
    setClashMode(settings.clashMode || "url-test");
    setProxyPort(String(proxyStatus?.settings.mixed_port ?? 7897));
    setProxyBypass((proxyStatus?.settings.bypass_domains ?? []).join(", "));
  }, [
    open,
    settings.sshKeyPath,
    settings.subPort,
    settings.subTtl,
    settings.clashMode,
    proxyStatus?.settings.mixed_port,
    proxyStatus?.settings.bypass_domains,
  ]);

  if (!open) return null;

  const commitNetworkFields = (next: {
    sshKeyPath?: string;
    subPort?: number;
    subTtl?: number;
    clashMode?: string;
  }) => {
    const clampedPort = Math.min(65535, Math.max(1024, Number(next.subPort ?? subPort) || 54312));
    const clampedTtl = Math.min(3600, Math.max(30, Number(next.subTtl ?? subTtl) || 180));
    setSubPort(clampedPort);
    setSubTtl(clampedTtl);
    const patch: Partial<AppSettings> = {
      subPort: clampedPort,
      subTtl: clampedTtl,
      clashMode: next.clashMode ?? clashMode,
    };
    const kp = (next.sshKeyPath ?? sshKeyPath).trim();
    if (kp) patch.sshKeyPath = kp;
    onPatchSettings(patch, "settings.saved");
  };

  const handleGenerateKey = async () => {
    setGenKeyBusy(true);
    try {
      await onGenerateSshKey();
    } finally {
      setGenKeyBusy(false);
    }
  };

  const hasUpdate = Boolean(updateState.result?.has_update);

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
        aria-label={translate(lang, "settings.title")}
        className="sheet-glass w-full max-w-[680px] rounded-2xl overflow-hidden sheet-enter flex flex-col"
      >
        <div
          className="px-6 py-3.5 border-b flex items-center justify-between shrink-0"
          style={{ borderColor: "var(--border)" }}
        >
          <h3 className="text-[15px] font-semibold tracking-[-0.015em]">{translate(lang, "settings.title")}</h3>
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

        <div className="flex min-h-0 h-[420px]">
          <aside
            className="w-[176px] shrink-0 border-r p-3 space-y-1"
            style={{ background: "var(--surface-subtle)", borderColor: "var(--divider)" }}
          >
            <button
              type="button"
              onClick={() => onSwitchTab("general")}
              className={`settings-nav-item btn-spring ${tab === "general" ? "active" : ""}`}
            >
              <Sliders className="w-4 h-4 shrink-0" />
              <span>{translate(lang, "settings.tab.general")}</span>
            </button>
            <button
              type="button"
              onClick={() => onSwitchTab("proxy")}
              className={`settings-nav-item btn-spring ${tab === "proxy" ? "active" : ""}`}
            >
              <Power className="w-4 h-4 shrink-0" />
              <span>{translate(lang, "settings.tab.proxy")}</span>
            </button>
            <button
              type="button"
              onClick={() => onSwitchTab("network")}
              className={`settings-nav-item btn-spring ${tab === "network" ? "active" : ""}`}
            >
              <Terminal className="w-4 h-4 shrink-0" />
              <span>{translate(lang, "settings.tab.network")}</span>
            </button>
            <button
              type="button"
              onClick={() => onSwitchTab("updates")}
              className={`settings-nav-item btn-spring ${tab === "updates" ? "active" : ""}`}
            >
              <RefreshCw className="w-4 h-4 shrink-0" />
              <span className="truncate">{translate(lang, "settings.tab.updates")}</span>
              {hasUpdate ? (
                <span className="ml-auto w-2 h-2 rounded-full shrink-0" style={{ background: "var(--accent)" }} />
              ) : null}
            </button>
          </aside>

          <div className="flex-1 min-w-0 overflow-y-auto p-5 text-[12px]">
            {tab === "general" ? (
              <div className="space-y-4">
                <div>
                  <div
                    className="text-[11px] font-semibold uppercase tracking-[0.04em] mb-2 px-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    {translate(lang, "settings.general.sectionAppearance")}
                  </div>
                  <div className="panel-surface rounded-xl divide-y overflow-hidden">
                    <div className="px-4 py-3 flex items-center justify-between gap-3">
                      <div className="text-[12.5px] font-medium min-w-0">
                        {translate(lang, "settings.general.themeLabel")}
                      </div>
                      <div className="seg-group shrink-0">
                        {(
                          [
                            { id: "system", label: "settings.general.themeSystem", icon: <Monitor className="w-3.5 h-3.5" /> },
                            { id: "light", label: "settings.general.themeLight", icon: <Sun className="w-3.5 h-3.5" /> },
                            { id: "dark", label: "settings.general.themeDark", icon: <Moon className="w-3.5 h-3.5" /> },
                          ] as Array<{ id: ThemePreference; label: string; icon: React.ReactNode }>
                        ).map((item) => (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => onPatchSettings({ theme: item.id })}
                            className={`seg-btn btn-spring ${settings.theme === item.id ? "active" : ""}`}
                          >
                            {item.icon}
                            <span>{translate(lang, item.label)}</span>
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="px-4 py-3 flex items-center justify-between gap-3">
                      <div className="text-[12.5px] font-medium min-w-0">
                        {translate(lang, "settings.general.langLabel")}
                      </div>
                      <div className="seg-group shrink-0">
                        <button
                          type="button"
                          onClick={() => onPatchSettings({ language: "zh-CN" })}
                          className={`seg-btn btn-spring ${lang === "zh-CN" ? "active" : ""}`}
                        >
                          {translate(lang, "settings.general.langZh")}
                        </button>
                        <button
                          type="button"
                          onClick={() => onPatchSettings({ language: "en-US" })}
                          className={`seg-btn btn-spring ${lang === "en-US" ? "active" : ""}`}
                        >
                          {translate(lang, "settings.general.langEn")}
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            ) : null}

            {tab === "proxy" ? (
              <div className="space-y-4">
                <div>
                  <div
                    className="text-[11px] font-semibold uppercase tracking-[0.04em] mb-2 px-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    {translate(lang, "settings.tab.proxy")}
                  </div>
                  <div className="panel-surface rounded-xl divide-y overflow-hidden">
                    <div className="px-4 py-3 flex items-center justify-between gap-3">
                      <span className="text-[12.5px] font-medium whitespace-nowrap shrink-0">
                        {translate(lang, "proxy.settings.autoSysproxy")}
                      </span>
                      <button
                        type="button"
                        role="switch"
                        aria-label={translate(lang, "proxy.settings.autoSysproxy")}
                        aria-checked={proxyStatus?.settings.system_proxy ?? true}
                        disabled={proxyBusy}
                        onClick={() =>
                          void onUpdateProxySettings({
                            system_proxy: !(proxyStatus?.settings.system_proxy ?? true),
                          })
                        }
                        className={`toggle-switch ${(proxyStatus?.settings.system_proxy ?? true) ? "on" : ""}`}
                      >
                        <span className="toggle-switch-knob" />
                      </button>
                    </div>

                    <div className="px-4 py-3 flex items-center justify-between gap-3">
                      <span className="text-[12.5px] font-medium whitespace-nowrap shrink-0">
                        {translate(lang, "proxy.settings.tunStack")}
                      </span>
                      <div className="seg-group shrink-0">
                        {(["mixed", "system", "gvisor"] as const).map((st) => (
                          <button
                            key={st}
                            type="button"
                            disabled={proxyBusy}
                            onClick={() => void onUpdateProxySettings({ tun_stack: st })}
                            className={`seg-btn btn-spring ${
                              (proxyStatus?.settings.tun_stack || "mixed") === st ? "active" : ""
                            }`}
                          >
                            {st}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="px-4 py-3 flex items-center justify-between gap-3">
                      <span className="text-[12.5px] font-medium whitespace-nowrap shrink-0">
                        {translate(lang, "proxy.settings.allowLan")}
                      </span>
                      <button
                        type="button"
                        role="switch"
                        aria-label={translate(lang, "proxy.settings.allowLan")}
                        aria-checked={Boolean(proxyStatus?.settings.allow_lan)}
                        disabled={proxyBusy}
                        onClick={() =>
                          void onUpdateProxySettings({
                            allow_lan: !(proxyStatus?.settings.allow_lan ?? false),
                          })
                        }
                        className={`toggle-switch ${proxyStatus?.settings.allow_lan ? "on" : ""}`}
                      >
                        <span className="toggle-switch-knob" />
                      </button>
                    </div>

                    <div className="px-4 py-3 flex items-center justify-between gap-3">
                      <span className="text-[12.5px] font-medium whitespace-nowrap shrink-0">
                        {translate(lang, "proxy.settings.mixedPort")}
                      </span>
                      <input
                        type="text"
                        inputMode="numeric"
                        aria-label={translate(lang, "proxy.settings.mixedPort")}
                        value={proxyPort}
                        onChange={(e) => setProxyPort(e.target.value.replace(/[^\d]/g, "").slice(0, 5))}
                        onBlur={() => {
                          const p = Math.min(65535, Math.max(1024, Number(proxyPort) || 7897));
                          setProxyPort(String(p));
                          if (p !== (proxyStatus?.settings.mixed_port ?? 7897)) {
                            void onUpdateProxySettings({ mixed_port: p });
                          }
                        }}
                        className="field-input mono text-right shrink-0"
                        style={{ width: 92 }}
                      />
                    </div>

                    <div className="px-4 py-3 space-y-2">
                      <span className="block text-[12.5px] font-medium">{translate(lang, "proxy.settings.bypass")}</span>
                      <input
                        type="text"
                        value={proxyBypass}
                        onChange={(e) => setProxyBypass(e.target.value)}
                        onBlur={() => {
                          const list = proxyBypass
                            .split(/[\n,;]+/)
                            .map((s) => s.trim())
                            .filter(Boolean);
                          void onUpdateProxySettings({ bypass_domains: list });
                        }}
                        placeholder="corp.internal, 100.64.*"
                        className="field-input mono w-full"
                      />
                    </div>
                  </div>
                </div>

                <div>
                  <div
                    className="text-[11px] font-semibold uppercase tracking-[0.04em] mb-2 px-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    Mihomo Core
                  </div>
                  <div className="panel-surface rounded-xl px-4 py-3 flex items-center justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <Cpu className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--accent)" }} />
                        <span className="text-[12.5px] font-semibold">
                          {proxyStatus?.core.version || translate(lang, "proxy.core.missing")}
                        </span>
                        <span
                          className="text-[10.5px] px-1.5 py-0.5 rounded-full"
                          style={{
                            background: proxyStatus?.core.available ? "var(--ok-bg)" : "var(--warn-bg)",
                            color: proxyStatus?.core.available ? "var(--ok)" : "var(--warn)",
                          }}
                        >
                          {proxyStatus?.core.source === "bundled"
                            ? translate(lang, "proxy.core.sourceBundled")
                            : proxyStatus?.core.source === "managed"
                              ? translate(lang, "proxy.core.sourceManaged")
                              : proxyStatus?.core.source === "system-installed"
                                ? translate(lang, "proxy.core.sourceSystem")
                                : translate(lang, "proxy.core.missing")}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono truncate" style={{ color: "var(--muted-foreground)" }}>
                        {proxyStatus?.core.path || proxyStatus?.core.managed_dir || "—"}
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={installingCore}
                      onClick={() => void onInstallProxyCore()}
                      className="btn-spring shrink-0 px-3 py-1.5 rounded-lg border text-[11.5px] font-medium inline-flex items-center gap-1.5 disabled:opacity-60"
                      style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
                    >
                      {installingCore ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <Download className="w-3 h-3" />
                      )}
                      <span>
                        {installingCore
                          ? translate(lang, "proxy.core.installing")
                          : proxyStatus?.core.available
                            ? translate(lang, "proxy.core.update")
                            : translate(lang, "proxy.core.installNow")}
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            ) : null}

            {tab === "network" ? (
              <div className="space-y-4">
                <div>
                  <div
                    className="text-[11px] font-semibold uppercase tracking-[0.04em] mb-2 px-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    {translate(lang, "settings.network.sectionSsh")}
                  </div>
                  <div className="panel-surface rounded-xl p-4 space-y-2.5">
                    <label className="block text-[12.5px] font-medium">
                      {translate(lang, "settings.network.sshKeyLabel")}
                    </label>
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={sshKeyPath}
                        onChange={(e) => setSshKeyPath(e.target.value)}
                        onBlur={() => commitNetworkFields({ sshKeyPath })}
                        placeholder="~/.ssh/pvm_ed25519"
                        className="field-input mono flex-1"
                      />
                      <button
                        type="button"
                        disabled={genKeyBusy}
                        onClick={() => void handleGenerateKey()}
                        className="btn-spring shrink-0 px-2.5 rounded-lg border text-[11.5px] font-medium"
                        style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--accent)" }}
                      >
                        {translate(lang, genKeyBusy ? "common.processing" : "settings.network.genSshKey")}
                      </button>
                    </div>
                    {cachedAuthCommand ? (
                      <div
                        className="mt-1 p-2.5 rounded-xl border space-y-1.5"
                        style={{ background: "var(--hover)", borderColor: "var(--border)" }}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: "var(--body-foreground)" }}>
                          <span>{translate(lang, "settings.network.cloudAuthCmd")}</span>
                          <button
                            type="button"
                            onClick={() => {
                              navigator.clipboard
                                ?.writeText(cachedAuthCommand)
                                .then(() => onToast(translate(lang, "toast.authCmdCopied"), "ok"))
                                .catch(() => {});
                            }}
                            className="btn-spring shrink-0 font-semibold"
                            style={{ color: "var(--accent)" }}
                          >
                            {translate(lang, "settings.network.copyCmd")}
                          </button>
                        </div>
                        <input type="text" readOnly value={cachedAuthCommand} className="field-input mono text-[10.5px]" />
                      </div>
                    ) : null}
                  </div>
                </div>

                <div>
                  <div
                    className="text-[11px] font-semibold uppercase tracking-[0.04em] mb-2 px-1"
                    style={{ color: "var(--muted-foreground)" }}
                  >
                    {translate(lang, "settings.network.sectionSub")}
                  </div>
                  <div className="panel-surface rounded-xl p-4">
                    <div className="grid grid-cols-[1fr_1fr_1.45fr] gap-3">
                      <div>
                        <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                          {translate(lang, "settings.network.subPort")}
                        </label>
                        <input
                          type="number"
                          min={1024}
                          max={65535}
                          value={subPort}
                          onChange={(e) => setSubPort(Number(e.target.value))}
                          onBlur={() => commitNetworkFields({ subPort })}
                          className="field-input tabular-nums"
                        />
                      </div>
                      <div>
                        <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                          {translate(lang, "settings.network.subTtl")}
                        </label>
                        <input
                          type="number"
                          min={30}
                          max={3600}
                          value={subTtl}
                          onChange={(e) => setSubTtl(Number(e.target.value))}
                          onBlur={() => commitNetworkFields({ subTtl })}
                          className="field-input tabular-nums"
                        />
                      </div>
                      <div>
                        <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                          {translate(lang, "settings.network.clashMode")}
                        </label>
                        <PillSelect
                          value={clashMode}
                          options={[
                            { value: "url-test", label: translate(lang, "settings.network.clashUrlTest") },
                            { value: "select", label: translate(lang, "settings.network.clashSelect") },
                            { value: "fallback", label: translate(lang, "settings.network.clashFallback") },
                          ]}
                          openUpward
                          minWidth="100%"
                          ariaLabel={translate(lang, "settings.network.clashMode")}
                          onChange={(val) => {
                            setClashMode(val);
                            commitNetworkFields({ clashMode: val });
                          }}
                        />
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            ) : null}

            {tab === "updates" ? (
              <div className="space-y-4">
                <div className="panel-surface rounded-xl p-4 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <BrandMark className="w-10 h-10 shrink-0" gradientId="kc-about-bg" />
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold truncate">Kestrel Crossing</div>
                      <div className="text-[11.5px] flex items-center gap-1.5" style={{ color: "var(--muted-foreground)" }}>
                        <span>{translate(lang, "settings.updates.currentVersion")}</span>
                        <span
                          className="mono font-semibold px-1.5 py-0.5 rounded text-[11px]"
                          style={{ background: "var(--badge-bg)", color: "var(--foreground)" }}
                        >
                          v{settings.appVersion || "0.2.0"}
                        </span>
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={updateState.checking || updateState.downloading}
                    onClick={() => void onCheckUpdates(false)}
                    className="btn-spring shrink-0 px-3.5 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-50"
                    style={{ background: "var(--accent)" }}
                  >
                    {updateState.checking ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 spin-slow" />
                        <span>{translate(lang, "settings.updates.checkingBtn")}</span>
                      </>
                    ) : (
                      <span>{translate(lang, "settings.updates.checkBtn")}</span>
                    )}
                  </button>
                </div>

                <div className="panel-surface rounded-xl divide-y overflow-hidden">
                  <div className="px-4 py-3 flex items-center justify-between gap-3">
                    <div className="text-[12.5px] font-medium min-w-0">
                      {translate(lang, "settings.updates.autoCheckLabel")}
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={settings.autoCheckUpdates !== false}
                      onClick={() => onPatchSettings({ autoCheckUpdates: settings.autoCheckUpdates === false })}
                      className={`toggle-switch ${settings.autoCheckUpdates !== false ? "on" : ""}`}
                    >
                      <span className="toggle-switch-knob" />
                    </button>
                  </div>
                  <div className="px-4 py-3 flex items-center justify-between gap-3">
                    <div className="text-[12.5px] font-medium min-w-0">
                      {translate(lang, "settings.updates.projectRepoLabel")}
                    </div>
                    <button
                      type="button"
                      onClick={() => void onOpenProjectRepo()}
                      className="btn-spring shrink-0 px-3 py-1.5 rounded-lg border text-[11.5px] font-medium inline-flex items-center gap-1.5"
                      style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                      <span>{translate(lang, "settings.updates.openProjectRepo")}</span>
                    </button>
                  </div>
                </div>

                {updateState.checking ? (
                  <div className="panel-surface rounded-xl p-4 flex items-center gap-2 text-[12px]" style={{ color: "var(--muted-foreground)" }}>
                    <Loader2 className="w-3.5 h-3.5 spin-slow" />
                    <span>{translate(lang, "settings.updates.statusChecking")}</span>
                  </div>
                ) : updateState.error ? (
                  <div className="panel-surface rounded-xl p-4 text-[12px] font-medium" style={{ color: "var(--danger)" }}>
                    {translate(lang, "settings.updates.statusError", { error: updateState.error })}
                  </div>
                ) : updateState.result ? (
                  <div className="panel-surface rounded-xl p-4">
                    {updateState.result.status === "no_release" ? (
                      <div className="flex items-center justify-between gap-3">
                        <div className="text-[12px]" style={{ color: "var(--muted-foreground)" }}>
                          {translate(lang, "settings.updates.statusNoRelease")}
                        </div>
                        <button
                          type="button"
                          onClick={() => void onOpenReleasePage()}
                          className="btn-spring shrink-0 px-3 py-1 rounded-lg border text-[11.5px] font-medium"
                          style={{ background: "var(--card)", borderColor: "var(--border)" }}
                        >
                          {translate(lang, "settings.updates.openRelease")}
                        </button>
                      </div>
                    ) : !updateState.result.has_update ? (
                      <div className="flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2 text-[12px] font-medium" style={{ color: "var(--ok)" }}>
                          <Check className="w-3.5 h-3.5" />
                          <span>
                            {translate(lang, "settings.updates.statusUpToDate")} (v
                            {updateState.result.latest_version || settings.appVersion || "0.2.0"})
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => void onOpenReleasePage()}
                          className="btn-spring shrink-0 px-3 py-1 rounded-lg border text-[11.5px] font-medium"
                          style={{ background: "var(--card)", borderColor: "var(--border)" }}
                        >
                          {translate(lang, "settings.updates.openRelease")}
                        </button>
                      </div>
                    ) : (
                      <div className="space-y-3">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span
                              className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                              style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                            >
                              {translate(lang, "settings.updates.badgeNew")}
                            </span>
                            <span className="text-[13px] font-semibold mono">v{updateState.result.latest_version}</span>
                          </div>
                          {updateState.result.published_at ? (
                            <span className="text-[11px] tabular-nums" style={{ color: "var(--tertiary-foreground)" }}>
                              {String(updateState.result.published_at).slice(0, 10)}
                            </span>
                          ) : null}
                        </div>

                        <div className="text-[11.5px]" style={{ color: "var(--muted-foreground)" }}>
                          {updateState.result.asset_url && updateState.result.asset_name
                            ? translate(lang, "settings.updates.assetInfo", {
                                name: updateState.result.asset_name,
                                size: formatBytes(updateState.result.asset_size) || "--",
                              })
                            : translate(lang, "settings.updates.noAsset")}
                        </div>

                        <div
                          className="p-3 rounded-lg border text-[11.5px] max-h-28 overflow-y-auto whitespace-pre-wrap leading-relaxed"
                          style={{ background: "var(--hover)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
                        >
                          {(updateState.result.notes || "").trim() || translate(lang, "settings.updates.noNotes")}
                        </div>

                        {updateState.downloaded ? (
                          <div
                            className="px-3 py-2 rounded-lg text-[11.5px] flex items-center justify-between gap-2"
                            style={{ background: "var(--ok-bg)", color: "var(--ok)" }}
                          >
                            <span className="font-medium truncate">
                              {translate(
                                lang,
                                updateState.downloaded.verified
                                  ? "settings.updates.downloadedVerified"
                                  : "settings.updates.downloadedUnverified"
                              )}
                            </span>
                            <span className="mono text-[10.5px] shrink-0">
                              {(updateState.downloaded.sha256 || "").slice(0, 12)}...
                            </span>
                          </div>
                        ) : null}

                        <div className="flex items-center justify-end gap-2 pt-1">
                          <button
                            type="button"
                            onClick={() => void onOpenReleasePage()}
                            className="btn-spring px-3 py-1.5 rounded-lg border text-[11.5px] font-medium"
                            style={{ background: "var(--card)", borderColor: "var(--border)" }}
                          >
                            {translate(lang, "settings.updates.openRelease")}
                          </button>
                          {updateState.downloaded ? (
                            <button
                              type="button"
                              onClick={() => void onLaunchInstaller()}
                              className="btn-spring px-3.5 py-1.5 rounded-full text-[11.5px] font-semibold text-white inline-flex items-center gap-1.5"
                              style={{ background: "var(--ok)" }}
                            >
                              {translate(lang, "settings.updates.runInstaller")}
                            </button>
                          ) : updateState.result.asset_url && updateState.result.asset_name ? (
                            <button
                              type="button"
                              disabled={updateState.downloading}
                              onClick={() => void onDownloadUpdate()}
                              className="btn-spring px-3.5 py-1.5 rounded-full text-[11.5px] font-semibold text-white inline-flex items-center gap-1.5 disabled:opacity-50"
                              style={{ background: "var(--accent)" }}
                            >
                              {updateState.downloading ? (
                                <>
                                  <Loader2 className="w-3.5 h-3.5 spin-slow" />
                                  <span>{translate(lang, "settings.updates.downloading")}</span>
                                </>
                              ) : (
                                <span>{translate(lang, "settings.updates.downloadVerify")}</span>
                              )}
                            </button>
                          ) : null}
                        </div>
                      </div>
                    )}
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
