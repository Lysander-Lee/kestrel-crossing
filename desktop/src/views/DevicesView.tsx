import {
  AlertCircle,
  Edit3,
  Laptop,
  Monitor,
  Plus,
  QrCode,
  RotateCw,
  Smartphone,
  Trash2,
} from "lucide-react";
import { EmptyCard } from "../components/EmptyCard";
import { StatusBadge } from "../components/StatusBadge";
import { Locale, translate } from "../i18n";
import { formatRelativeTimeLabel } from "../lib/region";
import { DeviceItem, NodeItem } from "../types/api";

interface DevicesViewProps {
  devices: DeviceItem[];
  nodes: NodeItem[];
  lang: Locale;
  onAddDevice: () => void;
  onEditDevice: (deviceId: string) => void;
  onAddNode: () => void;
  onOpenQr: (deviceId: string) => void;
  onRotateKey: (deviceId: string) => void;
  onRevokeDevice: (deviceId: string) => void;
  onJumpToNode: (nodeId: string) => void;
}

export function DevicesView({
  devices,
  nodes,
  lang,
  onAddDevice,
  onEditDevice,
  onAddNode,
  onOpenQr,
  onRotateKey,
  onRevokeDevice,
  onJumpToNode,
}: DevicesViewProps) {
  if (!devices.length) {
    return (
      <EmptyCard
        title={translate(lang, "devices.empty")}
        actionLabel={translate(lang, nodes.length ? "toolbar.addDevice" : "devices.addFirstNode")}
        onAction={nodes.length ? onAddDevice : onAddNode}
      />
    );
  }

  const deviceIcon = (platform: string) => {
    if (platform === "mobile") return <Smartphone className="w-4 h-4" />;
    if (platform === "laptop") return <Laptop className="w-4 h-4" />;
    return <Monitor className="w-4 h-4" />;
  };

  const activeCount = devices.filter((d) => d.status !== "revoked").length;

  return (
    <>
      <div className="flex items-center justify-between gap-3">
        <div className="text-[12px] font-medium" style={{ color: "var(--muted-foreground)" }}>
          {translate(lang, "devices.authorized")}{" "}
          <span className="tabular-nums">
            ({activeCount} / {devices.length})
          </span>
        </div>
        <button
          type="button"
          onClick={onAddDevice}
          className="btn-spring shrink-0 px-3.5 h-8 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5"
          style={{ background: "var(--accent)" }}
        >
          <Plus className="w-3.5 h-3.5" />
          <span>{translate(lang, "toolbar.addDevice")}</span>
        </button>
      </div>

      <div className="panel-surface rounded-2xl overflow-x-auto w-0 min-w-full">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr
              className="border-b text-[11.5px] font-medium whitespace-nowrap"
              style={{ borderColor: "var(--border)", color: "var(--muted-foreground)" }}
            >
              <th className="py-2.5 pl-4 pr-2">{translate(lang, "devices.col.device")}</th>
              <th className="py-2.5 px-2">{translate(lang, "devices.col.status")}</th>
              <th className="py-2.5 px-2">{translate(lang, "devices.col.node")}</th>
              <th className="py-2.5 px-2">{translate(lang, "devices.col.tunnelIp")}</th>
              <th className="py-2.5 px-2">{translate(lang, "devices.col.handshake")}</th>
              <th className="py-2.5 pl-2 pr-4 text-right">{translate(lang, "devices.col.actions")}</th>
            </tr>
          </thead>
          <tbody className="divide-y text-[12.5px]" style={{ borderColor: "var(--border)" }}>
            {devices.map((d) => {
              const boundIds =
                Array.isArray(d.nodeIds) && d.nodeIds.length ? d.nodeIds : d.nodeId ? [d.nodeId] : [];
              const boundNodes = boundIds
                .map((nid) => nodes.find((n) => n.id === nid))
                .filter((n): n is NodeItem => Boolean(n));
              const pendingNodes = d.pendingNodes || [];
              const revoked = d.status === "revoked";
              const statusText =
                d.status === "online"
                  ? translate(lang, "devices.online")
                  : revoked
                    ? translate(lang, "devices.revoked")
                    : translate(lang, "devices.offline");
              return (
                <tr key={d.id} className={`row-hover transition-colors ${revoked ? "opacity-60" : ""}`}>
                  <td className="py-3 pl-4 pr-2 max-w-[200px]">
                    <div className="flex items-center gap-2">
                      <span
                        className="w-7 h-7 rounded-lg border flex items-center justify-center shrink-0"
                        style={{ background: "var(--hover)", borderColor: "var(--border)", color: "var(--body-foreground)" }}
                      >
                        {deviceIcon(d.platform)}
                      </span>
                      <div className="min-w-0">
                        <div className="font-medium flex items-center gap-1.5">
                          <span className="truncate">{d.name}</span>
                          {d.keyVersion ? (
                            <span
                              className="text-[10.5px] mono px-1.5 py-0.5 rounded-full shrink-0"
                              style={{ background: "var(--badge-bg)", color: "var(--muted-foreground)" }}
                            >
                              v{d.keyVersion}
                            </span>
                          ) : null}
                        </div>
                        <div className="text-[11px] mono truncate" style={{ color: "var(--tertiary-foreground)" }}>
                          {d.pubKey ? `${d.pubKey.slice(0, 14)}...` : d.id}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className="py-3 px-2 whitespace-nowrap">
                    <div className="flex flex-col gap-1">
                      <div className="inline-flex items-center gap-1.5">
                        <StatusBadge status={d.status} lang={lang} />
                        <span className="text-[12px]" style={{ color: "var(--body-foreground)" }}>
                          {statusText}
                        </span>
                      </div>
                      {!revoked && pendingNodes.length > 0 ? (
                        <button
                          type="button"
                          onClick={() => onJumpToNode(pendingNodes[0])}
                          className="inline-flex items-center gap-1 text-[11px] font-medium hover:underline text-left"
                          style={{ color: "var(--warn)" }}
                          title={translate(lang, "devices.pendingConvergeTitle")}
                        >
                          <AlertCircle className="w-3 h-3 shrink-0" />
                          <span>{translate(lang, "devices.pendingConverge", { count: pendingNodes.length })}</span>
                        </button>
                      ) : null}
                    </div>
                  </td>
                  <td className="py-3 px-2 max-w-[210px]">
                    {boundNodes.length ? (
                      <div className="flex flex-wrap items-center gap-1">
                        {boundNodes.slice(0, 3).map((n) => (
                          <button
                            key={n.id}
                            type="button"
                            onClick={() => onJumpToNode(n.id)}
                            className="text-[11px] px-2 py-0.5 rounded-full font-medium hover:opacity-80 whitespace-nowrap shrink-0"
                            style={{ background: "var(--badge-bg)", color: "var(--body-foreground)" }}
                          >
                            {n.name}
                          </button>
                        ))}
                        {boundNodes.length > 3 ? (
                          <span className="text-[11px] whitespace-nowrap" style={{ color: "var(--muted-foreground)" }}>
                            +{boundNodes.length - 3}
                          </span>
                        ) : null}
                      </div>
                    ) : (
                      <span style={{ color: "var(--muted-foreground)" }}>{translate(lang, "devices.unbound")}</span>
                    )}
                  </td>
                  <td className="py-3 px-2 mono text-[11.5px] whitespace-nowrap">{d.tunnelIp || "--"}</td>
                  <td className="py-3 px-2 tabular-nums text-[11.5px] whitespace-nowrap" style={{ color: "var(--muted-foreground)" }}>
                    {formatRelativeTimeLabel(d.lastHandshake, lang)}
                  </td>
                  <td className="py-3 pl-2 pr-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        disabled={revoked}
                        onClick={() => onOpenQr(d.id)}
                        title={translate(lang, "devices.action.qr")}
                        aria-label={translate(lang, "devices.action.qr")}
                        className="icon-btn-sm btn-spring"
                        style={{ color: "var(--accent)" }}
                      >
                        <QrCode className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={revoked}
                        onClick={() => onEditDevice(d.id)}
                        title={translate(lang, "devices.action.edit")}
                        aria-label={translate(lang, "devices.action.edit")}
                        className="icon-btn-sm btn-spring"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={revoked}
                        onClick={() => onRotateKey(d.id)}
                        title={translate(lang, "devices.action.rotate")}
                        aria-label={translate(lang, "devices.action.rotate")}
                        className="icon-btn-sm btn-spring"
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={revoked}
                        onClick={() => onRevokeDevice(d.id)}
                        title={translate(lang, "devices.action.revoke")}
                        aria-label={translate(lang, "devices.action.revoke")}
                        className="icon-btn-sm btn-spring"
                        style={{ color: "var(--danger)" }}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}
