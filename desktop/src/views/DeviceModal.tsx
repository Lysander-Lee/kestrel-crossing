import { X } from "lucide-react";
import { useEffect, useState } from "react";
import { Locale, translate } from "../i18n";
import { resolveRegionMeta } from "../lib/region";
import { DeviceItem, NodeItem } from "../types/api";

interface DeviceModalProps {
  open: boolean;
  nodes: NodeItem[];
  devices: DeviceItem[];
  selectedNodeId: string | null;
  lang: Locale;
  onClose: () => void;
  onSave: (data: { name: string; platform: string; nodeId: string; tunnelIp: string }) => void;
}

export function DeviceModal({
  open,
  nodes,
  devices,
  selectedNodeId,
  lang,
  onClose,
  onSave,
}: DeviceModalProps) {
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState("mobile");
  const [nodeId, setNodeId] = useState("");

  useEffect(() => {
    if (!open) return;
    setName("");
    setPlatform("mobile");
    if (selectedNodeId && nodes.some((n) => n.id === selectedNodeId)) {
      setNodeId(selectedNodeId);
    } else if (nodes.length) {
      setNodeId(nodes[0].id);
    } else {
      setNodeId("");
    }
  }, [open, nodes, selectedNodeId]);

  if (!open) return null;

  const computeNextTunnelIp = (targetNodeId: string) => {
    const node = nodes.find((n) => n.id === targetNodeId);
    const prefix = node && node.subnet ? node.subnet.split(".").slice(0, 3).join(".") : "10.203.219";
    const usedOctets = devices
      .filter((d) => d.nodeId === targetNodeId)
      .map((d) => Number(d.tunnelIp.split("/")[0].split(".")[3]) || 10);
    let next = 10;
    while (usedOctets.includes(next)) next += 1;
    return `${prefix}.${next}/32`;
  };

  const ipPreview = computeNextTunnelIp(nodeId);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="modal-mask absolute inset-0 z-40 flex items-center justify-center p-4"
    >
      <div className="sheet-glass w-full max-w-[460px] rounded-2xl overflow-hidden sheet-enter">
        <div className="px-6 py-4 border-b flex items-center justify-between" style={{ borderColor: "var(--border)" }}>
          <h3 className="text-[15px] font-semibold tracking-[-0.015em]">{translate(lang, "deviceModal.title")}</h3>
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

        <div className="p-6 space-y-3.5 text-[12px]">
          <div>
            <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
              {translate(lang, "deviceModal.name")}
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="iPad Pro M4"
              className="field-input"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "deviceModal.platform")}
              </label>
              <select
                value={platform}
                onChange={(e) => setPlatform(e.target.value)}
                className="field-input appearance-none"
              >
                <option value="desktop">{translate(lang, "deviceModal.desktop")}</option>
                <option value="laptop">{translate(lang, "deviceModal.laptop")}</option>
                <option value="mobile">{translate(lang, "deviceModal.mobile")}</option>
              </select>
            </div>
            <div>
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "deviceModal.node")}
              </label>
              <select
                value={nodeId}
                onChange={(e) => setNodeId(e.target.value)}
                className="field-input appearance-none"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({resolveRegionMeta(n.region, n.countryCode, lang).label})
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div
            className="px-3.5 py-2.5 rounded-lg border flex items-center justify-between"
            style={{ background: "var(--card)", borderColor: "var(--border)" }}
          >
            <span style={{ color: "var(--muted-foreground)" }}>{translate(lang, "deviceModal.autoIp")}</span>
            <span className="mono font-semibold" style={{ color: "var(--accent)" }}>
              {ipPreview}
            </span>
          </div>
        </div>

        <div
          className="px-6 py-3.5 border-t flex items-center justify-end gap-2"
          style={{ background: "var(--surface-footer)", borderColor: "var(--border)" }}
        >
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
            onClick={() =>
              onSave({
                name: name.trim() || "iPad Pro M4",
                platform,
                nodeId,
                tunnelIp: ipPreview,
              })
            }
            className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white"
            style={{ background: "var(--accent)" }}
          >
            {translate(lang, "deviceModal.submit")}
          </button>
        </div>
      </div>
    </div>
  );
}
