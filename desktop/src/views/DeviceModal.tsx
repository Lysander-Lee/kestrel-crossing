import { Check, KeyRound, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { PillSelect } from "../components/PillSelect";
import { Locale, translate } from "../i18n";
import { getProtocolMeta, resolveRegionMeta } from "../lib/region";
import { DeviceItem, NodeItem, ToastTone } from "../types/api";

export interface DeviceFormSubmit {
  editingDeviceId: string | null;
  name: string;
  platform: string;
  nodeIds: string[];
  wgPublicKey: string;
}

interface DeviceModalProps {
  open: boolean;
  editingDevice: DeviceItem | null;
  nodes: NodeItem[];
  selectedNodeId: string | null;
  lang: Locale;
  onToast?: (msg: string, tone?: ToastTone) => void;
  onClose: () => void;
  onSave: (data: DeviceFormSubmit) => void;
}

export function DeviceModal({
  open,
  editingDevice,
  nodes,
  selectedNodeId,
  lang,
  onToast,
  onClose,
  onSave,
}: DeviceModalProps) {
  const [name, setName] = useState("");
  const [nameError, setNameError] = useState(false);
  const [platform, setPlatform] = useState("mobile");
  const [selectedNodes, setSelectedNodes] = useState<string[]>([]);
  const [wgPublicKey, setWgPublicKey] = useState("");
  const nameInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setNameError(false);
    if (editingDevice) {
      setName(editingDevice.name);
      setPlatform(editingDevice.platform || "mobile");
      const bound = Array.isArray(editingDevice.nodeIds) && editingDevice.nodeIds.length
        ? editingDevice.nodeIds
        : editingDevice.nodeId
          ? [editingDevice.nodeId]
          : [];
      setSelectedNodes(bound.filter((id) => nodes.some((n) => n.id === id)));
      setWgPublicKey(editingDevice.wgCustody === "client" ? editingDevice.pubKey : "");
      return;
    }
    setName("");
    setPlatform("mobile");
    setWgPublicKey("");
    if (nodes.length) {
      // Default to binding all available nodes so 1 device subscription covers all VPS nodes.
      setSelectedNodes(nodes.map((n) => n.id));
    } else if (selectedNodeId) {
      setSelectedNodes([selectedNodeId]);
    } else {
      setSelectedNodes([]);
    }
  }, [open, editingDevice, nodes, selectedNodeId]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const toggleNode = (id: string) => {
    setSelectedNodes((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleSubmit = () => {
    const cleanName = name.trim();
    if (!cleanName) {
      setNameError(true);
      nameInputRef.current?.focus();
      onToast?.(translate(lang, "deviceModal.errNameRequired"), "warn");
      return;
    }
    setNameError(false);
    onSave({
      editingDeviceId: editingDevice ? editingDevice.id : null,
      name: cleanName,
      platform,
      nodeIds: selectedNodes,
      wgPublicKey: wgPublicKey.trim(),
    });
  };

  const hasWgSelected = selectedNodes.some((id) => nodes.find((n) => n.id === id)?.protocol === "wireguard");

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
          editingDevice
            ? translate(lang, "deviceModal.editTitle", { name: editingDevice.name })
            : translate(lang, "deviceModal.title")
        }
        className="sheet-glass w-full max-w-[520px] max-h-[calc(100vh-32px)] rounded-2xl overflow-hidden sheet-enter flex flex-col"
      >
        <div className="px-6 py-4 border-b flex items-center justify-between" style={{ borderColor: "var(--border)" }}>
          <h3 className="text-[15px] font-semibold tracking-[-0.015em]">
            {editingDevice
              ? translate(lang, "deviceModal.editTitle", { name: editingDevice.name })
              : translate(lang, "deviceModal.title")}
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

        <div className="p-6 space-y-4 text-[12px] max-h-[70vh] overflow-y-auto">
          <div className="grid grid-cols-12 gap-3">
            <div className="col-span-7">
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "deviceModal.name")}
              </label>
              <input
                ref={nameInputRef}
                type="text"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  if (nameError && e.target.value.trim()) setNameError(false);
                }}
                placeholder="iPhone 16 Pro / MacBook Pro"
                className="field-input"
                style={nameError ? { borderColor: "var(--danger)" } : undefined}
              />
            </div>
            <div className="col-span-5">
              <label className="block mb-1 font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "deviceModal.platform")}
              </label>
              <PillSelect
                value={platform}
                options={[
                  { value: "mobile", label: translate(lang, "deviceModal.mobile") },
                  { value: "laptop", label: translate(lang, "deviceModal.laptop") },
                  { value: "desktop", label: translate(lang, "deviceModal.desktop") },
                ]}
                alignRight={false}
                minWidth="100%"
                ariaLabel={translate(lang, "deviceModal.platform")}
                onChange={setPlatform}
              />
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label className="font-medium" style={{ color: "var(--muted-foreground)" }}>
                {translate(lang, "deviceModal.boundNodes")} ({selectedNodes.length}/{nodes.length})
              </label>
              <div className="flex items-center gap-2 text-[11px]">
                <button
                  type="button"
                  onClick={() => setSelectedNodes(nodes.map((n) => n.id))}
                  style={{ color: "var(--accent)" }}
                >
                  {translate(lang, "deviceModal.selectAll")}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedNodes([])}
                  style={{ color: "var(--muted-foreground)" }}
                >
                  {translate(lang, "deviceModal.clearAll")}
                </button>
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 max-h-[200px] overflow-y-auto pr-1">
              {nodes.map((n) => {
                const checked = selectedNodes.includes(n.id);
                const pm = getProtocolMeta(n.protocol);
                return (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => toggleNode(n.id)}
                    className="p-2.5 rounded-xl border text-left transition-colors flex items-center justify-between gap-2"
                    style={{
                      background: checked ? "var(--accent-soft)" : "var(--card)",
                      borderColor: checked ? "var(--accent)" : "var(--border)",
                    }}
                  >
                    <div className="min-w-0">
                      <div className="font-semibold text-[12px] truncate">{n.name}</div>
                      <div className="text-[11px] truncate" style={{ color: "var(--muted-foreground)" }}>
                        {pm.short} · {resolveRegionMeta(n.region, n.countryCode, lang).label}
                      </div>
                    </div>
                    <span
                      className="w-4 h-4 rounded-md border flex items-center justify-center shrink-0"
                      style={{
                        background: checked ? "var(--accent)" : "transparent",
                        borderColor: checked ? "var(--accent)" : "var(--border)",
                        color: "#fff",
                      }}
                    >
                      {checked ? <Check className="w-3 h-3" /> : null}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="flex items-center gap-1.5 font-medium" style={{ color: "var(--muted-foreground)" }}>
              <KeyRound className="w-3.5 h-3.5" />
              <span>{translate(lang, "deviceModal.wgPubKeyLabel")}</span>
            </label>
            <input
              type="text"
              value={wgPublicKey}
              onChange={(e) => setWgPublicKey(e.target.value)}
              placeholder={translate(lang, "deviceModal.wgPubKeyPlaceholder")}
              className="field-input mono text-[11.5px]"
            />
            <div className="text-[11px] leading-relaxed" style={{ color: "var(--tertiary-foreground)" }}>
              {hasWgSelected
                ? translate(lang, "deviceModal.wgCustodyHint")
                : translate(lang, "deviceModal.multiProtoHint")}
            </div>
          </div>
        </div>

        <div
          className="px-6 py-3.5 border-t flex items-center justify-between gap-2 shrink-0"
          style={{ background: "var(--surface-footer)", borderColor: "var(--border)" }}
        >
          {!editingDevice ? (
            <button
              type="button"
              onClick={() => {
                setName("iPhone 16 Pro");
                setPlatform("mobile");
              }}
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
              disabled={selectedNodes.length === 0}
              onClick={handleSubmit}
              className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white disabled:opacity-45 disabled:cursor-not-allowed"
              style={{ background: "var(--accent)" }}
            >
              {editingDevice ? translate(lang, "common.save") : translate(lang, "deviceModal.submit")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
