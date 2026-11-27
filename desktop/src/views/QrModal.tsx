import { Copy, Download, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { encode } from "uqr";
import { Locale, translate } from "../i18n";
import { NodeShareUri } from "../types/api";

export interface QrModalData {
  mode: "device" | "subscription";
  title: string;
  paneLabel: string;
  paneBadge: string;
  downloadLabel: string;
  copyLabel: string;
  qrValue: string;
  meta: string;
  text: string;
  deviceSlug?: string;
  lanUrl?: string;
  shadowrocketSubUri?: string;
  nodeUris?: NodeShareUri[];
  scopeLabel?: string;
}

interface QrModalProps {
  data: QrModalData | null;
  lang: Locale;
  onClose: () => void;
  onCopy: (text: string, mode: "device" | "lan-sub" | "node-uri" | "local-sub") => void;
  onDownload: () => void;
}

function encodeQrSvgData(value: string): { size: number; path: string } {
  const payload = value || "about:blank";
  let qr;
  try {
    qr = encode(payload, { ecc: "M", border: 2 });
  } catch {
    qr = encode(payload, { ecc: "L", border: 2 });
  }
  const parts: string[] = [];
  for (let r = 0; r < qr.size; r += 1) {
    const row = qr.data[r];
    for (let c = 0; c < qr.size; c += 1) {
      if (row[c]) {
        parts.push(`M${c} ${r}h1v1h-1z`);
      }
    }
  }
  return { size: qr.size, path: parts.join("") };
}

function redactShareUri(uri: string): string {
  try {
    const hashIdx = uri.indexOf("#");
    const base = hashIdx >= 0 ? uri.slice(0, hashIdx) : uri;
    const hash = hashIdx >= 0 ? uri.slice(hashIdx) : "";
    if (base.startsWith("vless://") || base.startsWith("hysteria2://")) {
      const schemeIdx = base.indexOf("://") + 3;
      const atIdx = base.indexOf("@", schemeIdx);
      if (atIdx > schemeIdx) {
        return `${base.slice(0, schemeIdx)}***REDACTED***${base.slice(atIdx)}${hash}`;
      }
    }
    if (base.startsWith("wg://")) {
      return `${base.replace(/privateKey=[^&]+/g, "privateKey=***REDACTED***")}${hash}`;
    }
    return uri;
  } catch {
    return uri;
  }
}

export function QrModal({ data, lang, onClose, onCopy, onDownload }: QrModalProps) {
  const [subTab, setSubTab] = useState<"shadowrocket" | "direct">("shadowrocket");
  const [selectedNodeId, setSelectedNodeId] = useState<string>("");

  useEffect(() => {
    if (!data) return;
    if (data.mode === "subscription") {
      if (data.shadowrocketSubUri) {
        setSubTab("shadowrocket");
      } else if (data.nodeUris && data.nodeUris.length > 0) {
        setSubTab("direct");
      } else {
        setSubTab("shadowrocket");
      }
      setSelectedNodeId(data.nodeUris?.[0]?.id || "");
    }
  }, [data]);

  const nodeUris = data?.nodeUris || [];
  const selectedNode = useMemo(
    () => nodeUris.find((n) => n.id === selectedNodeId) || nodeUris[0] || null,
    [nodeUris, selectedNodeId]
  );

  const activeState = useMemo(() => {
    if (!data) {
      return {
        qrPayload: "",
        copyText: "",
        copyKind: "device" as const,
        copyLabel: "",
        paneLabel: "",
        paneBadge: "",
        previewText: "",
        hintText: "",
      };
    }
    if (data.mode === "device") {
      return {
        qrPayload: data.qrValue,
        copyText: data.text,
        copyKind: "device" as const,
        copyLabel: data.copyLabel,
        paneLabel: data.paneLabel,
        paneBadge: data.paneBadge,
        previewText: data.text,
        hintText: "",
      };
    }

    if (subTab === "direct" && selectedNode) {
      return {
        qrPayload: selectedNode.uri,
        copyText: selectedNode.uri,
        copyKind: "node-uri" as const,
        copyLabel: translate(lang, "qrModal.copyNodeUri"),
        paneLabel: `${selectedNode.name} (${selectedNode.protocol})`,
        paneBadge: translate(lang, "qrModal.directPaneBadge"),
        previewText: redactShareUri(selectedNode.uri),
        hintText: translate(lang, "qrModal.directHint"),
      };
    }

    if (data.shadowrocketSubUri && data.lanUrl) {
      return {
        qrPayload: data.shadowrocketSubUri,
        copyText: data.lanUrl,
        copyKind: "lan-sub" as const,
        copyLabel: translate(lang, "qrModal.copyLanSub"),
        paneLabel: data.paneLabel,
        paneBadge: translate(lang, "qrModal.lanPaneBadge"),
        previewText: data.text,
        hintText: translate(lang, "qrModal.lanHint"),
      };
    }

    return {
      qrPayload: data.qrValue,
      copyText: data.lanUrl || data.qrValue,
      copyKind: "local-sub" as const,
      copyLabel: data.copyLabel,
      paneLabel: data.paneLabel,
      paneBadge: data.paneBadge,
      previewText: data.text,
      hintText: data.nodeUris?.length ? translate(lang, "qrModal.noLanHint") : "",
    };
  }, [data, lang, selectedNode, subTab]);

  const qrSvg = useMemo(() => encodeQrSvgData(activeState.qrPayload), [activeState.qrPayload]);

  if (!data) return null;
  const showSubTabs = data.mode === "subscription" && (Boolean(data.shadowrocketSubUri) || nodeUris.length > 0);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="modal-mask absolute inset-0 z-40 flex items-center justify-center p-4"
    >
      <div className="sheet-glass w-full max-w-[640px] rounded-2xl overflow-hidden sheet-enter">
        <div className="px-6 py-4 border-b flex items-center justify-between" style={{ borderColor: "var(--border)" }}>
          <h3 className="text-[15px] font-semibold tracking-[-0.015em]">{data.title}</h3>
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

        {showSubTabs ? (
          <div className="px-6 pt-4 flex flex-wrap items-center justify-between gap-3">
            <div
              className="inline-flex p-0.5 rounded-xl border text-[12px]"
              style={{ background: "var(--surface-elevated)", borderColor: "var(--border)" }}
            >
              <button
                type="button"
                onClick={() => setSubTab("shadowrocket")}
                className="px-3 py-1 rounded-[10px] font-medium transition-colors"
                style={
                  subTab === "shadowrocket"
                    ? { background: "var(--card)", color: "var(--foreground)", boxShadow: "0 1px 2px rgba(0,0,0,0.06)" }
                    : { color: "var(--muted-foreground)" }
                }
              >
                {translate(lang, "qrModal.tabShadowrocket")}
              </button>
              {nodeUris.length > 0 ? (
                <button
                  type="button"
                  onClick={() => setSubTab("direct")}
                  className="px-3 py-1 rounded-[10px] font-medium transition-colors"
                  style={
                    subTab === "direct"
                      ? { background: "var(--card)", color: "var(--foreground)", boxShadow: "0 1px 2px rgba(0,0,0,0.06)" }
                      : { color: "var(--muted-foreground)" }
                  }
                >
                  {translate(lang, "qrModal.tabDirect")} ({nodeUris.length})
                </button>
              ) : null}
            </div>

            {subTab === "direct" && nodeUris.length > 1 ? (
              <label className="inline-flex items-center gap-2 text-[12px]">
                <span style={{ color: "var(--muted-foreground)" }}>{translate(lang, "qrModal.selectNode")}</span>
                <select
                  value={selectedNode?.id || ""}
                  onChange={(e) => setSelectedNodeId(e.target.value)}
                  className="px-2.5 py-1 rounded-lg border text-[12px] font-medium"
                  style={{
                    background: "var(--card)",
                    borderColor: "var(--border)",
                    color: "var(--foreground)",
                  }}
                >
                  {nodeUris.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name} ({n.protocol})
                    </option>
                  ))}
                </select>
              </label>
            ) : null}
          </div>
        ) : null}

        <div className="p-6 grid grid-cols-12 gap-5 items-start">
          <div className="col-span-12 sm:col-span-5 flex flex-col items-center gap-2.5">
            <div className="p-2.5 rounded-xl bg-white border" style={{ borderColor: "var(--border)" }}>
              <svg
                className="w-44 h-44 block"
                viewBox={`0 0 ${qrSvg.size} ${qrSvg.size}`}
                shapeRendering="crispEdges"
                role="img"
                aria-label={data.title}
              >
                <rect width={qrSvg.size} height={qrSvg.size} fill="#ffffff" />
                <path d={qrSvg.path} fill="#1d1d1f" />
              </svg>
            </div>
            <div className="text-[11px] mono text-center" style={{ color: "var(--muted-foreground)" }}>
              {data.meta}
            </div>
          </div>
          <div className="col-span-12 sm:col-span-7 space-y-2.5 min-w-0">
            <div className="flex items-center justify-between gap-2 text-[11px]" style={{ color: "var(--muted-foreground)" }}>
              <span className="font-medium truncate">{activeState.paneLabel}</span>
              <span className="mono shrink-0" style={{ color: "var(--ok)" }}>
                {activeState.paneBadge}
              </span>
            </div>
            <pre
              className="mono text-[11px] leading-relaxed p-3.5 rounded-xl border overflow-x-auto select-all whitespace-pre-wrap break-all max-h-[190px]"
              style={{ background: "var(--card)", borderColor: "var(--border)", color: "var(--foreground)" }}
            >
              {activeState.previewText}
            </pre>
            {activeState.hintText ? (
              <p className="text-[11.5px] leading-relaxed" style={{ color: "var(--muted-foreground)" }}>
                {activeState.hintText}
              </p>
            ) : null}
          </div>
        </div>

        <div
          className="px-6 py-3.5 border-t flex items-center justify-end gap-2"
          style={{ background: "var(--surface-footer)", borderColor: "var(--border)" }}
        >
          <button
            type="button"
            onClick={onDownload}
            className="btn-spring px-3.5 py-1.5 rounded-lg border text-[12px] font-medium inline-flex items-center gap-1.5"
            style={{ background: "var(--card)", borderColor: "var(--border)" }}
          >
            <Download className="w-3.5 h-3.5" />
            <span>{data.downloadLabel}</span>
          </button>
          <button
            type="button"
            onClick={() => onCopy(activeState.copyText, activeState.copyKind)}
            className="btn-spring px-4 py-1.5 rounded-full text-[12px] font-semibold text-white inline-flex items-center gap-1.5"
            style={{ background: "var(--accent)" }}
          >
            <Copy className="w-3.5 h-3.5" />
            <span>{activeState.copyLabel}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
