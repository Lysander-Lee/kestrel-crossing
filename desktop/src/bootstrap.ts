import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { MESSAGES, normalizeLocale, translate } from "./i18n";
import "./styles/tailwind.css";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
    __pvmApi?: (method: string, path: string, body?: unknown) => Promise<unknown>;
    __pvmI18n?: {
      MESSAGES: typeof MESSAGES;
      normalizeLocale: typeof normalizeLocale;
      translate: typeof translate;
    };
    __pvmWindow?: {
      minimize: () => Promise<void>;
      toggleMaximize: () => Promise<void>;
      close: () => Promise<void>;
      startDragging: () => Promise<void>;
      isMaximized: () => Promise<boolean>;
      onResized: (cb: () => void) => Promise<() => void>;
    };
    __pvmBridgeReady?: boolean;
  }
}

if (typeof window !== "undefined") {
  window.__pvmI18n = { MESSAGES, normalizeLocale, translate };
  if (window.__TAURI_INTERNALS__) {
    const appWindow = getCurrentWindow();
    window.__pvmWindow = {
      minimize: () => appWindow.minimize(),
      toggleMaximize: () => appWindow.toggleMaximize(),
      close: () => appWindow.close(),
      startDragging: () => appWindow.startDragging(),
      isMaximized: () => appWindow.isMaximized(),
      onResized: (cb: () => void) => appWindow.onResized(() => cb()),
    };
    window.__pvmApi = async (method: string, path: string, body?: unknown) => {
      try {
        return await invoke("api_dispatch", {
          method: method.toUpperCase(),
          path,
          body: body ?? null,
        });
      } catch (err) {
        if (err instanceof Error) throw err;
        const msg =
          typeof err === "string"
            ? err
            : err && typeof err === "object" && "message" in err
              ? String((err as { message: unknown }).message)
              : String(err ?? "未知错误");
        throw new Error(msg);
      }
    };
  }
  window.__pvmBridgeReady = true;
  window.dispatchEvent(new Event("pvm-bridge-ready"));
}
