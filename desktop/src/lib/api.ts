import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export async function apiJson<T = unknown>(
  url: string,
  options?: { method?: string; body?: unknown }
): Promise<T> {
  const method = (options?.method || "GET").toUpperCase();
  let parsedBody: unknown = null;
  if (typeof options?.body === "string" && options.body.trim()) {
    parsedBody = JSON.parse(options.body);
  } else if (options?.body !== undefined && options?.body !== null) {
    parsedBody = options.body;
  }

  if (isTauriRuntime()) {
    try {
      return await invoke<T>("api_dispatch", {
        method,
        path: url,
        body: parsedBody,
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
  }

  const res = await fetch(url, {
    method,
    headers: parsedBody !== null ? { "Content-Type": "application/json" } : {},
    body: parsedBody !== null ? JSON.stringify(parsedBody) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg =
      data && typeof data === "object" && "error" in data
        ? String((data as { error: unknown }).error)
        : `请求失败 (${res.status})`;
    throw new Error(errMsg);
  }
  return data as T;
}

export interface WindowBridge {
  minimize: () => Promise<void>;
  toggleMaximize: () => Promise<void>;
  close: () => Promise<void>;
  startDragging: () => Promise<void>;
  isMaximized: () => Promise<boolean>;
  onResized: (cb: () => void) => Promise<() => void>;
}

export function getWindowBridge(): WindowBridge | null {
  if (!isTauriRuntime()) return null;
  const appWindow = getCurrentWindow();
  return {
    minimize: () => appWindow.minimize(),
    toggleMaximize: () => appWindow.toggleMaximize(),
    close: () => appWindow.close(),
    startDragging: () => appWindow.startDragging(),
    isMaximized: () => appWindow.isMaximized(),
    onResized: (cb: () => void) => appWindow.onResized(() => cb()),
  };
}
