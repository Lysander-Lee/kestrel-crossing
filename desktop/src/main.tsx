import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { TrayPopover } from "./components/TrayPopover";
import "./styles/tailwind.css";

const isTrayPopover =
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("view") === "tray";

if (isTrayPopover) {
  document.documentElement.style.background = "transparent";
  document.body.style.background = "transparent";
  document.body.style.overflow = "hidden";
  document.documentElement.dataset.ready = "1";
}

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      {isTrayPopover ? <TrayPopover /> : <App />}
    </StrictMode>
  );
}
