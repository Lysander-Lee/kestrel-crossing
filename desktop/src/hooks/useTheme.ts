import { useEffect } from "react";
import { ThemePreference } from "../types/api";

export function resolveThemePreference(pref: ThemePreference | string): "light" | "dark" {
  if (pref === "dark" || pref === "light") return pref;
  const prefersDark =
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  return prefersDark ? "dark" : "light";
}

function setResolvedTheme(resolved: "light" | "dark") {
  const root = document.documentElement;
  if (root.dataset.theme === resolved) return;
  root.classList.add("theme-switching");
  root.dataset.theme = resolved;
  void root.offsetHeight;
  requestAnimationFrame(() => {
    root.classList.remove("theme-switching");
  });
}

export function useTheme(themePref: ThemePreference) {
  useEffect(() => {
    const pref: ThemePreference =
      themePref === "light" || themePref === "dark" || themePref === "system" ? themePref : "system";
    setResolvedTheme(resolveThemePreference(pref));
    try {
      localStorage.setItem("pvm_theme", pref);
    } catch {
      // ignore storage errors
    }

    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => {
      if (pref === "system") {
        setResolvedTheme(resolveThemePreference("system"));
      }
    };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [themePref]);
}
