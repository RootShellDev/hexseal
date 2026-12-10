import { detectLang, type Lang } from "../i18n";
import type { KdfLevel, SuiteId } from "./api";

export interface Settings {
  lang: Lang;
  theme: "dark" | "light" | "system";
  kdf: KdfLevel;
  suite: SuiteId;
  hideName: boolean;
  shredOriginals: boolean;
  shredPasses: number;
  clearClipboard: boolean;
  autoUpdate: boolean;
}

const KEY = "hexseal.settings.v1";

const defaults = (): Settings => ({
  lang: detectLang(),
  theme: "dark",
  kdf: "standard",
  suite: "xchacha",
  hideName: false,
  shredOriginals: false,
  shredPasses: 1,
  clearClipboard: true,
  autoUpdate: true,
});

function load(): Settings {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) return { ...defaults(), ...JSON.parse(raw) };
  } catch {
    /* storage unavailable – fall back to defaults */
  }
  return defaults();
}

export const settings: Settings = load();

export function saveSettings() {
  try {
    localStorage.setItem(KEY, JSON.stringify(settings));
  } catch {
    /* ignore */
  }
}

export function applyTheme() {
  const sys = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.dataset.theme = settings.theme === "system" ? sys : settings.theme;
}
