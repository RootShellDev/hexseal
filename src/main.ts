import "@fontsource-variable/space-grotesk";
import "@fontsource-variable/jetbrains-mono";
import "./styles/app.css";

import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { setLang, t } from "./i18n";
import { api, type LaunchRequest } from "./lib/api";
import { clear, h, icons } from "./lib/dom";
import { applyTheme, settings } from "./lib/settings";
import logoUrl from "./logo.svg";
import { addPaths, onChange, refreshKeys, store, type View } from "./state";
import { renderDecrypt } from "./views/decrypt";
import { renderEncrypt } from "./views/encrypt";
import { renderKeys } from "./views/keys";
import { renderSettings } from "./views/settings";
import { renderShred } from "./views/shred";
import { openVaultFromLaunch, refreshMounted, renderVaults } from "./views/vaults";
import { scheduleAutoUpdate } from "./lib/updater";

const win = getCurrentWindow();
const app = document.getElementById("app")!;

const NAV: { view: View; icon: string; key: Parameters<typeof t>[0] }[] = [
  { view: "encrypt", icon: icons.lock, key: "nav.encrypt" },
  { view: "decrypt", icon: icons.unlock, key: "nav.decrypt" },
  { view: "vaults", icon: icons.drive, key: "nav.vaults" },
  { view: "keys", icon: icons.key, key: "nav.keys" },
  { view: "shred", icon: icons.shred, key: "nav.shred" },
];

function titlebar(): HTMLElement {
  const wb = (icon: string, label: string, fn: () => void, cls = "") => h("button.win-btn", { class: cls, "aria-label": label, title: label, html: icon, on: { click: fn } });
  return h(
    "header.titlebar",
    { "data-tauri-drag-region": "" },
    h("div.tb-brand", { "data-tauri-drag-region": "" }, h("img", { src: logoUrl, alt: "", width: 18, height: 18 }), h("span", null, "HexSeal"), h("small", null, t("app.tagline"))),
    h(
      "div.tb-controls",
      null,
      wb(icons.min, t("win.minimize"), () => win.minimize()),
      wb(icons.max, t("win.maximize"), () => win.toggleMaximize()),
      wb(icons.x, t("win.close"), () => win.close(), "close"),
    ),
  );
}

function sidebar(): HTMLElement {
  const item = (v: View, icon: string, label: string) =>
    h(
      "button.nav-item",
      { class: store.view === v ? "on" : "", "aria-current": store.view === v ? "page" : false, on: { click: () => go(v) } },
      h("span.nav-icon", { html: icon }),
      h("span", null, label),
      v === "decrypt" && store.dec.items.length > 0 && h("span.nav-count", null, String(store.dec.items.length)),
      v === "encrypt" && store.enc.items.length > 0 && h("span.nav-count", null, String(store.enc.items.length)),
    );
  return h(
    "nav.sidebar",
    { "aria-label": "HexSeal" },
    h("div.nav-group", null, NAV.map((n) => item(n.view, n.icon, t(n.key)))),
    h("div.nav-spacer"),
    h("div.pq-card", null, h("span", { html: icons.atom }), h("div", null, h("strong", null, "ML-KEM-1024"), h("small", null, "FIPS 203 · Post-Quantum"))),
    item("settings", icons.gear, t("nav.settings")),
  );
}

function renderView(): HTMLElement {
  switch (store.view) {
    case "decrypt":
      return renderDecrypt();
    case "vaults":
      return renderVaults();
    case "keys":
      return renderKeys();
    case "shred":
      return renderShred();
    case "settings":
      return renderSettings();
    default:
      return renderEncrypt();
  }
}

let main: HTMLElement;
let side: HTMLElement;

function render() {
  const scroll = main?.scrollTop ?? 0;
  const sameView = main?.dataset.view === store.view;
  clear(app);
  side = sidebar();
  main = h("main.content", { "data-view": store.view }, renderView());
  app.append(titlebar(), h("div.shell", null, side, main));
  if (sameView) main.scrollTop = scroll;
}

function go(v: View) {
  store.view = v;
  render();
  if (v === "vaults") refreshMounted().then(render);
}

onChange(render);

// ---------------------------------------------------------- drag & drop ---

let dragDepth = false;
function setDragging(on: boolean) {
  if (dragDepth === on) return;
  dragDepth = on;
  document.body.classList.toggle("dragging", on);
}

getCurrentWebview().onDragDropEvent((e) => {
  const p = e.payload;
  if (p.type === "enter" || p.type === "over") setDragging(true);
  else if (p.type === "leave") setDragging(false);
  else if (p.type === "drop") {
    setDragging(false);
    const target = store.view === "decrypt" ? "decrypt" : store.view === "shred" ? "shred" : "auto";
    addPaths(target, p.paths);
  }
});

// ----------------------------------------------- Explorer / file opening ---

let pending: LaunchRequest | null = null;
let timer: number | undefined;
function queueLaunch(req: LaunchRequest) {
  // Explorer starts one process per selected file; merge them.
  if (pending && pending.mode === req.mode) pending.paths.push(...req.paths);
  else pending = { ...req, paths: [...req.paths] };
  clearTimeout(timer);
  timer = window.setTimeout(() => {
    const r = pending!;
    pending = null;
    const vaults = r.paths.filter((p) => p.toLowerCase().endsWith(".hxv"));
    const rest = r.paths.filter((p) => !p.toLowerCase().endsWith(".hxv"));
    if (vaults.length && r.mode !== "shred") {
      store.view = "vaults";
      render();
      openVaultFromLaunch(vaults);
    }
    if (rest.length || r.mode === "shred") addPaths(r.mode === "auto" ? "auto" : r.mode, r.mode === "shred" ? r.paths : rest);
  }, 250);
}

// ------------------------------------------------------------- startup ---

async function start() {
  setLang(settings.lang);
  applyTheme();
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", applyTheme);
  document.addEventListener("contextmenu", (e) => {
    if (!(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) e.preventDefault();
  });
  await refreshKeys();
  await refreshMounted();
  render();
  await listen<LaunchRequest>("hexseal://open", (e) => queueLaunch(e.payload));
  const req = await api.launchRequest();
  if (req) queueLaunch(req);
  scheduleAutoUpdate();
}

start();
