import { getVersion } from "@tauri-apps/api/app";
import { openUrl } from "@tauri-apps/plugin-opener";
import { LANGS, setLang, t, type Lang } from "../i18n";
import type { KdfLevel, SuiteId } from "../lib/api";
import { h, icons } from "../lib/dom";
import { applyTheme, saveSettings, settings } from "../lib/settings";
import { segmented, toggle } from "../lib/ui";
import { rerender, store } from "../state";
import { header } from "./common";
import { checkForUpdate } from "../lib/updater";
import logoUrl from "../logo.svg";

let version = "";
getVersion().then((v) => (version = v)).catch(() => {});

const ALGOS: [string, string][] = [
  ["Argon2id v1.3", "RFC 9106"],
  ["XChaCha20-Poly1305", "STREAM, 1 MiB"],
  ["AES-256-GCM", "Cascade"],
  ["ML-KEM-1024", "FIPS 203"],
  ["X25519", "RFC 7748"],
  ["HKDF-SHA-512", "RFC 5869"],
];

export function renderSettings(): HTMLElement {
  const persist = () => saveSettings();
  return h(
    "div.view",
    null,
    header(t("set.title"), "HexSeal · RootShellDev", icons.gear),
    h(
      "div.settings-grid",
      null,
      h(
        "section.panel",
        null,
        h("h3.panel-title", null, t("set.language")),
        h(
          "div.lang-grid",
          { role: "radiogroup", "aria-label": t("set.language") },
          LANGS.map((l) =>
            h(
              "button.lang",
              {
                role: "radio",
                "aria-checked": String(l.code === settings.lang),
                class: l.code === settings.lang ? "on" : "",
                on: {
                  click: () => {
                    settings.lang = l.code as Lang;
                    setLang(settings.lang);
                    persist();
                    rerender();
                  },
                },
              },
              h("span", { html: l.flag }),
              l.name,
            ),
          ),
        ),
        h("h3.panel-title", null, t("set.theme")),
        segmented(
          [
            { value: "dark", label: t("set.dark") },
            { value: "light", label: t("set.light") },
            { value: "system", label: t("set.system") },
          ],
          settings.theme,
          (v) => {
            settings.theme = v as typeof settings.theme;
            applyTheme();
            persist();
          },
          t("set.theme"),
        ),
        toggle(t("set.clipboard"), null, settings.clearClipboard, (v) => ((settings.clearClipboard = v), persist())),
        h("h3.panel-title", null, t("upd.title")),
        toggle(t("upd.auto"), t("upd.autoHint"), settings.autoUpdate, (v) => ((settings.autoUpdate = v), persist())),
        h(
          "button.btn.secondary.sm",
          {
            on: {
              click: async (e: Event) => {
                const b = e.currentTarget as HTMLButtonElement;
                b.classList.add("busy");
                await checkForUpdate(true);
                b.classList.remove("busy");
              },
            },
          },
          h("span", { html: icons.download }),
          t("upd.check"),
        ),
      ),
      h(
        "section.panel",
        null,
        h("h3.panel-title", null, t("set.defaults")),
        h(
          "div.field",
          null,
          h("label.label", null, t("opt.level")),
          segmented<KdfLevel>(
            [
              { value: "standard", label: t("opt.standard") },
              { value: "strong", label: t("opt.strong") },
              { value: "paranoid", label: t("opt.paranoid") },
            ],
            settings.kdf,
            (v) => ((settings.kdf = v), (store.enc.kdf = v), persist()),
            t("opt.level"),
          ),
        ),
        h(
          "div.field",
          null,
          h("label.label", null, t("opt.cipher")),
          segmented<SuiteId>(
            [
              { value: "xchacha", label: t("opt.xchacha") },
              { value: "cascade", label: t("opt.cascade") },
            ],
            settings.suite,
            (v) => ((settings.suite = v), (store.enc.suite = v), persist()),
            t("opt.cipher"),
          ),
        ),
        toggle(t("opt.hideName"), null, settings.hideName, (v) => ((settings.hideName = v), (store.enc.hideName = v), persist())),
        toggle(t("opt.shred"), null, settings.shredOriginals, (v) => ((settings.shredOriginals = v), (store.enc.shred = v), persist())),
      ),
      h(
        "section.panel.about",
        null,
        h("div.about-head", null, h("img.about-logo", { src: logoUrl, alt: "" }), h("div", null, h("strong", null, "HexSeal"), h("span", null, t("set.version", { v: version || "1.0.0" })), h("span.dim", null, "© 2026 RootShellDev · MIT"))),
        h("h3.panel-title", null, t("set.algorithms")),
        h(
          "ul.algos",
          null,
          ALGOS.map(([a, b]) => h("li", null, h("span.mono", null, a), h("small", null, b))),
        ),
        h(
          "div.row.gap",
          null,
          h("button.btn.ghost.sm", { on: { click: () => openUrl("https://rootshelldev.org") } }, h("span", { html: icons.external }), t("set.website")),
          h("button.btn.ghost.sm", { on: { click: () => openUrl("https://github.com/RootShellDev/hexseal") } }, h("span", { html: icons.external }), t("set.source")),
        ),
      ),
    ),
  );
}
