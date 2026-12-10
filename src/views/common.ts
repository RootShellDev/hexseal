import { t } from "../i18n";
import { basename, formatBytes, h, icons } from "../lib/dom";
import { pickFiles, pickFolder, pickFolders } from "../lib/pick";
import type { PathInfo } from "../lib/api";
import { addPaths, rerender } from "../state";
import { dropzone, itemList, segmented } from "../lib/ui";

export function header(title: string, subtitle: string, icon: string): HTMLElement {
  return h("header.view-head", null, h("div.view-icon", { html: icon }), h("div", null, h("h1", null, title), h("p", null, subtitle)));
}

export function sourcePanel(opts: {
  target: "encrypt" | "decrypt" | "shred";
  title: string;
  items: PathInfo[];
  setItems: (v: PathInfo[]) => void;
  folders: boolean;
  filters?: { name: string; extensions: string[] }[];
  extra?: (p: PathInfo) => Node | null;
}): HTMLElement {
  const btns = [
    h("button.btn.secondary", { on: { click: async () => addPaths(opts.target, await pickFiles(opts.filters)) } }, h("span", { html: icons.file }), t("btn.addFiles")),
    opts.folders && h("button.btn.secondary", { on: { click: async () => addPaths(opts.target, await pickFolders()) } }, h("span", { html: icons.folder }), t("btn.addFolder")),
  ].filter(Boolean) as HTMLElement[];
  const total = opts.items.reduce((a, p) => a + p.size, 0);
  return h(
    "section.panel.source",
    null,
    dropzone(opts.title, btns, opts.items.length > 0),
    opts.items.length > 0 &&
      h(
        "div.list-wrap",
        null,
        h(
          "div.list-head",
          null,
          h("span", null, t("items.total", { n: opts.items.length, size: formatBytes(total) })),
          h("button.link", { on: { click: () => (opts.setItems([]), rerender()) } }, t("btn.clear")),
        ),
        itemList(opts.items, (i) => (opts.setItems(opts.items.filter((_, j) => j !== i)), rerender()), opts.extra),
      ),
  );
}

export function outputPicker(value: string | null, set: (v: string | null) => void): HTMLElement {
  const chooser = h(
    "div.output",
    null,
    segmented(
      [
        { value: "same", label: t("opt.sameFolder") },
        { value: "custom", label: value ? basename(value) : t("opt.chooseFolder") },
      ],
      value ? "custom" : "same",
      async (v) => {
        if (v === "same") set(null);
        else {
          const d = await pickFolder();
          set(d ?? value);
        }
        rerender();
      },
      t("opt.output"),
    ),
  );
  if (value) chooser.title = value;
  return h("div.field", null, h("label.label", null, t("opt.output")), chooser);
}

export function keyfilePicker(list: string[], set: (v: string[]) => void, hint: boolean): HTMLElement {
  return h(
    "div.field",
    null,
    h("label.label", null, t("prot.keyfiles")),
    hint && h("p.hint", null, t("prot.keyfilesHint")),
    list.length > 0 &&
      h(
        "ul.chips",
        null,
        list.map((k, i) =>
          h(
            "li.chip",
            { title: k },
            h("span", { html: icons.key }),
            basename(k),
            h("button.icon-btn.xs", { "aria-label": t("btn.remove"), html: icons.x, on: { click: () => (set(list.filter((_, j) => j !== i)), rerender()) } }),
          ),
        ),
      ),
    h(
      "button.btn.ghost.sm",
      {
        on: {
          click: async () => {
            const add = await pickFiles();
            set([...list, ...add.filter((a) => !list.includes(a))]);
            rerender();
          },
        },
      },
      h("span", { html: icons.plus }),
      t("prot.addKeyfile"),
    ),
  );
}
