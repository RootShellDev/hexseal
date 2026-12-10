import { t } from "../i18n";
import { api } from "../lib/api";
import { h, icons, uid } from "../lib/dom";
import { saveSettings, settings } from "../lib/settings";
import { confirmDialog, runJob, segmented } from "../lib/ui";
import { rerender, store } from "../state";
import { header, sourcePanel } from "./common";

export function renderShred(): HTMLElement {
  const s = store.shred;
  const btn = h("button.btn.primary.big.danger", { disabled: s.items.length === 0 }, h("span", { html: icons.shred }), t("shred.start"));
  btn.addEventListener("click", async () => {
    if (!(await confirmDialog(t("shred.confirm", { n: s.items.length }), t("shred.start"), true))) return;
    const jobId = uid();
    const paths = s.items.map((p) => p.path);
    const res = await runJob({ jobId, title: t("shred.title"), processKey: "job.shred", run: () => api.shred(jobId, paths, s.passes) });
    if (res) {
      const done = new Set(res.filter((r) => r.ok).map((r) => r.path));
      s.items = s.items.filter((p) => !done.has(p.path));
      rerender();
    }
  });
  return h(
    "div.view",
    null,
    header(t("shred.title"), t("shred.subtitle"), icons.shred),
    h(
      "div.split",
      null,
      sourcePanel({ target: "shred", title: t("drop.titleShred"), items: s.items, setItems: (v) => (s.items = v), folders: true }),
      h(
        "aside.panel.settings-panel",
        null,
        h("h3.panel-title", null, h("span", { html: icons.gear }), t("opt.title")),
        h(
          "div.field",
          null,
          h("label.label", null, t("shred.passes")),
          segmented(
            [
              { value: "1", label: "1×" },
              { value: "3", label: "3×" },
              { value: "7", label: "7×" },
            ],
            String(s.passes),
            (v) => {
              s.passes = +v;
              settings.shredPasses = +v;
              saveSettings();
            },
            t("shred.passes"),
          ),
        ),
        h("p.hint.callout.warn", null, h("span", { html: icons.alert }), t("shred.ssdWarn")),
        h("div.sticky-action", null, btn),
      ),
    ),
  );
}
