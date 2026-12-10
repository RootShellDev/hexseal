import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { t } from "../i18n";
import { api } from "./api";
import { h, icons } from "./dom";
import { settings } from "./settings";
import { isJobActive, modal, toast } from "./ui";

let running = false;

async function install(update: Update) {
  const fill = h("div.bar-fill");
  const bar = h("div.bar", { role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100" }, fill);
  const stats = h("div.job-stats");
  const m = modal({
    title: t("upd.title"),
    dismissable: false,
    body: [
      h(
        "div.job",
        null,
        h("div.job-hex", { html: icons.download }),
        h("div.job-title", null, t("upd.available", { v: update.version })),
        h("div.job-phase", null, t("upd.installing")),
        bar,
        stats,
        h("p.hint", null, t("upd.restart")),
      ),
    ],
  });
  try {
    await api.vaultPrepareUpdate();
    let total = 0;
    let done = 0;
    await update.downloadAndInstall((ev) => {
      if (ev.event === "Started") total = ev.data.contentLength ?? 0;
      else if (ev.event === "Progress") {
        done += ev.data.chunkLength;
        if (total > 0) {
          fill.style.transform = `scaleX(${Math.min(1, done / total)})`;
          bar.setAttribute("aria-valuenow", String(Math.round((done / total) * 100)));
          stats.textContent = `${(done / 1048576).toFixed(1)} / ${(total / 1048576).toFixed(1)} MB`;
        } else bar.classList.add("indeterminate");
      } else if (ev.event === "Finished") {
        bar.classList.add("indeterminate");
      }
    });
    await relaunch();
  } catch (e) {
    m.close();
    toast(`${t("upd.failed")}: ${String(e)}`, "err");
  }
}

function ask(update: Update) {
  const m = modal({
    title: t("upd.title"),
    body: [
      h("p.lead", null, t("upd.available", { v: update.version })),
      update.body ? h("pre.notes", null, update.body.slice(0, 2000)) : null,
      h("p.hint.callout.warn", null, h("span", { html: icons.alert }), t("upd.busy")),
    ].filter(Boolean) as Node[],
  });
  m.footer.append(
    h("button.btn.ghost", { on: { click: () => m.close() } }, t("upd.later")),
    h(
      "button.btn.primary",
      {
        on: {
          click: () => {
            m.close();
            install(update);
          },
        },
      },
      h("span", { html: icons.download }),
      t("upd.now"),
    ),
  );
}

/**
 * Look for a signed release on GitHub. With `manual` the user asked
 * explicitly, so "up to date" and errors are reported.
 */
export async function checkForUpdate(manual = false) {
  if (running) return;
  running = true;
  try {
    const update = await check();
    if (!update) {
      if (manual) toast(t("upd.latest"));
      return;
    }
    const mounted = await api.vaultList().catch(() => []);
    if (isJobActive() || mounted.length > 0) ask(update);
    else install(update);
  } catch (e) {
    if (manual) toast(`${t("upd.failed")}: ${String(e)}`, "err");
  } finally {
    running = false;
  }
}

export function scheduleAutoUpdate() {
  if (!settings.autoUpdate) return;
  setTimeout(() => checkForUpdate(false), 4000);
}
