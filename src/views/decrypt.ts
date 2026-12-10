import { t } from "../i18n";
import { api, type PathInfo } from "../lib/api";
import { h, icons, uid } from "../lib/dom";
import { passwordField, runJob, segmented, toggle } from "../lib/ui";
import { rerender, store } from "../state";
import { header, keyfilePicker, outputPicker, sourcePanel } from "./common";

function slotBadges(p: PathInfo): Node | null {
  if (!p.isHxs) return h("span.badge.err", null, t("dec.notHxs"));
  return h(
    "span.badges",
    null,
    p.passwordSlots > 0 && h("span.badge", null, t("dec.slotPw"), p.keyfiles ? ` ${t("dec.slotKf")}` : ""),
    p.recipientSlots > 0 && h("span.badge.pq", null, t("dec.slotPq", { n: p.recipientSlots })),
    p.suite && h("span.badge.dim", null, p.suite),
  );
}

export function renderDecrypt(): HTMLElement {
  const s = store.dec;
  const own = store.keys.filter((k) => k.kind === "identity");
  if (s.method === "key" && !s.identityId && own.length) s.identityId = own[0].id;
  const startBtn = h("button.btn.primary.big", null, h("span", { html: icons.unlock }), t("dec.start")) as HTMLButtonElement;

  const valid = () => {
    const items = s.items.filter((p) => p.isHxs);
    const cred = s.method === "password" ? s.password.length > 0 || s.keyfiles.length > 0 : !!s.identityId && s.identityPassword.length > 0;
    startBtn.disabled = !(items.length && cred);
    return !startBtn.disabled;
  };

  const pw = passwordField(t("prot.password"), (v) => ((s.password = v), valid()), "current-password");
  pw.input.value = s.password;
  pw.input.addEventListener("keydown", (e) => e.key === "Enter" && valid() && startBtn.click());
  const kpw = passwordField(t("dec.keyPassword"), (v) => ((s.identityPassword = v), valid()), "current-password");
  kpw.input.value = s.identityPassword;
  kpw.input.addEventListener("keydown", (e) => e.key === "Enter" && valid() && startBtn.click());

  const method =
    s.method === "password"
      ? [h("div.field", null, h("label.label", null, t("prot.password")), pw.el), keyfilePicker(s.keyfiles, (v) => (s.keyfiles = v), false)]
      : own.length === 0
        ? [h("p.empty-inline", null, t("prot.noKeys"))]
        : [
            h(
              "div.field",
              null,
              h("label.label", null, t("dec.selectKey")),
              h(
                "select.input",
                { on: { change: (e: Event) => ((s.identityId = (e.target as HTMLSelectElement).value), valid()) } },
                own.map((k) => h("option", { value: k.id, selected: k.id === s.identityId }, `${k.label} · ${k.fingerprint.slice(0, 9)}`)),
              ),
            ),
            h("div.field", null, h("label.label", null, t("dec.keyPassword")), kpw.el),
          ];

  startBtn.addEventListener("click", async () => {
    if (!valid()) return;
    const jobId = uid();
    const paths = s.items.filter((p) => p.isHxs).map((p) => p.path);
    const res = await runJob({
      jobId,
      title: t("dec.title"),
      processKey: "job.decrypt",
      run: () =>
        api.decrypt({
          jobId,
          paths,
          outputDir: s.outputDir,
          password: s.method === "password" ? s.password : null,
          keyfiles: s.method === "password" ? s.keyfiles : [],
          identityId: s.method === "key" ? s.identityId : null,
          identityPassword: s.method === "key" ? s.identityPassword : null,
          deleteEncrypted: s.deleteAfter,
        }),
    });
    if (res) {
      const done = new Set(res.filter((r) => r.ok).map((r) => r.path));
      s.items = s.items.filter((p) => !done.has(p.path));
      if (!s.items.length) s.password = s.identityPassword = "";
      rerender();
    }
  });

  const view = h(
    "div.view",
    null,
    header(t("dec.title"), t("dec.subtitle"), icons.unlock),
    h(
      "div.split",
      null,
      sourcePanel({
        target: "decrypt",
        title: t("drop.titleHxs"),
        items: s.items,
        setItems: (v) => (s.items = v),
        folders: false,
        filters: [{ name: "HexSeal", extensions: ["hxs"] }],
        extra: slotBadges,
      }),
      h(
        "aside.panel.settings-panel",
        null,
        h("h3.panel-title", null, h("span", { html: icons.key }), t("dec.method")),
        segmented(
          [
            { value: "password", label: t("dec.withPassword") },
            { value: "key", label: t("dec.withKey") },
          ],
          s.method,
          (v) => ((s.method = v as "password" | "key"), rerender()),
          t("dec.method"),
        ),
        method,
        h("h3.panel-title", null, h("span", { html: icons.gear }), t("opt.title")),
        outputPicker(s.outputDir, (v) => (s.outputDir = v)),
        toggle(t("dec.deleteAfter"), null, s.deleteAfter, (v) => (s.deleteAfter = v)),
        h("div.sticky-action", null, startBtn),
      ),
    ),
  );
  valid();
  return view;
}
