import { t } from "../i18n";
import { api, type KdfLevel, type SuiteId } from "../lib/api";
import { h, icons, uid } from "../lib/dom";
import { settings } from "../lib/settings";
import { confirmDialog, copyText, modal, passwordField, runJob, segmented, strengthMeter, toggle } from "../lib/ui";
import { rerender, store } from "../state";
import { header, keyfilePicker, outputPicker, sourcePanel } from "./common";

const LEVEL_INFO: Record<KdfLevel, { m: string; t: number }> = {
  standard: { m: "256 MiB", t: 3 },
  strong: { m: "1 GiB", t: 4 },
  paranoid: { m: "2 GiB", t: 6 },
};

function generatorDialog(onUse: (pw: string) => void) {
  const o = { length: 24, upper: true, digits: true, symbols: true };
  const out = h("output.gen-out", { "aria-live": "polite" });
  const bits = h("small.hint");
  const regen = async () => {
    const g = await api.generate(o.length, o.upper, o.digits, o.symbols);
    out.textContent = g.password;
    bits.textContent = t("gen.bits", { n: Math.round(g.bits) });
  };
  const lenVal = h("span.mono", null, String(o.length));
  const range = h("input.range", {
    type: "range",
    min: "12",
    max: "64",
    value: String(o.length),
    "aria-label": t("gen.length"),
    on: { input: (e: Event) => ((o.length = +(e.target as HTMLInputElement).value), (lenVal.textContent = String(o.length)), regen()) },
  });
  const m = modal({
    title: t("gen.title"),
    body: [
      h("div.gen-box", null, out, h("button.icon-btn", { "aria-label": t("prot.generate"), title: t("prot.generate"), html: icons.dice, on: { click: regen } })),
      bits,
      h("div.field.row", null, h("label.label", null, t("gen.length")), range, lenVal),
      h(
        "div.row.gap",
        null,
        toggle(t("gen.upper"), null, o.upper, (v) => ((o.upper = v), regen())),
        toggle(t("gen.digits"), null, o.digits, (v) => ((o.digits = v), regen())),
        toggle(t("gen.symbols"), null, o.symbols, (v) => ((o.symbols = v), regen())),
      ),
    ],
    onClose: () => (out.textContent = ""),
  });
  m.footer.append(
    h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")),
    h(
      "button.btn.primary",
      {
        on: {
          click: async () => {
            const pw = out.textContent ?? "";
            onUse(pw);
            await copyText(pw, true, t("prot.copied"));
            m.close();
          },
        },
      },
      h("span", { html: icons.copy }),
      t("gen.use"),
    ),
  );
  regen();
}

export function renderEncrypt(): HTMLElement {
  const s = store.enc;
  const startBtn = h("button.btn.primary.big", null) as HTMLButtonElement;
  const msg = h("p.form-msg", { role: "alert" });
  const meter = strengthMeter(() => s.kdf);

  const validate = () => {
    const hasPw = s.password.length > 0;
    const mismatch = hasPw && s.confirm.length > 0 && s.password !== s.confirm;
    const pwOk = hasPw && s.password === s.confirm;
    const protOk = (hasPw ? pwOk : true) && (hasPw || s.keyfiles.length > 0 || s.recipients.size > 0);
    const nothing = !hasPw && s.keyfiles.length === 0 && s.recipients.size === 0;
    msg.textContent = mismatch ? t("prot.mismatch") : nothing && s.items.length ? t("prot.needOne") : "";
    msg.classList.toggle("warn", !mismatch && nothing);
    const ok = s.items.length > 0 && protOk && !mismatch;
    startBtn.disabled = !ok;
    return ok;
  };

  const pw = passwordField(t("prot.password"), (v) => {
    s.password = v;
    meter.update(v);
    validate();
  });
  const pw2 = passwordField(t("prot.confirm"), (v) => {
    s.confirm = v;
    validate();
  });
  pw.input.value = s.password;
  pw2.input.value = s.confirm;
  if (s.password) meter.update(s.password);

  const genBtn = h(
    "button.btn.ghost.sm",
    {
      on: {
        click: () =>
          generatorDialog((v) => {
            pw.set(v);
            pw2.set(v);
          }),
      },
    },
    h("span", { html: icons.dice }),
    t("prot.generate"),
  );

  const own = store.keys.filter((k) => k.kind === "identity");
  const contacts = store.keys.filter((k) => k.kind === "contact");
  const recipients = h(
    "div.field",
    null,
    h("label.label", null, h("span.pq-badge", { html: icons.atom }), t("prot.recipients")),
    h("p.hint", null, t("prot.recipientsHint")),
    store.keys.length === 0
      ? h("p.empty-inline", null, t("prot.noKeys"))
      : h(
          "div.recipients",
          null,
          [...own, ...contacts].map((k) =>
            h(
              "label.recipient",
              { title: k.fingerprint },
              h("input", {
                type: "checkbox",
                checked: s.recipients.has(k.id),
                on: { change: (e: Event) => ((e.target as HTMLInputElement).checked ? s.recipients.add(k.id) : s.recipients.delete(k.id), validate()) },
              }),
              h("span.rc-icon", { html: k.kind === "identity" ? icons.key : icons.user }),
              h("span.rc-text", null, h("span", null, k.label), h("small.mono", null, k.fingerprint.slice(0, 19))),
            ),
          ),
        ),
  );

  const levelHint = h("small.hint", null, t("opt.levelHint", { m: LEVEL_INFO[s.kdf].m, t: LEVEL_INFO[s.kdf].t }));
  const suiteHint = h("small.hint", null, s.suite === "cascade" ? t("opt.cascadeHint") : "");

  startBtn.append(h("span", { html: icons.lock }), t("enc.start"));
  startBtn.addEventListener("click", async () => {
    if (!validate()) return;
    if (s.password && meter.score() >= 0 && meter.score() < 2 && s.keyfiles.length === 0) {
      if (!(await confirmDialog(t("prot.weak"), t("enc.start")))) return;
    }
    if (s.shred && !(await confirmDialog(t("opt.shredHint"), t("opt.shred"), true))) return;
    const jobId = uid();
    const res = await runJob({
      jobId,
      title: t("enc.title"),
      processKey: "job.encrypt",
      run: () =>
        api.encrypt({
          jobId,
          paths: s.items.map((p) => p.path),
          outputDir: s.outputDir,
          password: s.password || null,
          keyfiles: s.keyfiles,
          recipients: [...s.recipients],
          kdf: s.kdf,
          suite: s.suite,
          hideName: s.hideName,
          shredOriginals: s.shred,
          shredPasses: settings.shredPasses,
        }),
    });
    if (res) {
      const done = new Set(res.filter((r) => r.ok).map((r) => r.path));
      s.items = s.items.filter((p) => !done.has(p.path));
      if (!s.items.length) {
        s.password = s.confirm = "";
        s.keyfiles = [];
      }
      rerender();
    }
  });

  const form = h(
    "aside.panel.settings-panel",
    null,
    h("h3.panel-title", null, h("span", { html: icons.shield }), t("prot.title")),
    h("div.field", null, h("div.label-row", null, h("label.label", null, t("prot.password")), genBtn), pw.el, meter.el, pw2.el),
    keyfilePicker(s.keyfiles, (v) => ((s.keyfiles = v), validate()), true),
    recipients,
    h("h3.panel-title", null, h("span", { html: icons.gear }), t("opt.title")),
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
        s.kdf,
        (v) => {
          s.kdf = v;
          levelHint.textContent = t("opt.levelHint", { m: LEVEL_INFO[v].m, t: LEVEL_INFO[v].t });
          meter.update(s.password);
        },
        t("opt.level"),
      ),
      levelHint,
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
        s.suite,
        (v) => ((s.suite = v), (suiteHint.textContent = v === "cascade" ? t("opt.cascadeHint") : "")),
        t("opt.cipher"),
      ),
      suiteHint,
    ),
    toggle(t("opt.hideName"), t("opt.hideNameHint"), s.hideName, (v) => (s.hideName = v)),
    toggle(t("opt.shred"), t("opt.shredHint"), s.shred, (v) => (s.shred = v)),
    outputPicker(s.outputDir, (v) => (s.outputDir = v)),
    h("div.sticky-action", null, msg, startBtn),
  );

  const view = h(
    "div.view",
    null,
    header(t("enc.title"), t("enc.subtitle"), icons.lock),
    h(
      "div.split",
      null,
      sourcePanel({ target: "encrypt", title: t("drop.title"), items: s.items, setItems: (v) => (s.items = v), folders: true }),
      form,
    ),
  );
  validate();
  return view;
}
