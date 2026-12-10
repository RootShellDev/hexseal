import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { t } from "../i18n";
import { api, type BitlockerVolume, type Mounted, type VaultCred } from "../lib/api";
import { basename, formatBytes, h, icons, uid } from "../lib/dom";
import { pickFiles, pickSave } from "../lib/pick";
import { settings } from "../lib/settings";
import { confirmDialog, errorText, modal, passwordField, runJob, segmented, strengthMeter, toast, toggle } from "../lib/ui";
import { rerender } from "../state";
import { header, keyfilePicker } from "./common";

const KEY = "hexseal.vaults.v1";
const GiB = 1024 ** 3;

function loadKnown(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) || "[]");
    return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}
function saveKnown(list: string[]) {
  try {
    localStorage.setItem(KEY, JSON.stringify([...new Set(list)]));
  } catch {
    /* ignore */
  }
}

let mounted: Mounted[] = [];
let bitlocker: BitlockerVolume[] | null = null;
let refreshing = false;

export async function refreshMounted() {
  if (refreshing) return;
  refreshing = true;
  try {
    mounted = await api.vaultList();
  } catch {
    mounted = [];
  } finally {
    refreshing = false;
  }
}

const sameFile = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

function credFields(opts: { withPim: boolean }) {
  const st = { password: "", keyfiles: [] as string[], pim: 0 };
  const pw = passwordField(t("prot.password"), (v) => (st.password = v), "current-password");
  const kfHost = h("div");
  const renderKf = () => kfHost.replaceChildren(keyfilePicker(st.keyfiles, (v) => ((st.keyfiles = v), renderKf()), false));
  renderKf();
  const pim = h("input.input", {
    type: "number",
    min: "0",
    max: "2000",
    placeholder: "0",
    on: { input: (e: Event) => (st.pim = Math.max(0, Math.min(2000, parseInt((e.target as HTMLInputElement).value || "0", 10) || 0))) },
  });
  const el = h(
    "div",
    null,
    h("div.field", null, h("label.label", null, t("prot.password")), pw.el),
    kfHost,
    opts.withPim && h("details.adv", null, h("summary", null, t("vault.pim")), h("div.field", null, pim, h("small.hint", null, t("vault.pimHint")))),
  );
  return { el, st, focus: () => pw.input.focus(), input: pw.input };
}

const cred = (s: { password: string; keyfiles: string[]; pim: number }): VaultCred => ({ password: s.password, keyfiles: s.keyfiles, pim: s.pim });

// ------------------------------------------------------------------ mount ---

function mountDialog(path: string) {
  const main = credFields({ withPim: true });
  const prot = credFields({ withPim: true });
  let protect = false;
  let readOnly = false;
  let letter = "";
  const protBox = h("div.sub-box", { hidden: true }, h("p.hint", null, t("vault.protectHint")), prot.el);
  const used = new Set(mounted.map((m) => m.letter.toUpperCase()));
  const letters = "DEFGHIJKLMNOPQRSTUVWXYZ".split("").filter((l) => !used.has(l));
  const select = h(
    "select.input",
    { on: { change: (e: Event) => (letter = (e.target as HTMLSelectElement).value) } },
    h("option", { value: "" }, t("vault.letterAuto")),
    letters.map((l) => h("option", { value: l }, `${l}:`)),
  );
  const btn = h("button.btn.primary", null, h("span", { html: icons.drive }), t("vault.mount")) as HTMLButtonElement;
  const m = modal({
    title: t("vault.mountTitle"),
    body: [
      h("p.vault-path.mono", { title: path }, basename(path)),
      main.el,
      h("div.field", null, h("label.label", null, t("vault.letter")), select),
      toggle(t("vault.readOnly"), null, false, (v) => (readOnly = v)),
      toggle(t("vault.protect"), null, false, (v) => ((protect = v), (protBox.hidden = !v))),
      protBox,
    ],
  });
  const go = async () => {
    if (!main.st.password && !main.st.keyfiles.length) return main.focus();
    btn.disabled = true;
    btn.classList.add("busy");
    try {
      const r = await api.vaultMount({
        path,
        password: main.st.password,
        keyfiles: main.st.keyfiles,
        pim: main.st.pim,
        protectPassword: protect ? prot.st.password : null,
        protectKeyfiles: protect ? prot.st.keyfiles : [],
        protectPim: protect ? prot.st.pim : 0,
        readOnly,
        letter: letter || null,
        format: null,
        label: null,
      });
      main.st.password = prot.st.password = "";
      m.close();
      toast(t("vault.mounted", { l: r.letter }));
      await refreshMounted();
      rerender();
    } catch (e) {
      toast(errorText(e), "err");
      btn.disabled = false;
      btn.classList.remove("busy");
    }
  };
  btn.addEventListener("click", go);
  main.input.addEventListener("keydown", (e) => e.key === "Enter" && go());
  m.footer.append(h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")), btn);
  setTimeout(main.focus, 50);
}

// ----------------------------------------------------------------- create ---

function createDialog() {
  const st = {
    path: "",
    sizeGb: 8,
    fs: "NTFS",
    label: "HexSeal",
    pw: "",
    pw2: "",
    keyfiles: [] as string[],
    hidden: false,
    hiddenGb: 2,
    hiddenFs: "NTFS",
    hpw: "",
    hpw2: "",
  };
  const msg = h("p.form-msg", { role: "alert" });
  const createBtn = h("button.btn.primary", null, h("span", { html: icons.plus }), t("common.create")) as HTMLButtonElement;
  const meter = strengthMeter(() => settings.kdf);
  const hmeter = strengthMeter(() => settings.kdf);
  const pathLabel = h("span.mono.ellipsis", null, "—");
  const check = () => {
    let err = "";
    if (st.pw2 && st.pw !== st.pw2) err = t("prot.mismatch");
    if (st.hidden) {
      if (st.hpw2 && st.hpw !== st.hpw2) err = t("prot.mismatch");
      if (st.hiddenGb >= st.sizeGb) err = t("vault.hiddenTooBig");
      if (st.hpw && st.hpw === st.pw) err = t("vault.samePw");
    }
    msg.textContent = err;
    const okOuter = st.pw.length >= 8 && st.pw === st.pw2;
    const okHidden = !st.hidden || (st.hpw.length >= 8 && st.hpw === st.hpw2);
    createBtn.disabled = !(st.path && okOuter && okHidden && !err && st.sizeGb > 0);
  };
  const p1 = passwordField(t("prot.password"), (v) => ((st.pw = v), meter.update(v), check()));
  const p2 = passwordField(t("prot.confirm"), (v) => ((st.pw2 = v), check()));
  const h1 = passwordField(t("vault.hiddenPassword"), (v) => ((st.hpw = v), hmeter.update(v), check()));
  const h2 = passwordField(t("prot.confirm"), (v) => ((st.hpw2 = v), check()));
  const num = (val: number, set: (n: number) => void, min: number) =>
    h("div.size-input", null, h("input.input", { type: "number", min: String(min), step: "1", value: String(val), on: { input: (e: Event) => (set(Math.max(0, parseFloat((e.target as HTMLInputElement).value) || 0)), check()) } }), h("span", null, "GB"));
  const fsNote = h("p.hint", { hidden: true }, t("vault.hiddenFsNote"));
  const outerFs = segmented(
    [
      { value: "NTFS", label: "NTFS" },
      { value: "exFAT", label: "exFAT" },
    ],
    st.fs,
    (v) => (st.fs = v),
    t("vault.fs"),
  );
  const kfHost = h("div");
  const renderKf = () => kfHost.replaceChildren(keyfilePicker(st.keyfiles, (v) => ((st.keyfiles = v), renderKf()), true));
  renderKf();
  const hiddenBox = h(
    "div.sub-box",
    { hidden: true },
    h("p.hint", null, t("vault.hiddenHint")),
    h("div.field", null, h("label.label", null, t("vault.hiddenSize")), num(st.hiddenGb, (n) => (st.hiddenGb = n), 1)),
    h(
      "div.field",
      null,
      h("label.label", null, t("vault.fs")),
      segmented(
        [
          { value: "NTFS", label: "NTFS" },
          { value: "exFAT", label: "exFAT" },
        ],
        st.hiddenFs,
        (v) => (st.hiddenFs = v),
        t("vault.fs"),
      ),
    ),
    h("div.field", null, h("label.label", null, t("vault.hiddenPassword")), h1.el, hmeter.el, h2.el),
  );
  const m = modal({
    title: t("vault.createTitle"),
    wide: true,
    body: [
      h(
        "div.field",
        null,
        h("label.label", null, t("vault.file")),
        h(
          "div.row.gap",
          null,
          h(
            "button.btn.secondary.sm",
            {
              on: {
                click: async () => {
                  const p = await pickSave("Tresor.hxv", "hxv", "HexSeal Vault");
                  if (p) (st.path = p), (pathLabel.textContent = p), check();
                },
              },
            },
            h("span", { html: icons.folder }),
            t("vault.choose"),
          ),
          pathLabel,
        ),
      ),
      h(
        "div.grid2",
        null,
        h("div.field", null, h("label.label", null, t("vault.size")), num(st.sizeGb, (n) => (st.sizeGb = n), 1)),
        h("div.field", null, h("label.label", null, t("vault.label")), h("input.input", { value: st.label, maxlength: "32", on: { input: (e: Event) => (st.label = (e.target as HTMLInputElement).value) } })),
      ),
      h("div.field", null, h("label.label", null, t("vault.fs")), outerFs, h("small.hint", null, t("vault.fsHint")), fsNote),
      h("div.field", null, h("label.label", null, t("prot.password")), p1.el, meter.el, p2.el),
      kfHost,
      toggle(t("vault.hidden"), null, false, (v) => {
        st.hidden = v;
        hiddenBox.hidden = !v;
        fsNote.hidden = !v;
        outerFs.style.opacity = v ? "0.45" : "";
        outerFs.style.pointerEvents = v ? "none" : "";
        check();
      }),
      hiddenBox,
      msg,
      h("p.hint.callout", null, h("span", { html: icons.info }), t("vault.adminHint")),
    ],
  });
  createBtn.addEventListener("click", async () => {
    check();
    if (createBtn.disabled) return;
    m.close();
    const jobId = uid();
    const size = Math.round(st.sizeGb * GiB);
    let created: Mounted | null = null;
    const res = await runJob({
      jobId,
      title: t("vault.createTitle"),
      processKey: "job.encrypt",
      run: async () => {
        created = await api.vaultCreate({
          jobId,
          path: st.path,
          size,
          filesystem: st.hidden ? "exFAT" : st.fs,
          label: st.label || "HexSeal",
          outer: { password: st.pw, keyfiles: st.keyfiles, pim: 0 },
          hidden: st.hidden ? { size: Math.round(st.hiddenGb * GiB), filesystem: st.hiddenFs, cred: { password: st.hpw, keyfiles: [], pim: 0 } } : null,
        });
        return [{ path: st.path, ok: true, output: created ? `${created.letter}:\\` : st.path, errorCode: null, errorMessage: null, skippedLinks: 0, shredded: false }];
      },
    });
    st.pw = st.pw2 = st.hpw = st.hpw2 = "";
    if (res) {
      saveKnown([...loadKnown(), st.path]);
      if (!created) toast(t("vault.createdHidden"), "info");
      await refreshMounted();
      rerender();
    }
  });
  m.footer.append(h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")), createBtn);
  check();
}

// -------------------------------------------------------- change password ---

function changePasswordDialog(path: string) {
  const old = credFields({ withPim: true });
  const st = { pw: "", pw2: "" };
  const meter = strengthMeter(() => settings.kdf);
  const btn = h("button.btn.primary", null, t("vault.changePw")) as HTMLButtonElement;
  const check = () => (btn.disabled = !(st.pw.length >= 8 && st.pw === st.pw2));
  const n1 = passwordField(t("vault.newPassword"), (v) => ((st.pw = v), meter.update(v), check()));
  const n2 = passwordField(t("prot.confirm"), (v) => ((st.pw2 = v), check()));
  const m = modal({
    title: t("vault.changePw"),
    body: [h("p.vault-path.mono", null, basename(path)), h("h4.mini", null, t("vault.currentPassword")), old.el, h("h4.mini", null, t("vault.newPassword")), h("div.field", null, n1.el, meter.el, n2.el)],
  });
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    btn.classList.add("busy");
    try {
      await api.vaultChangePassword(path, cred(old.st), { password: st.pw, keyfiles: [], pim: 0 });
      toast(t("vault.pwChanged"));
      m.close();
    } catch (e) {
      toast(errorText(e), "err");
      btn.classList.remove("busy");
      check();
    }
  });
  m.footer.append(h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")), btn);
  check();
}

function restoreDialog(path: string) {
  const c = credFields({ withPim: true });
  const btn = h("button.btn.primary", null, t("vault.restore")) as HTMLButtonElement;
  const m = modal({ title: t("vault.restore"), body: [h("p.vault-path.mono", null, basename(path)), c.el] });
  btn.addEventListener("click", async () => {
    btn.classList.add("busy");
    try {
      await api.vaultRestoreHeaders(path, cred(c.st));
      toast(t("vault.restored"));
      m.close();
    } catch (e) {
      toast(errorText(e), "err");
      btn.classList.remove("busy");
    }
  });
  m.footer.append(h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")), btn);
}

// ------------------------------------------------------------------ view ---

function vaultCard(path: string): HTMLElement {
  const mt = mounted.find((m) => sameFile(m.path, path));
  const act = (icon: string, label: string, fn: () => void, danger = false) => h("button.icon-btn", { title: label, "aria-label": label, class: danger ? "danger" : "", html: icon, on: { click: fn } });
  return h(
    "article.vault-card",
    { class: mt ? "on" : "" },
    h("div.vc-hex", { html: mt ? icons.drive : icons.lock }),
    h(
      "div.vc-main",
      null,
      h("strong", { title: path }, basename(path)),
      h("span.vc-path.mono", { title: path }, path),
      h(
        "span.badges",
        null,
        mt ? h("span.badge.pq", null, t("vault.mounted", { l: mt.letter })) : h("span.badge", null, t("vault.notMounted")),
        mt && h("span.badge.dim", null, formatBytes(mt.size)),
        mt?.hidden && h("span.badge", null, t("vault.hiddenBadge")),
        mt?.protected && h("span.badge", null, t("vault.protectedBadge")),
        mt?.readOnly && h("span.badge", null, t("vault.readOnlyBadge")),
      ),
    ),
    h(
      "div.vc-actions",
      null,
      mt
        ? [
            act(icons.external, t("vault.open"), () => revealItemInDir(`${mt.letter}:\\`)),
            h(
              "button.btn.secondary.sm",
              {
                on: {
                  click: async (e: Event) => {
                    const b = e.currentTarget as HTMLButtonElement;
                    b.classList.add("busy");
                    try {
                      await api.vaultUnmount(mt.id);
                    } catch (err) {
                      toast(errorText(err), "err");
                    }
                    await refreshMounted();
                    rerender();
                  },
                },
              },
              t("vault.unmount"),
            ),
          ]
        : [
            act(icons.key, t("vault.changePw"), () => changePasswordDialog(path)),
            act(icons.shield, t("vault.restore"), () => restoreDialog(path)),
            act(icons.x, t("vault.remove"), () => (saveKnown(loadKnown().filter((p) => !sameFile(p, path))), rerender()), true),
            h("button.btn.primary.sm", { on: { click: () => mountDialog(path) } }, h("span", { html: icons.drive }), t("vault.mount")),
          ],
    ),
  );
}

function bitlockerPanel(): HTMLElement {
  const list =
    bitlocker === null
      ? null
      : bitlocker.length === 0
        ? h("p.empty-inline", null, t("bl.none"))
        : h(
            "ul.bl-list",
            null,
            bitlocker.map((v) => {
              const on = v.protection === "On" || v.status === "FullyEncrypted";
              const busy = v.status === "EncryptionInProgress";
              return h(
                "li",
                { class: on ? "ok" : "" },
                h("span.bl-letter.mono", null, v.mount),
                h(
                  "div",
                  null,
                  h("strong", null, busy ? t("bl.progress", { p: Math.round(v.percent) }) : on ? t("bl.on") : t("bl.off")),
                  h("small", null, [v.type, v.method !== "None" ? v.method : ""].filter(Boolean).join(" · ")),
                  on && v.recovery === 0 && h("small.warn-text", null, t("bl.noRecovery")),
                ),
                h("span", { html: on ? icons.check : icons.alert }),
              );
            }),
          );
  return h(
    "section.panel",
    null,
    h("h3.panel-title", null, h("span", { html: icons.shield }), t("bl.title")),
    h("p.hint", null, t("bl.subtitle")),
    list,
    h(
      "div.row.gap",
      { style: "margin-top:14px" },
      h(
        "button.btn.secondary.sm",
        {
          on: {
            click: async (e: Event) => {
              const b = e.currentTarget as HTMLButtonElement;
              b.classList.add("busy");
              try {
                bitlocker = await api.bitlockerStatus();
              } catch (err) {
                toast(errorText(err), "err");
              }
              rerender();
            },
          },
        },
        t("bl.check"),
      ),
      h("button.btn.ghost.sm", { on: { click: () => api.bitlockerOpenSettings().catch((e) => toast(errorText(e), "err")) } }, h("span", { html: icons.external }), t("bl.open")),
    ),
  );
}

export function renderVaults(): HTMLElement {
  const known = loadKnown();
  for (const m of mounted) if (!known.some((k) => sameFile(k, m.path))) known.push(m.path);
  return h(
    "div.view",
    null,
    header(t("vault.title"), t("vault.subtitle"), icons.drive),
    h(
      "div.split",
      null,
      h(
        "section.panel",
        null,
        h(
          "div.panel-head",
          null,
          h("h3.panel-title", null, h("span", { html: icons.layers }), t("vault.title")),
          h(
            "div.row.gap",
            null,
            h(
              "button.btn.ghost.sm",
              {
                on: {
                  click: async () => {
                    const f = await pickFiles([{ name: "HexSeal Vault", extensions: ["hxv"] }, { name: "*", extensions: ["*"] }]);
                    if (f.length) saveKnown([...loadKnown(), ...f]), rerender();
                  },
                },
              },
              h("span", { html: icons.upload }),
              t("vault.add"),
            ),
            mounted.length > 1 &&
              h(
                "button.btn.ghost.sm",
                {
                  on: {
                    click: async () => {
                      if (!(await confirmDialog(t("vault.unmountAll") + "?", t("vault.unmountAll")))) return;
                      await api.vaultUnmountAll().catch((e) => toast(errorText(e), "err"));
                      await refreshMounted();
                      rerender();
                    },
                  },
                },
                t("vault.unmountAll"),
              ),
            h("button.btn.primary.sm", { on: { click: createDialog } }, h("span", { html: icons.plus }), t("vault.new")),
          ),
        ),
        known.length ? h("div.vault-list", null, known.map(vaultCard)) : h("div.empty", null, h("div.empty-hex", { html: icons.drive }), h("p", null, t("vault.empty"))),
        h("p.hint.callout", { style: "margin-top:16px" }, h("span", { html: icons.info }), t("vault.adminHint")),
      ),
      h("aside.settings-panel", null, bitlockerPanel()),
    ),
  );
}

/** Called for .hxv files opened from Explorer. */
export function openVaultFromLaunch(paths: string[]) {
  saveKnown([...loadKnown(), ...paths]);
  rerender();
  const first = paths[0];
  if (first && !mounted.some((m) => sameFile(m.path, first))) mountDialog(first);
}
