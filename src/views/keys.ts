import { t } from "../i18n";
import { api, type KeyEntry } from "../lib/api";
import { h, icons } from "../lib/dom";
import { pickFiles, pickSave } from "../lib/pick";
import { settings } from "../lib/settings";
import { confirmDialog, copyText, errorText, modal, passwordField, strengthMeter, toast } from "../lib/ui";
import { refreshKeys, rerender, store } from "../state";
import { header } from "./common";

const safeName = (s: string) => s.replace(/[^\p{L}\p{N} _.-]/gu, "").trim() || "key";

function createDialog() {
  let label = "";
  let pw = "";
  let pw2 = "";
  const meter = strengthMeter(() => settings.kdf);
  const msg = h("p.form-msg", { role: "alert" });
  const createBtn = h("button.btn.primary", null, t("common.create")) as HTMLButtonElement;
  const check = () => {
    const mismatch = pw2.length > 0 && pw !== pw2;
    msg.textContent = mismatch ? t("prot.mismatch") : "";
    createBtn.disabled = !(label.trim() && pw.length >= 8 && pw === pw2);
  };
  const p1 = passwordField(t("prot.password"), (v) => ((pw = v), meter.update(v), check()));
  const p2 = passwordField(t("prot.confirm"), (v) => ((pw2 = v), check()));
  const m = modal({
    title: t("keys.create"),
    body: [
      h("div.field", null, h("label.label", null, t("keys.label")), h("input.input", { placeholder: t("keys.labelPh"), maxlength: "64", on: { input: (e: Event) => ((label = (e.target as HTMLInputElement).value), check()) } })),
      h("div.field", null, h("label.label", null, t("prot.password")), p1.el, meter.el, p2.el),
      h("p.hint.callout", null, h("span", { html: icons.info }), t("keys.createHint")),
      msg,
    ],
  });
  createBtn.addEventListener("click", async () => {
    createBtn.disabled = true;
    createBtn.classList.add("busy");
    try {
      await api.keyCreate(label.trim(), pw, settings.kdf);
      toast(t("keys.created"));
      m.close();
      await refreshKeys();
      rerender();
    } catch (e) {
      toast(errorText(e), "err");
      createBtn.classList.remove("busy");
      check();
    }
  });
  m.footer.append(h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")), createBtn);
  check();
}

function importIdentityDialog() {
  let path = "";
  let pw = "";
  const pathLabel = h("span.mono.ellipsis");
  const btn = h("button.btn.primary", null, t("common.import")) as HTMLButtonElement;
  const check = () => (btn.disabled = !(path && pw));
  const p = passwordField(t("dec.keyPassword"), (v) => ((pw = v), check()), "current-password");
  const m = modal({
    title: t("keys.importIdTitle"),
    body: [
      h(
        "div.field",
        null,
        h(
          "button.btn.secondary",
          {
            on: {
              click: async () => {
                const f = await pickFiles([{ name: "HexSeal Identity", extensions: ["hxid"] }]);
                if (f[0]) (path = f[0]), (pathLabel.textContent = f[0]), check();
              },
            },
          },
          h("span", { html: icons.upload }),
          t("btn.addFiles"),
        ),
        pathLabel,
      ),
      h("div.field", null, h("label.label", null, t("dec.keyPassword")), p.el),
    ],
  });
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      await api.keyImportIdentity(path, pw);
      toast(t("keys.imported"));
      m.close();
      await refreshKeys();
      rerender();
    } catch (e) {
      toast(errorText(e), "err");
      check();
    }
  });
  m.footer.append(h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")), btn);
  check();
}

function pasteDialog() {
  const ta = h("textarea.input.mono", { rows: "9", placeholder: "-----BEGIN HEXSEAL PUBLIC KEY-----", spellcheck: false }) as HTMLTextAreaElement;
  const m = modal({ title: t("keys.pasteTitle"), body: [ta], wide: true });
  m.footer.append(
    h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")),
    h(
      "button.btn.primary",
      {
        on: {
          click: async () => {
            try {
              await api.contactImportText(ta.value);
              toast(t("keys.imported"));
              m.close();
              await refreshKeys();
              rerender();
            } catch (e) {
              toast(errorText(e), "err");
            }
          },
        },
      },
      t("common.import"),
    ),
  );
}

function keyCard(k: KeyEntry): HTMLElement {
  const mine = k.kind === "identity";
  const act = (icon: string, label: string, fn: () => void, danger = false) =>
    h("button.icon-btn", { title: label, "aria-label": label, class: danger ? "danger" : "", html: icon, on: { click: fn } });
  return h(
    "article.key-card",
    { class: mine ? "mine" : "" },
    h("div.kc-hex", { html: mine ? icons.key : icons.user }),
    h(
      "div.kc-main",
      null,
      h("strong", null, k.label || "—"),
      h("span.kc-fp.mono", { title: t("keys.fingerprint") }, k.fingerprint),
      h("span.kc-meta", null, h("span.pq-tag", { html: icons.atom }), "ML-KEM-1024 + X25519", k.created ? ` · ${new Date(k.created * 1000).toLocaleDateString()}` : ""),
    ),
    h(
      "div.kc-actions",
      null,
      act(icons.copy, t("keys.copyPublic"), async () => copyText(await api.keyPublic(k.id), false, t("keys.copied"))),
      act(icons.download, t("keys.savePublic"), async () => {
        const p = await pickSave(`${safeName(k.label)}.hxpub`, "hxpub", "HexSeal Public Key");
        if (p) await api.keySavePublic(k.id, p).then(() => toast(t("keys.saved")), (e) => toast(errorText(e), "err"));
      }),
      mine &&
        act(icons.shield, t("keys.backup"), async () => {
          const p = await pickSave(`${safeName(k.label)}.hxid`, "hxid", "HexSeal Identity");
          if (p) await api.keyBackup(k.id, p).then(() => toast(t("keys.saved")), (e) => toast(errorText(e), "err"));
        }),
      act(
        icons.x,
        t("keys.delete"),
        async () => {
          const q = mine ? t("keys.confirmDelete", { name: k.label }) : t("keys.confirmDeleteContact", { name: k.label });
          if (await confirmDialog(q, t("common.delete"), true)) {
            await api.keyDelete(k.id).catch((e) => toast(errorText(e), "err"));
            await refreshKeys();
            rerender();
          }
        },
        true,
      ),
    ),
  );
}

export function renderKeys(): HTMLElement {
  const own = store.keys.filter((k) => k.kind === "identity");
  const contacts = store.keys.filter((k) => k.kind === "contact");
  return h(
    "div.view",
    null,
    header(t("keys.title"), t("keys.subtitle"), icons.key),
    h(
      "div.keys-grid",
      null,
      h(
        "section.panel",
        null,
        h(
          "div.panel-head",
          null,
          h("h3.panel-title", null, h("span", { html: icons.key }), t("keys.mine")),
          h(
            "div.row.gap",
            null,
            h("button.btn.ghost.sm", { on: { click: importIdentityDialog } }, h("span", { html: icons.upload }), t("keys.importId")),
            h("button.btn.primary.sm", { on: { click: createDialog } }, h("span", { html: icons.plus }), t("keys.create")),
          ),
        ),
        own.length ? h("div.key-list", null, own.map(keyCard)) : h("div.empty", null, h("div.empty-hex", { html: icons.key }), h("p", null, t("keys.emptyMine"))),
      ),
      h(
        "section.panel",
        null,
        h(
          "div.panel-head",
          null,
          h("h3.panel-title", null, h("span", { html: icons.user }), t("keys.contacts")),
          h(
            "div.row.gap",
            null,
            h("button.btn.ghost.sm", { on: { click: pasteDialog } }, h("span", { html: icons.clipboard }), t("keys.paste")),
            h(
              "button.btn.secondary.sm",
              {
                on: {
                  click: async () => {
                    for (const f of await pickFiles([{ name: "HexSeal Public Key", extensions: ["hxpub", "txt", "asc"] }])) {
                      await api.contactImportFile(f).then(() => toast(t("keys.imported")), (e) => toast(errorText(e), "err"));
                    }
                    await refreshKeys();
                    rerender();
                  },
                },
              },
              h("span", { html: icons.upload }),
              t("keys.importContact"),
            ),
          ),
        ),
        contacts.length ? h("div.key-list", null, contacts.map(keyCard)) : h("div.empty", null, h("div.empty-hex", { html: icons.user }), h("p", null, t("keys.emptyContacts"))),
      ),
    ),
  );
}
