import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { t, type Key } from "../i18n";
import { api, isCmdError, type ItemResult, type KdfLevel, type PathInfo, type ProgressEvent } from "./api";
import { basename, formatBytes, h, iconFor, icons } from "./dom";
import { settings } from "./settings";

// ------------------------------------------------------------------ toast ---

export function toast(msg: string, kind: "ok" | "err" | "info" = "ok") {
  let host = document.getElementById("toasts");
  if (!host) {
    host = h("div#toasts", { role: "status", "aria-live": "polite" });
    document.body.appendChild(host);
  }
  const el = h("div.toast", { class: kind }, h("span", { html: kind === "err" ? icons.alert : kind === "info" ? icons.info : icons.check }), h("span", null, msg));
  host.appendChild(el);
  setTimeout(() => el.classList.add("out"), 3200);
  setTimeout(() => el.remove(), 3600);
}

export function errorText(e: unknown): string {
  if (isCmdError(e)) {
    const k = `err.${e.code}` as Key;
    const s = t(k);
    return s === k ? e.message : s;
  }
  return String(e);
}

// ------------------------------------------------------------------ modal ---

export interface ModalHandle {
  close: () => void;
  root: HTMLElement;
  body: HTMLElement;
  footer: HTMLElement;
}

export function modal(opts: { title: string; body: Node | Node[]; wide?: boolean; dismissable?: boolean; onClose?: () => void }): ModalHandle {
  const body = h("div.modal-body", null, opts.body as any);
  const footer = h("div.modal-footer");
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    root.classList.add("out");
    document.removeEventListener("keydown", onKey);
    setTimeout(() => root.remove(), 160);
    opts.onClose?.();
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape" && opts.dismissable !== false) close();
  };
  const dialog = h(
    "div.modal",
    { role: "dialog", "aria-modal": "true", "aria-label": opts.title, class: opts.wide ? "wide" : "" },
    h(
      "header.modal-head",
      null,
      h("h2", null, opts.title),
      opts.dismissable !== false && h("button.icon-btn", { "aria-label": t("job.close"), html: icons.x, on: { click: close } }),
    ),
    body,
    footer,
  );
  const root = h("div.backdrop", { on: { mousedown: (e: MouseEvent) => e.target === root && opts.dismissable !== false && close() } }, dialog);
  document.body.appendChild(root);
  document.addEventListener("keydown", onKey);
  requestAnimationFrame(() => (dialog.querySelector("input,button.primary,button") as HTMLElement | null)?.focus());
  return { close, root, body, footer };
}

export function confirmDialog(text: string, okLabel: string, danger = false): Promise<boolean> {
  return new Promise((resolve) => {
    let result = false;
    const m = modal({ title: okLabel, body: h("p.lead", null, text), onClose: () => resolve(result) });
    m.footer.append(
      h("button.btn.ghost", { on: { click: () => m.close() } }, t("common.cancel")),
      h("button.btn.primary", { class: danger ? "danger" : "", on: { click: () => ((result = true), m.close()) } }, okLabel),
    );
  });
}

// -------------------------------------------------------------- controls ---

export function segmented<T extends string>(options: { value: T; label: string }[], value: T, onChange: (v: T) => void, ariaLabel: string): HTMLElement {
  const wrap = h("div.segmented", { role: "radiogroup", "aria-label": ariaLabel });
  const render = (v: T) => {
    wrap.replaceChildren(
      ...options.map((o) =>
        h(
          "button",
          {
            role: "radio",
            "aria-checked": String(o.value === v),
            class: o.value === v ? "on" : "",
            on: {
              click: () => {
                render(o.value);
                onChange(o.value);
              },
            },
          },
          o.label,
        ),
      ),
    );
  };
  render(value);
  return wrap;
}

export function toggle(label: string, hint: string | null, checked: boolean, onChange: (v: boolean) => void): HTMLElement {
  const input = h("input", { type: "checkbox", role: "switch", checked, on: { change: (e: Event) => onChange((e.target as HTMLInputElement).checked) } });
  return h("label.toggle", null, input, h("span.track", null, h("span.thumb")), h("span.toggle-text", null, h("span", null, label), hint && h("small", null, hint)));
}

export function passwordField(placeholder: string, onInput: (v: string) => void, autocomplete = "new-password"): { el: HTMLElement; input: HTMLInputElement; set: (v: string) => void } {
  const input = h("input.input", {
    type: "password",
    placeholder,
    autocomplete,
    spellcheck: false,
    "aria-label": placeholder,
    on: { input: () => onInput(input.value) },
  }) as HTMLInputElement;
  const eye = h("button.icon-btn.inset", {
    type: "button",
    "aria-label": t("prot.show"),
    title: t("prot.show"),
    html: icons.eye,
    on: {
      click: () => {
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        eye.innerHTML = show ? icons.eyeOff : icons.eye;
      },
    },
  });
  const el = h("div.field-pw", null, input, eye);
  return {
    el,
    input,
    set: (v) => {
      input.value = v;
      onInput(v);
    },
  };
}

function humanTime(seconds: number): string {
  if (!isFinite(seconds) || seconds > 3.15e17) return t("time.forever");
  const r = (n: number) => Math.max(1, Math.round(n)).toLocaleString();
  if (seconds < 1) return t("time.instant");
  if (seconds < 60) return t("time.seconds", { n: r(seconds) });
  if (seconds < 3600) return t("time.minutes", { n: r(seconds / 60) });
  if (seconds < 86400) return t("time.hours", { n: r(seconds / 3600) });
  if (seconds < 3.15e7) return t("time.days", { n: r(seconds / 86400) });
  if (seconds < 3.15e9) return t("time.years", { n: r(seconds / 3.15e7) });
  return t("time.centuries");
}

/** Guesses per second assumed for a well-funded offline attacker. */
const RATE: Record<KdfLevel, number> = { standard: 1e5, strong: 2e4, paranoid: 6e3 };

export function strengthMeter(getLevel: () => KdfLevel) {
  const bars = Array.from({ length: 5 }, () => h("i"));
  const label = h("span.str-label");
  const crack = h("span.str-crack");
  const el = h("div.strength", { "aria-live": "polite" }, h("div.str-bars", null, bars), h("div.str-text", null, label, crack));
  let seq = 0;
  let score = -1;
  const update = async (pw: string) => {
    const my = ++seq;
    if (!pw) {
      el.dataset.score = "";
      score = -1;
      label.textContent = "";
      crack.textContent = "";
      return;
    }
    const s = await api.strength(pw);
    if (my !== seq) return;
    score = s.score;
    el.dataset.score = String(s.score);
    label.textContent = t(`str.${s.score}` as Key);
    crack.textContent = t("str.crack", { t: humanTime(Math.pow(10, s.guessesLog10) / RATE[getLevel()] / 2) });
  };
  return { el, update, score: () => score };
}

export async function copyText(text: string, sensitive: boolean, msg: string) {
  await navigator.clipboard.writeText(text);
  toast(msg);
  if (sensitive && settings.clearClipboard) {
    setTimeout(async () => {
      try {
        if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText("");
      } catch {
        await navigator.clipboard.writeText("").catch(() => {});
      }
    }, 30_000);
  }
}

// -------------------------------------------------------------- dropzone ---

export function dropzone(title: string, buttons: HTMLElement[], compact: boolean): HTMLElement {
  return h(
    "div.dropzone",
    { class: compact ? "compact" : "", "data-drop": "1" },
    h("div.dz-hex", { html: icons.sealed }),
    h("div.dz-text", null, h("strong", null, title), h("span", null, t("drop.or"))),
    h("div.dz-actions", null, buttons),
  );
}

export function itemList(items: PathInfo[], onRemove: (i: number) => void, extra?: (p: PathInfo) => Node | null): HTMLElement {
  return h(
    "ul.items",
    null,
    items.map((p, i) =>
      h(
        "li.item",
        { class: !p.exists ? "missing" : "" },
        h("span.item-icon", { html: iconFor(p.name, p.isDir, p.isHxs) }),
        h(
          "div.item-main",
          null,
          h("span.item-name", { title: p.path }, p.name),
          h("span.item-meta", null, p.isDir ? `${t("items.files", { n: p.files.toLocaleString() })} · ${formatBytes(p.size)}` : formatBytes(p.size), extra?.(p) ?? null),
        ),
        h("button.icon-btn", { "aria-label": `${t("btn.remove")}: ${p.name}`, title: t("btn.remove"), html: icons.x, on: { click: () => onRemove(i) } }),
      ),
    ),
  );
}

// ------------------------------------------------------------ job runner ---

let activeJobs = 0;
export function isJobActive() {
  return activeJobs > 0;
}

const PHASE_KEY: Record<string, Key> = { kdf: "job.kdf", verify: "job.verify", shred: "job.shred", format: "job.format" };

function fmtEta(sec: number): string {
  if (!isFinite(sec) || sec <= 0) return "";
  if (sec < 60) return `${Math.ceil(sec)} s`;
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return m < 60 ? `${m}:${String(s).padStart(2, "0")} min` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

export async function runJob(opts: {
  jobId: string;
  title: string;
  processKey: Key;
  run: () => Promise<ItemResult[]>;
}): Promise<ItemResult[] | null> {
  const title = h("div.job-title");
  const phase = h("div.job-phase");
  const fill = h("div.bar-fill");
  const bar = h("div.bar", { role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100" }, fill);
  const stats = h("div.job-stats");
  const cancelBtn = h("button.btn.ghost", { on: { click: () => (cancelBtn.setAttribute("disabled", ""), (cancelBtn.textContent = t("job.cancelling")), api.cancel(opts.jobId)) } }, t("job.cancel"));
  const m = modal({ title: opts.title, body: [h("div.job", null, h("div.job-hex", { html: icons.sealed }), title, phase, bar, stats)], dismissable: false });
  m.footer.append(cancelBtn);

  let t0 = performance.now();
  let lastItem = -1;
  const un: UnlistenFn = await listen<ProgressEvent>("hexseal://progress", (ev) => {
    const p = ev.payload;
    if (p.jobId !== opts.jobId) return;
    if (p.item !== lastItem || p.phase !== "process") {
      if (p.item !== lastItem) lastItem = p.item;
      t0 = performance.now();
    }
    if (p.name) title.textContent = p.name;
    const indeterminate = p.phase === "kdf" || p.phase === "shred" || p.phase === "format" || p.total === 0;
    bar.classList.toggle("indeterminate", indeterminate);
    const pct = indeterminate ? 0 : Math.min(100, (p.done / p.total) * 100);
    fill.style.transform = `scaleX(${pct / 100})`;
    bar.setAttribute("aria-valuenow", String(Math.round(pct)));
    phase.textContent = `${t(PHASE_KEY[p.phase] ?? opts.processKey)} · ${t("job.of", { i: p.item + 1, n: p.items })}`;
    if (!indeterminate && p.done > 0) {
      const secs = (performance.now() - t0) / 1000;
      const rate = p.done / Math.max(secs, 0.05);
      const eta = fmtEta((p.total - p.done) / rate);
      stats.textContent = `${formatBytes(p.done)} / ${formatBytes(p.total)} · ${formatBytes(rate)}/s${eta ? " · " + t("job.eta", { t: eta }) : ""}`;
    } else stats.textContent = "";
  });

  let results: ItemResult[] | null = null;
  activeJobs++;
  try {
    results = await opts.run();
  } catch (e) {
    un();
    m.close();
    toast(errorText(e), "err");
    return null;
  } finally {
    activeJobs--;
  }
  un();
  showResults(m, results);
  return results;
}

function showResults(m: ModalHandle, results: ItemResult[]) {
  const ok = results.filter((r) => r.ok);
  const bad = results.filter((r) => !r.ok);
  const links = results.reduce((a, r) => a + r.skippedLinks, 0);
  m.body.replaceChildren(
    h(
      "div.results",
      null,
      h("div.res-summary", { class: bad.length ? "has-err" : "" }, h("span", { html: bad.length ? icons.alert : icons.check }), h("strong", null, ok.length ? t("job.doneOk", { n: ok.length }) : t("job.doneErr", { n: bad.length }))),
      links > 0 && h("p.hint", null, t("job.skippedLinks", { n: links })),
      h(
        "ul.res-list",
        null,
        results.map((r) =>
          h(
            "li",
            { class: r.ok ? "ok" : "err" },
            h("span.res-icon", { html: r.ok ? icons.check : icons.x }),
            h("div", null, h("span.res-name", null, basename(r.output ?? r.path)), !r.ok && h("small", null, errorText({ code: r.errorCode ?? "io", message: r.errorMessage ?? "" }))),
            r.ok && r.output && h("button.icon-btn", { title: t("job.show"), "aria-label": t("job.show"), html: icons.external, on: { click: () => revealItemInDir(r.output!) } }),
          ),
        ),
      ),
    ),
  );
  const first = ok.find((r) => r.output);
  m.footer.replaceChildren(
    first ? h("button.btn.ghost", { on: { click: () => revealItemInDir(first.output!) } }, t("job.show")) : "",
    h("button.btn.primary", { on: { click: () => m.close() } }, t("job.close")),
  );
  (m.footer.lastChild as HTMLElement).focus();
}
