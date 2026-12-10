type Attrs = Record<string, unknown> & {
  class?: string;
  style?: string;
  html?: string;
  on?: Partial<Record<keyof HTMLElementEventMap, (e: any) => void>>;
};
type Child = Node | string | number | false | null | undefined | Child[];

/** Tiny hyperscript helper: h("div.card#x", { on: { click } }, children…) */
export function h<K extends keyof HTMLElementTagNameMap>(sel: K | string, attrs: Attrs | null = null, ...children: Child[]): HTMLElement {
  const [tagAndId, ...classes] = sel.split(".");
  const [tag, id] = tagAndId.split("#");
  const el = document.createElement(tag || "div");
  if (id) el.id = id;
  if (classes.length) el.className = classes.join(" ");
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") el.className = [el.className, v].filter(Boolean).join(" ");
      else if (k === "html") el.innerHTML = String(v);
      else if (k === "on") for (const [ev, fn] of Object.entries(v as object)) el.addEventListener(ev, fn as EventListener);
      else if (k in el && typeof v !== "string") (el as any)[k] = v;
      else el.setAttribute(k, v === true ? "" : String(v));
    }
  }
  append(el, children);
  return el;
}

function append(el: Node, children: Child[]) {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
  }
}

export function clear(el: Element) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

const I = (d: string) =>
  `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;

export const icons = {
  lock: I(`<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><path d="M12 14.5v2.5"/>`),
  unlock: I(`<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 0 1 7.6-1.7"/><path d="M12 14.5v2.5"/>`),
  key: I(`<circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8 20 3"/><path d="m16.5 6.5 2.5 2.5"/><path d="m14 9 2 2"/>`),
  shred: I(`<path d="M5 9h14"/><rect x="4" y="4" width="16" height="5" rx="1.5"/><path d="M7 9v11M10.5 9v8M14 9v11M17.5 9v7"/>`),
  gear: I(`<circle cx="12" cy="12" r="3"/><path d="M12 2.5v2.2M12 19.3v2.2M4.6 4.6l1.6 1.6M17.8 17.8l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.6 19.4l1.6-1.6M17.8 6.2l1.6-1.6"/>`),
  file: I(`<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>`),
  image: I(`<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><circle cx="9" cy="10" r="1.8"/><path d="m20.5 16-4.5-4.5L6 19.5"/>`),
  folder: I(`<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>`),
  sealed: I(`<path d="M12 2.8 20 7.4v9.2L12 21.2 4 16.6V7.4z"/><path d="M12 9a2 2 0 0 1 1 3.7l.6 3.3h-3.2l.6-3.3A2 2 0 0 1 12 9z"/>`),
  x: I(`<path d="M6 6l12 12M18 6 6 18"/>`),
  plus: I(`<path d="M12 5v14M5 12h14"/>`),
  eye: I(`<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>`),
  eyeOff: I(`<path d="M3 3l18 18"/><path d="M10.6 5.6A10 10 0 0 1 12 5.5C18 5.5 21.5 12 21.5 12a17 17 0 0 1-3.1 3.9M6.3 6.8A16.6 16.6 0 0 0 2.5 12S6 18.5 12 18.5a9.4 9.4 0 0 0 4.4-1.1"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>`),
  dice: I(`<rect x="3.5" y="3.5" width="17" height="17" rx="3.5"/><circle cx="8.5" cy="8.5" r="1" fill="currentColor"/><circle cx="15.5" cy="15.5" r="1" fill="currentColor"/><circle cx="15.5" cy="8.5" r="1" fill="currentColor"/><circle cx="8.5" cy="15.5" r="1" fill="currentColor"/><circle cx="12" cy="12" r="1" fill="currentColor"/>`),
  copy: I(`<rect x="8.5" y="8.5" width="12" height="12" rx="2.5"/><path d="M15.5 8.5V6a2.5 2.5 0 0 0-2.5-2.5H6A2.5 2.5 0 0 0 3.5 6v7A2.5 2.5 0 0 0 6 15.5h2.5"/>`),
  download: I(`<path d="M12 3.5v12M7 10.5l5 5 5-5"/><path d="M4 17.5v1a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1"/>`),
  upload: I(`<path d="M12 15.5v-12M7 8.5l5-5 5 5"/><path d="M4 17.5v1a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-1"/>`),
  clipboard: I(`<rect x="5" y="4.5" width="14" height="16.5" rx="2.5"/><path d="M9 4.5V3.5h6v1"/><path d="M9 11h6M9 15h4"/>`),
  shield: I(`<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>`),
  check: I(`<path d="m5 12.5 4.5 4.5L19 7.5"/>`),
  alert: I(`<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5M12 17.2v.1"/>`),
  info: I(`<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.8v.1"/>`),
  min: I(`<path d="M5 12h14"/>`),
  max: I(`<rect x="5" y="5" width="14" height="14" rx="1.5"/>`),
  external: I(`<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4"/>`),
  user: I(`<circle cx="12" cy="8" r="4"/><path d="M4.5 20.5c1.2-3.8 4-5.5 7.5-5.5s6.3 1.7 7.5 5.5"/>`),
  drive: I(`<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M5 13 7.5 5.5A2 2 0 0 1 9.4 4h5.2a2 2 0 0 1 1.9 1.5L19 13"/><path d="M7 16.5h.01M10.5 16.5h.01"/>`),
  layers: I(`<path d="M12 3 2.5 8 12 13l9.5-5z"/><path d="m2.5 12.5 9.5 5 9.5-5"/><path d="m2.5 17 9.5 5 9.5-5" stroke-dasharray="2 2"/>`),
  atom: I(`<circle cx="12" cy="12" r="1.6" fill="currentColor"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="9.5" ry="3.8" transform="rotate(-60 12 12)"/>`),
};

const IMAGE_EXT = /\.(jpe?g|png|gif|webp|avif|heic|bmp|tiff?|raw|cr2|nef|arw|dng|svg)$/i;

export function iconFor(name: string, isDir: boolean, isHxs: boolean): string {
  if (isHxs) return icons.sealed;
  if (isDir) return icons.folder;
  if (IMAGE_EXT.test(name)) return icons.image;
  return icons.file;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toLocaleString(undefined, { maximumFractionDigits: v < 10 ? 1 : 0 })} ${units[i]}`;
}

export function uid(): string {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function basename(p: string): string {
  return p.split(/[\\/]/).filter(Boolean).pop() ?? p;
}

export function dirname(p: string): string {
  const parts = p.split(/[\\/]/);
  parts.pop();
  return parts.join(p.includes("\\") ? "\\" : "/");
}
