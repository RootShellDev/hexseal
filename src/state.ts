import type { KeyEntry, PathInfo } from "./lib/api";
import { api } from "./lib/api";
import { settings } from "./lib/settings";

export type View = "encrypt" | "decrypt" | "vaults" | "keys" | "shred" | "settings";

export const store = {
  view: "encrypt" as View,
  keys: [] as KeyEntry[],
  enc: {
    items: [] as PathInfo[],
    password: "",
    confirm: "",
    keyfiles: [] as string[],
    recipients: new Set<string>(),
    outputDir: null as string | null,
    kdf: settings.kdf,
    suite: settings.suite,
    hideName: settings.hideName,
    shred: settings.shredOriginals,
  },
  dec: {
    items: [] as PathInfo[],
    method: "password" as "password" | "key",
    password: "",
    keyfiles: [] as string[],
    identityId: null as string | null,
    identityPassword: "",
    outputDir: null as string | null,
    deleteAfter: false,
  },
  shred: {
    items: [] as PathInfo[],
    passes: settings.shredPasses,
  },
};

type Listener = () => void;
const listeners = new Set<Listener>();
export function onChange(fn: Listener) {
  listeners.add(fn);
}
export function rerender() {
  listeners.forEach((f) => f());
}

export async function refreshKeys() {
  try {
    store.keys = await api.keys();
  } catch {
    store.keys = [];
  }
  for (const id of [...store.enc.recipients]) if (!store.keys.some((k) => k.id === id)) store.enc.recipients.delete(id);
}

function merge(list: PathInfo[], add: PathInfo[]): PathInfo[] {
  const seen = new Set(list.map((p) => p.path.toLowerCase()));
  return [...list, ...add.filter((p) => p.exists && !seen.has(p.path.toLowerCase()))];
}

export async function addPaths(target: "encrypt" | "decrypt" | "shred" | "auto", paths: string[]) {
  if (!paths.length) return;
  const infos = await api.inspect(paths);
  let view: "encrypt" | "decrypt" | "shred";
  if (target === "auto") {
    view = store.view === "shred" ? "shred" : infos.every((p) => p.isHxs) ? "decrypt" : "encrypt";
  } else view = target;
  if (view === "decrypt") store.dec.items = merge(store.dec.items, infos);
  else if (view === "shred") store.shred.items = merge(store.shred.items, infos);
  else store.enc.items = merge(store.enc.items, infos);
  store.view = view;
  rerender();
}
