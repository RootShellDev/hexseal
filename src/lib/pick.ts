import { open, save } from "@tauri-apps/plugin-dialog";

const asList = (r: string | string[] | null): string[] => (r === null ? [] : Array.isArray(r) ? r : [r]);

export async function pickFiles(filters?: { name: string; extensions: string[] }[]): Promise<string[]> {
  return asList(await open({ multiple: true, directory: false, filters }));
}

export async function pickFolders(): Promise<string[]> {
  return asList(await open({ multiple: true, directory: true }));
}

export async function pickFolder(): Promise<string | null> {
  const r = await open({ multiple: false, directory: true });
  return typeof r === "string" ? r : null;
}

export async function pickSave(defaultPath: string, ext: string, label: string): Promise<string | null> {
  return save({ defaultPath, filters: [{ name: label, extensions: [ext] }] });
}
