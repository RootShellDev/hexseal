import { invoke } from "@tauri-apps/api/core";

export interface CmdError {
  code: string;
  message: string;
}

export interface PathInfo {
  path: string;
  name: string;
  isDir: boolean;
  size: number;
  files: number;
  isHxs: boolean;
  exists: boolean;
  suite: string | null;
  passwordSlots: number;
  keyfiles: boolean;
  recipientSlots: number;
}

export interface ItemResult {
  path: string;
  ok: boolean;
  output: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  skippedLinks: number;
  shredded: boolean;
}

export interface KeyEntry {
  id: string;
  label: string;
  fingerprint: string;
  kind: "identity" | "contact";
  created: number;
}

export interface ProgressEvent {
  jobId: string;
  item: number;
  items: number;
  name: string;
  phase: "kdf" | "process" | "verify" | "shred";
  done: number;
  total: number;
}

export interface LaunchRequest {
  mode: "auto" | "encrypt" | "decrypt" | "shred";
  paths: string[];
}

export type KdfLevel = "standard" | "strong" | "paranoid";
export type SuiteId = "xchacha" | "cascade";

export const api = {
  launchRequest: () => invoke<LaunchRequest | null>("launch_request"),
  inspect: (paths: string[]) => invoke<PathInfo[]>("inspect_paths", { paths }),
  encrypt: (req: {
    jobId: string;
    paths: string[];
    outputDir: string | null;
    password: string | null;
    keyfiles: string[];
    recipients: string[];
    kdf: KdfLevel;
    suite: SuiteId;
    hideName: boolean;
    shredOriginals: boolean;
    shredPasses: number;
  }) => invoke<ItemResult[]>("encrypt", { req }),
  decrypt: (req: {
    jobId: string;
    paths: string[];
    outputDir: string | null;
    password: string | null;
    keyfiles: string[];
    identityId: string | null;
    identityPassword: string | null;
    deleteEncrypted: boolean;
  }) => invoke<ItemResult[]>("decrypt", { req }),
  shred: (jobId: string, paths: string[], passes: number) => invoke<ItemResult[]>("shred", { jobId, paths, passes }),
  cancel: (jobId: string) => invoke<void>("cancel_job", { jobId }),
  strength: (password: string) => invoke<{ score: number; guessesLog10: number }>("password_strength", { password }),
  generate: (length: number, upper: boolean, digits: boolean, symbols: boolean) =>
    invoke<{ password: string; bits: number }>("generate_password", { length, upper, digits, symbols }),
  keys: () => invoke<KeyEntry[]>("keys_list"),
  keyCreate: (label: string, password: string, kdf: KdfLevel) => invoke<KeyEntry>("key_create", { label, password, kdf }),
  keyImportIdentity: (path: string, password: string) => invoke<KeyEntry>("key_import_identity", { path, password }),
  keyPublic: (id: string) => invoke<string>("key_public_armored", { id }),
  keySavePublic: (id: string, path: string) => invoke<void>("key_save_public", { id, path }),
  keyBackup: (id: string, path: string) => invoke<void>("key_backup_identity", { id, path }),
  contactImportText: (text: string) => invoke<KeyEntry>("contact_import_text", { text }),
  contactImportFile: (path: string) => invoke<KeyEntry>("contact_import_file", { path }),
  keyDelete: (id: string) => invoke<void>("key_delete", { id }),
};

export function isCmdError(e: unknown): e is CmdError {
  return typeof e === "object" && e !== null && "code" in e;
}
