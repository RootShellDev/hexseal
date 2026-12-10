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
  phase: "kdf" | "process" | "verify" | "shred" | "format";
  done: number;
  total: number;
}

export interface LaunchRequest {
  mode: "auto" | "encrypt" | "decrypt" | "shred";
  paths: string[];
}

export interface Mounted {
  id: string;
  path: string;
  letter: string;
  hidden: boolean;
  protected: boolean;
  readOnly: boolean;
  size: number;
}

export interface VaultCred {
  password: string;
  keyfiles: string[];
  pim: number;
}

export interface MountRequest {
  path: string;
  password: string;
  keyfiles: string[];
  pim: number;
  protectPassword: string | null;
  protectKeyfiles: string[];
  protectPim: number;
  readOnly: boolean;
  letter: string | null;
  format: string | null;
  label: string | null;
}

export interface BitlockerVolume {
  mount: string;
  type: string;
  status: string;
  protection: string;
  percent: number;
  method: string;
  recovery: number;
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
  vaultServiceStatus: () => invoke<boolean>("vault_service_status"),
  vaultList: () => invoke<Mounted[]>("vault_list"),
  vaultMount: (req: MountRequest) => invoke<Mounted>("vault_mount", { req }),
  vaultUnmount: (id: string) => invoke<void>("vault_unmount", { id }),
  vaultUnmountAll: () => invoke<void>("vault_unmount_all"),
  vaultCreate: (req: {
    jobId: string;
    path: string;
    size: number;
    filesystem: string;
    label: string;
    outer: VaultCred;
    hidden: { size: number; filesystem: string; cred: VaultCred } | null;
  }) => invoke<Mounted | null>("vault_create", { req }),
  vaultChangePassword: (path: string, old: VaultCred, next: VaultCred) => invoke<string>("vault_change_password", { path, old, new: next }),
  vaultRestoreHeaders: (path: string, cred: VaultCred) => invoke<void>("vault_restore_headers", { path, cred }),
  vaultCapacity: (size: number) => invoke<number>("vault_capacity", { size }),
  bitlockerStatus: () => invoke<BitlockerVolume[]>("bitlocker_status"),
  bitlockerOpenSettings: () => invoke<void>("bitlocker_open_settings"),
  vaultPrepareUpdate: () => invoke<void>("vault_prepare_update"),
};

export function isCmdError(e: unknown): e is CmdError {
  return typeof e === "object" && e !== null && "code" in e;
}
