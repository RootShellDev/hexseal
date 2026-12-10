// Runs `tauri build` with an *empty* signing-key password.
// PowerShell and cmd delete a variable when it is set to "", which makes the
// Tauri CLI stop and ask for the password. Node can pass an empty value.
import { spawnSync } from "node:child_process";

const args = ["tauri", "build", ...process.argv.slice(2)];
const env = { ...process.env, TAURI_SIGNING_PRIVATE_KEY_PASSWORD: process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD ?? "" };
const r = spawnSync("npx", args, { stdio: "inherit", env, shell: process.platform === "win32" });
process.exit(r.status ?? 1);
