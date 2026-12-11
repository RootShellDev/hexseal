<p align="center">
  <img src="assets/logo-512.png" width="120" alt="HexSeal logo">
</p>

<h1 align="center">HexSeal</h1>

<p align="center">
  <b>Post-quantum encryption for files, folders and images.</b><br>
  Argon2id · XChaCha20-Poly1305 · ML-KEM-1024 (FIPS 203) + X25519
</p>

<p align="center">
  🌐 <a href="https://rootshelldev.org/hexseal/">rootshelldev.org/hexseal</a> · 🇬🇧 English · <a href="README.de.md">🇩🇪 Deutsch</a>
</p>

![HexSeal – Encrypt](docs/screenshots/encrypt.png)

## Features

- **Files, folders, images** – drag & drop or right-click → *Encrypt with HexSeal*. Folders are packed and encrypted as one stream, so file names and structure stay hidden.
- **Post-quantum sharing** – every user can create a hybrid key pair (ML-KEM-1024 + X25519). Encrypt for other people's public keys without ever exchanging a password.
- **Tamper-proof** – every 1 MiB chunk is authenticated. A single flipped bit, a missing chunk or a cut-off file is detected, and nothing is written to disk before it has been verified.
- **Password + keyfiles** – Argon2id (up to 2 GiB RAM) plus any number of keyfiles as a second factor.
- **Cascade mode** – optionally AES-256-GCM *and* XChaCha20-Poly1305, so the data stays protected even if one cipher is ever broken.
- **Hidden file names** – optionally stores the real name only inside the encrypted data.
- **Verified writes** – every file is re-read and authenticated before the job is reported as successful.
- **Vaults as drives** – encrypted containers appear in Explorer with their own drive letter (NTFS or exFAT), no extra driver required.
- **Hidden volumes** – a second vault inside the vault with its own password, impossible to prove; protection mode prevents accidental overwrites.
- **BitLocker overview** – status of all drives, including a warning when no recovery key exists.
- **Automatic updates** – checks for a new release at startup, downloads and installs it. Every update is verified against the RootShellDev signature first; can be turned off in *Settings*.
- **Shredder** – overwrite and delete originals (1, 3 or 7 passes).
- **10 languages** – Deutsch, English, Français, Español, Italiano, Nederlands, Polski, Português (BR), Türkçe, Русский.
- **Dark & light design**, Explorer context menu, `.hxs` and `.hxv` file associations, installer for 32 and 64 bit.

## How HexSeal compares to VeraCrypt

VeraCrypt is an excellent, independently audited tool for full-disk and container encryption. HexSeal solves a different problem – protecting and sharing individual files and folders – and adds features VeraCrypt does not have:

| | HexSeal | VeraCrypt |
|---|---|---|
| Integrity protection (detects manipulation) | ✅ AEAD per chunk | ❌ XTS mode, no authentication |
| Post-quantum key exchange for sharing | ✅ ML-KEM-1024 + X25519 | ❌ password only |
| Memory-hard password KDF | ✅ Argon2id | ✅ Argon2id (non-system volumes) |
| Encrypt single files / folders without a container | ✅ | ❌ |
| Cipher cascades | ✅ | ✅ |
| Encrypted drives with a drive letter | ✅ | ✅ |
| Hidden volumes with protection mode | ✅ | ✅ |
| Signed automatic updates | ✅ | ❌ |
| System drive C: | via BitLocker | ✅ own boot loader |
| Independent security audit | ⏳ not yet | ✅ |

## Screenshots

| Keys | Decrypt (light) | Settings |
|---|---|---|
| ![](docs/screenshots/keys.png) | ![](docs/screenshots/decrypt-light.png) | ![](docs/screenshots/settings.png) |

## Installation

1. Download `HexSeal_x.y.z_x64-setup.exe` (64 bit) or `HexSeal_x.y.z_x86-setup.exe` (32 bit) from [Releases](https://github.com/RootShellDev/hexseal/releases).
2. Run the installer and pick your language.
3. Right-click any file or folder → **Encrypt with HexSeal**, or double-click a `.hxs` file to decrypt it.

## Usage

**Encrypt:** add files or folders → enter a password (or use *Generate*) → optionally add keyfiles or PQ recipients → **Encrypt**. The result is `name.hxs` next to the original.

**Vault:** *Vaults* → *New vault* → choose location, size and password. Then *Mount* – the vault appears as a drive. Windows asks for administrator rights the first time per session.

**Decrypt:** open a `.hxs` file → enter the password or choose *My key* → **Decrypt**.

**Share without a password:** *Keys* → *New key* → send your public key (`.hxpub`) to your contact. They import it under *Contacts* and select you as a recipient when encrypting.

> ⚠️ There is no back door and no password recovery. Keep your password, keyfiles and a backup of your key (`.hxid`) safe.

## Build from source

Requirements: [Rust](https://rustup.rs) ≥ 1.85, [Node.js](https://nodejs.org) ≥ 20, Visual Studio Build Tools (C++), WebView2.

```powershell
git clone https://github.com/RootShellDev/hexseal.git
cd hexseal
npm install
cargo test -p hexseal-core --release   # crypto test suite
npm run tauri dev                      # development
.\build.ps1                            # installers for x64 and x86
```

The installers are written to `target\<target>\release\bundle\nsis\`.

## Security

- Cryptography comes exclusively from audited, widely used RustCrypto crates – no custom primitives.
- Keys are wiped from memory (`zeroize`) after use. No network access, no telemetry.
- File format specification: [docs/FORMAT.md](docs/FORMAT.md) · Reporting vulnerabilities: [SECURITY.md](SECURITY.md)
- Secure deletion on SSDs and USB sticks is best effort – the controller may keep old copies.

## License

MIT © 2026 RootShellDev · [rootshelldev.org](https://rootshelldev.org)
