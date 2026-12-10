# Security Policy

## Reporting a vulnerability

Please report security issues privately to **rootshelldev@donkload.org** with the subject `HexSeal security`. Do not open a public issue. You will receive an answer within 72 hours.

## Threat model

HexSeal protects data **at rest and in transit** against anyone who obtains the `.hxs` files but not the password, keyfiles or private key:

- Confidentiality: XChaCha20-Poly1305 (optional cascade with AES-256-GCM), 256-bit keys.
- Integrity: every chunk and the full header are authenticated; truncation, reordering and extension are detected.
- Password guessing: Argon2id with 256 MiB – 2 GiB memory.
- Harvest-now-decrypt-later: recipient key exchange uses hybrid ML-KEM-1024 + X25519.

Vaults (`.hxv`) additionally provide:

- Plausible deniability: a hidden volume cannot be proven without its password; vault files contain no recognizable structure.
- Hidden-volume protection mode for the outer volume.
- Drives are attached through a private iSCSI target on 127.0.0.1 with a random CHAP secret and a single allowed session. The elevated vault service only accepts requests carrying a random token stored in the user's local app-data folder.

Out of scope: a compromised operating system (keyloggers, malware with access to memory), physical attacks on a running, unlocked machine, and weak passwords.

## Design rules

- No custom cryptographic primitives – only RustCrypto crates (`chacha20poly1305`, `aes-gcm`, `argon2`, `hkdf`, `sha2`, `ml-kem`, `x25519-dalek`).
- `#![forbid(unsafe_code)]` in the crypto core and the iSCSI target.
- Dependencies are checked with `cargo audit` and `npm audit` before every release.
- Secrets are zeroized after use.
- Plaintext is never written before it has been authenticated; outputs are written to a temporary file and renamed only after success.
- No network access, no telemetry, strict Content-Security-Policy in the UI.
