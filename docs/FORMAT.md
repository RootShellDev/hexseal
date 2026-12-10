# HexSeal file format `.hxs` – version 1

All integers are little-endian unless stated otherwise.

## Header

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 7 | magic | `HEXSEAL` |
| 7 | 1 | version | `0x01` |
| 8 | 1 | suite | `1` = XChaCha20-Poly1305, `2` = cascade AES-256-GCM → XChaCha20-Poly1305 |
| 9 | 4 | chunk_size | plaintext bytes per chunk, 64 KiB … 16 MiB (default 1 MiB) |
| 13 | 32 | file_id | random; HKDF salt for payload keys |
| 45 | 1 | slot_count | 1 … 32 |
| 46 | … | slots | see below |

### Password slot (type `1`)

| Size | Field |
|---|---|
| 1 | type = `1` |
| 1 | KDF = `1` (Argon2id v1.3) |
| 4 / 4 / 4 | m_cost (KiB), t_cost, parallelism |
| 1 | keyfiles used (`0`/`1`) |
| 32 | salt |
| 24 | nonce |
| 48 | wrapped file key (XChaCha20-Poly1305, 32 + 16 tag) |

`KEK = Argon2id(NFC(password), salt, m, t, p, secret = keyfile_secret, len 32)`

`keyfile_secret = SHA-512("hexseal-v1-keyfiles" ‖ sort(SHA-512(first 64 MiB of each keyfile)))`

Readers reject m_cost outside 64 MiB … 4 GiB, t_cost outside 2 … 32 and parallelism outside 1 … 16.

### Recipient slot (type `2`) – hybrid post-quantum

| Size | Field |
|---|---|
| 1 | type = `2` |
| 32 | ephemeral X25519 public key |
| 1568 | ML-KEM-1024 ciphertext (FIPS 203) |
| 24 | nonce |
| 48 | wrapped file key |

```
ss_pq  = ML-KEM-1024.Decaps(dk, ct)
ss_ec  = X25519(sk, eph_pub)                  (all-zero output rejected)
info   = SHA-512("hexseal-v1-hybrid-kem" ‖ eph_pub ‖ ct ‖ recipient_public_key)
KEK    = HKDF-SHA-512(salt = "hexseal-v1-hybrid", ikm = ss_pq ‖ ss_ec).expand(info, 32)
```

The file key stays protected as long as **either** ML-KEM-1024 **or** X25519 holds.

### Slot wrapping

`AAD = "hexseal-v1-slot" ‖ suite ‖ chunk_size ‖ file_id ‖ slot_type`

## Payload

```
okm       = HKDF-SHA-512(salt = file_id, ikm = file_key).expand("hexseal-v1-payload-keys", 90)
k_xchacha = okm[0..32]     k_aes = okm[32..64]
p_xchacha = okm[64..83]    p_aes = okm[83..90]
AAD       = SHA-512("hexseal-v1-header" ‖ raw header bytes)
```

Chunk *i* (STREAM construction):

```
nonce_x = p_xchacha ‖ BE32(i) ‖ last      (24 bytes)
nonce_a = p_aes     ‖ BE32(i) ‖ last      (12 bytes)
suite 1: C_i = XChaCha20-Poly1305(k_xchacha, nonce_x, AAD, P_i)
suite 2: C_i = XChaCha20-Poly1305(k_xchacha, nonce_x, AAD, AES-256-GCM(k_aes, nonce_a, AAD, P_i))
```

All chunks except the last carry exactly `chunk_size` plaintext bytes. The last chunk (flag `1`) carries 0 … `chunk_size` bytes. Reordering, truncation, extension and any header change are detected.

## Plaintext inside the payload

```
"HXM1" ‖ kind (1 = file, 2 = folder) ‖ u16 name_len ‖ name (UTF-8) ‖ i64 mtime ‖ u64 size ‖ content
```

Folders are stored as a POSIX tar stream with a single root entry `d/`. Links and special files are never written on extraction. Decrypted names are sanitized (no path separators, no Windows reserved names).

## Identity file `.hxid`

```
"HXSID\0\0\x01" ‖ m ‖ t ‖ p ‖ salt[32] ‖ nonce[24] ‖ u16 label_len ‖ label
‖ XChaCha20-Poly1305(Argon2id(password), nonce, AAD = everything before, seed[96])
```

`seed = ML-KEM d ‖ z (64) ‖ X25519 secret (32)`. Public key file `.hxpub` is the armored `ML-KEM ek (1568) ‖ X25519 pk (32)`.

## Vault file `.hxv` (encrypted volume)

A vault has no recognizable structure: header slots and sectors are indistinguishable from random data.

```
offset 0          64 KiB          128 KiB                        end-128 KiB   end-64 KiB
[ slot 0: outer ][ slot 1: hidden ][ sector 0 … sector N ][ slot 2: outer ][ slot 3: hidden ]
```

**Header slot** (64 KiB): `salt[32] ‖ nonce[24] ‖ XChaCha20-Poly1305(KEK, nonce, AAD = "hexseal-volume-header", plain[256]) ‖ random`.
Unused slots (no hidden volume) are random bytes. `KEK = Argon2id(password, salt, keyfile secret)` with 256 MiB / 3 passes, or – with a PIM – `64 MiB + PIM × 32 MiB` and `3 + PIM/16` passes.

**Header plaintext** (256 bytes): `"HXV1" ‖ u16 version ‖ u16 flags ‖ volume_id[16] ‖ u64 data_start ‖ u64 sectors ‖ master_key[32] ‖ u64 created ‖ zero padding`.

**Sector** (4136 bytes on disk, 4096 bytes payload): `nonce[24] ‖ ciphertext[4096] ‖ tag[16]`, `XChaCha20-Poly1305(master_key, random nonce per write, AAD = volume_id ‖ LE64(sector index))`.

**Hidden volume:** occupies the last sectors of the outer data area, with its own header in slots 1/3 and its own master key. When the outer volume is opened with the hidden volume's credentials as well, writes into the hidden area are refused.

**Integrity:** a hidden volume rejects every sector that fails authentication. An outer volume returns the unauthenticated decryption instead (random-looking bytes), because the hidden area must look exactly like that – otherwise reading the outer volume would reveal that a hidden volume exists.

**Mounting:** the decrypted volume is served by an iSCSI target bound to `127.0.0.1` (random port, random 16-character CHAP secret, a single session) and attached with the Microsoft iSCSI initiator. Disks are initialised with MBR so no backup partition table is written at the end of the volume.
