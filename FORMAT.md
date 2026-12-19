# Filehusk container format, version 1

Status: **frozen** (2026-12-12). Any change that alters bytes on disk
requires a new format version. Clarifications that do not change what a
conforming encoder writes or a conforming decoder accepts may still be made.

The magic bytes spell "CFR" and the HKDF labels say "coffer" because the
project was called Coffer when the format was drafted. They are fixed protocol
constants, not branding, and never change with the product name.

This document is the normative description of a `.filehusk` file. It is written
so that someone can build an independent decryptor from it alone. The
reference decryptor in `tools/decrypt.ts` is built from this document and
not from the app's source code, and the test suite uses it to check that the
document is complete.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

A `.filehusk` file is a **header** followed by a **payload**. The payload is the
plaintext, optionally compressed, cut into fixed-size chunks, each sealed with
an AEAD. The header says everything a decryptor needs except the secret: the
algorithms, their parameters, the salt and a wrapped per-file key.

```
+--------------------+--------------+--------------+-----+------------------+
| header (H bytes)   | chunk 0      | chunk 1      | ... | chunk n-1 (last) |
+--------------------+--------------+--------------+-----+------------------+
                     |<- C+16 bytes ->|                    |<- 16..C+16 ---->|
```

Key hierarchy:

```
passphrase --KDF--> P (32 B) --+
key file  --SHA-256--> F (32 B)+--> IKM --HKDF("kek")--> KEK --AEAD unwrap--> file_key (32 B, random per file)
raw key  -------------> R (32 B)                                                  |
                                                  +--------HKDF("payload")--------+--------HKDF("name")-----+
                                                  v                                                         v
                                             payload_key (chunks)                                  name_key (mode 3 only)
```

The expensive KDF runs once per **job**. A file key is random and unique to
each output file, so a payload key is never used for two files.

## 2. Conventions

- All integers are **unsigned big-endian**.
- `a ‖ b` is byte concatenation. `x[i..j)` is the byte slice from offset `i`
  inclusive to `j` exclusive.
- `BE32(i)` is the 4-byte big-endian encoding of `i`.
- Text labels are ASCII bytes with no terminator.
- `SHA-256` is FIPS 180-4.
- `HKDF(ikm, salt, info)` is HKDF-SHA-256 (RFC 5869) with output length
  **32 bytes**.

## 3. Algorithms

### 3.1 Ciphers (`cipher` byte)

| ID | Name | Key | Nonce length `Nn` | Tag | Reference |
|---:|---|---:|---:|---:|---|
| 1 | AES-256-GCM | 32 | 12 | 16 | NIST SP 800-38D |
| 2 | XChaCha20-Poly1305 | 32 | 24 | 16 | draft-irtf-cfrg-xchacha-03 (RFC 8439 construction with HChaCha20 nonce extension) |
| 3 | *reserved* (AES-256-GCM-SIV). Not defined in v1; decoders MUST reject it. | | | | |

`AEAD-Encrypt(key, nonce, plaintext, aad)` returns `ciphertext ‖ tag`, where
the ciphertext is as long as the plaintext and the tag is 16 bytes.
`AEAD-Decrypt` either returns the plaintext or fails; a decryptor MUST treat a
failure as fatal for the file (section 8).

### 3.2 Password KDFs (`kdf` byte and parameters `p1`, `p2`, `p3`)

Every KDF produces 32 bytes. The decoder MUST reject parameters outside the
ranges below, **before** running the KDF. The ranges bound memory and time so a
crafted header cannot freeze or crash the decrypting device, and the lower
bounds stop an encoder from producing a weakly protected file. Encoders MUST
use the same ranges.

| ID | KDF | `p1` | `p2` | `p3` | Allowed range |
|---:|---|---|---|---|---|
| 0 | none | 0 | 0 | 0 | all three MUST be 0 |
| 1 | Argon2id, version 0x13 (RFC 9106) | memory `m` in KiB | iterations `t` | lanes `p` | 19 456 ≤ m ≤ 1 048 576 (19 MiB … 1 GiB); 2 ≤ t ≤ 32; 1 ≤ p ≤ 16 |
| 2 | scrypt (RFC 7914) | `log2(N)` | block size `r` | parallelism `p` | 1 ≤ log2(N) ≤ 22; 1 ≤ r ≤ 32; 1 ≤ p ≤ 16; and 16 MiB ≤ 128·r·N ≤ 1 GiB |
| 3 | PBKDF2-HMAC-SHA-256 (RFC 8018) | iterations `c` | 0 | 0 | 600 000 ≤ c ≤ 20 000 000; `p2` = `p3` = 0 |

Argon2id is called with no secret and no associated data, tag length 32, and
the header salt. scrypt and PBKDF2 are called with the header salt and
`dkLen` = 32.

Encoder defaults: Argon2id m = 65 536 (64 MiB), t = 3, p = 1; scrypt
log2(N) = 17, r = 8, p = 1; PBKDF2 c = 600 000.

### 3.3 Compression (`compression` byte)

| ID | Meaning |
|---:|---|
| 0 | none |
| 1 | raw DEFLATE (RFC 1951, no zlib or gzip wrapper) |

## 4. Header

The header starts at offset 0. `Nn` is the nonce length of the cipher named
at offset 15 (12 or 24).

| Offset | Length | Field | Rules |
|---:|---:|---|---|
| 0 | 8 | `magic` | `89 43 46 52 0D 0A 1A 0A` (`\x89CFR\r\n\x1a\n`) |
| 8 | 2 | `version` | `1`. Any other value: reject as unsupported version. |
| 10 | 4 | `header_length` `H` | Total header length in bytes, counting from offset 0. `F` ≤ H ≤ 65 536, where `F` is the fixed size below. |
| 14 | 1 | `mode` | 1 = FILE, 2 = ARCHIVE, 3 = NAMED_FILE (section 6) |
| 15 | 1 | `cipher` | Section 3.1 |
| 16 | 1 | `compression` | Section 3.3 |
| 17 | 1 | `chunk_log2` | 16 ≤ value ≤ 22. Chunk size `C` = 2^value (64 KiB … 4 MiB). |
| 18 | 1 | `key_sources` | Bit field: bit 0 = PASSPHRASE, bit 1 = KEYFILE, bit 2 = RAWKEY. Allowed values: `0x01`, `0x02`, `0x03`, `0x04`. Anything else: reject. |
| 19 | 1 | `kdf` | Section 3.2. MUST be non-zero if PASSPHRASE is set and MUST be 0 otherwise. |
| 20 | 4 | `p1` | KDF parameter |
| 24 | 4 | `p2` | KDF parameter |
| 28 | 4 | `p3` | KDF parameter |
| 32 | 16 | `salt` | Random |
| 48 | Nn | `wrap_nonce` | Random |
| 48 + Nn | 48 | `wrapped_key` | 32-byte encrypted file key ‖ 16-byte tag |
| 96 + Nn | Nn − 5 | `nonce_prefix` | Random |
| 91 + 2·Nn | H − F | `extensions` | Section 4.1 |

`F` = 91 + 2·Nn: **115** bytes for AES-256-GCM and **139** for
XChaCha20-Poly1305.

A decoder MUST check fields in this order and stop at the first failure:
magic, version, `header_length` bounds, then the remaining fields. It MUST
reject any unknown ID or flag value. It MUST NOT run a KDF or read key
material until the whole header has passed these checks.

### 4.1 Extensions

The bytes from `F` up to `H` are zero or more extension records, packed with
no padding:

| Length | Field |
|---:|---|
| 2 | `type` |
| 4 | `length` `L` |
| L | `value` |

The records MUST end exactly at `H`. Version 1 defines one type:

| Type | Name | Rules |
|---:|---|---|
| 1 | ENCRYPTED_NAME | MUST be present if `mode` = 3 and MUST NOT be present otherwise. At most once. 17 ≤ L ≤ 4 112. See section 6.3. |

A version 1 decoder MUST reject a header that holds any other extension type,
or the same type twice. Later versions may add types; they will bump
`version` if older decoders must not ignore them.

## 5. Keys

### 5.1 Input key material (IKM)

Each key source present in `key_sources` contributes 32 bytes. They are
concatenated in this fixed order:

1. PASSPHRASE: `P = KDF(passphrase_bytes, salt, p1, p2, p3)`, where
   `passphrase_bytes` is the UTF-8 encoding of the passphrase after Unicode
   **NFC** normalisation. Nothing is trimmed. The passphrase MUST NOT be empty.
2. KEYFILE: `K = SHA-256(entire key file)`. The key file MUST NOT be empty.
3. RAWKEY: `R`, exactly 32 bytes supplied by the user.

`IKM = P ‖ K ‖ R`, leaving out the sources that are absent. With both a
passphrase and a key file, IKM is 64 bytes and **both** are needed to decrypt.

### 5.2 Derived keys

Let `cipher` be the cipher byte from the header, appended as a single byte.

```
KEK         = HKDF(IKM,      salt, "coffer/v1/kek"     ‖ cipher)
payload_key = HKDF(file_key, salt, "coffer/v1/payload" ‖ cipher)
name_key    = HKDF(file_key, salt, "coffer/v1/name"    ‖ cipher)
```

`salt` is the 16-byte header salt in every call.

### 5.3 File key

`file_key` is 32 random bytes, generated fresh for every output file. It is
stored wrapped:

```
wrapped_key = AEAD-Encrypt(KEK, wrap_nonce, file_key, aad = header[0..48))
```

`header[0..48)` covers magic, version, `header_length`, mode, cipher,
compression, chunk size, key sources, KDF ID, KDF parameters and salt.

If `AEAD-Decrypt` of `wrapped_key` fails, the passphrase, key file or raw key
is wrong, or one of those header bytes was changed. The two cases cannot be
told apart: anyone who edits the header can change the salt, which makes the
edit indistinguishable from a wrong secret. A decryptor MUST NOT claim either
cause for certain. It SHOULD name the likely cause first, for example:
*"Wrong passphrase or key file. If you are sure it is right, the file may have
been modified."*

## 6. Payload

### 6.1 Chunking and sealing

```
header_hash = SHA-256(header[0..H))
C           = 2^chunk_log2
Q           = plaintext                        if compression = 0
            = raw-DEFLATE(plaintext)           if compression = 1
```

`Q` is cut into chunks `Q_0 … Q_{n-1}`, each `C` bytes long except the last,
which holds 1 to `C` bytes. When `Q` is empty there is exactly one chunk, and
it is empty. So `n = max(1, ceil(|Q| / C))`, and `n` MUST NOT exceed 2^32.

```
chunk_nonce(i, last) = nonce_prefix ‖ BE32(i) ‖ (last ? 0x01 : 0x00)
chunk_i              = AEAD-Encrypt(payload_key, chunk_nonce(i, i = n-1), Q_i, aad = header_hash)
```

The nonce is `(Nn − 5) + 4 + 1 = Nn` bytes. The file is
`header ‖ chunk_0 ‖ … ‖ chunk_{n-1}`, with nothing after the last chunk.

What each part protects against:

| Attack | Detected because |
|---|---|
| Changing any header byte | `header_hash` is the AAD of every chunk. Bytes 0–47 are also the AAD of the key wrap. |
| Reordering or duplicating chunks | The chunk index is in the nonce. |
| Truncating at a chunk boundary | The new final chunk was sealed with `last` = 0. |
| Appending bytes | The real final chunk is now read as non-final (`last` = 0). |
| Moving a chunk from another file | Every file has its own `file_key`, so its `payload_key` differs. |
| Swapping whole headers | `header_hash` and the wrapped key are unique to each file. |

### 6.2 Reading the payload

Let `L` = file size − `H`. Each sealed chunk is `C + 16` bytes, except the
last, which is 16 to `C + 16` bytes. A decryptor that knows `L` can compute `n`.
A streaming decryptor knows a chunk is the last one when the input ends
directly after it. In both cases:

- `L` < 16: reject (truncated).
- The final sealed chunk is 1 to 15 bytes long: reject (truncated).
- The final chunk decrypts to 0 bytes while `n` > 1: reject (not canonical).
- Decrypt chunk `i` with `last` = 1 only if it is the final chunk, and with
  `last` = 0 otherwise.

After all chunks are opened, decompress if `compression` = 1. Decompression
errors are fatal. A decryptor that has authenticated every chunk MAY then
report an error message more specific than "failed authentication". For
example, a final chunk that opens with `last` = 0 means the file was
truncated, and a non-final chunk that opens with `last` = 1 means bytes were
appended. Plaintext produced while working out such a message MUST be
discarded.

### 6.3 Modes

**FILE (1):** the plaintext is the content of one file. Its name is not
stored, and the encrypted file's own name usually reveals it (for example
`report.pdf.filehusk`).

**ARCHIVE (2):** the plaintext is a tar stream, profiled in section 7. It
holds a whole folder: file names, per-file sizes and structure are hidden
inside the encrypted payload.

**NAMED_FILE (3):** like FILE, but the file's relative path is stored
encrypted in the ENCRYPTED_NAME extension, so the encrypted file can have a
random on-disk name:

```
value = AEAD-Encrypt(name_key, nonce = Nn zero bytes, utf8(path), aad = header[0..F))
```

`name_key` is used for exactly one encryption, so a fixed nonce is safe. The
path follows the rules in section 7.2 and is 1 to 4 096 bytes long, so
`L` ranges from 17 to 4 112. Every byte of the extension is also covered by
`header_hash`.

The path is relative to the root of the encryption job and includes every
folder, so a decryptor rebuilds the tree from it, whatever the encrypted
files are called or where they sit. A NAMED_FILE carries exactly one regular
file; this format has no way to record an empty folder in this mode.

*Informative:* the app writes NAMED_FILE vaults flat, as
`<id>.filehusk`, where `<id>` is 16 random bytes in lowercase unpadded base32
(26 characters). When a job has more than 1 000 files, each vault goes in a
subfolder named after the first two characters of its id. Neither the name
nor the folder carries information.

## 7. Archive profile (mode 2)

### 7.1 Tar subset

The plaintext is a POSIX.1-2001 ("pax") tar stream with 512-byte blocks:

- Header blocks use the ustar layout: magic `ustar\0`, version `00`.
- The checksum field is checked, as the sum of all 512 header bytes with the
  checksum field counted as eight spaces. A reader MUST reject a mismatch.
- Allowed `typeflag` values:
  - `0` (or NUL): regular file.
  - `5`: directory.
  - `x`: pax extended header for the next entry. Recognised keys are `path`,
    `size` and `mtime`. Other keys are ignored.
- A reader MUST reject any other `typeflag`, such as symlinks, hard links,
  devices, global headers or GNU long names.
- The stream ends with two zero-filled blocks. Bytes after the end marker
  MUST be zero; a reader MUST reject anything else.
- File data is padded with zeros to a multiple of 512 bytes.
- `mtime` is whole seconds since the Unix epoch. Writers set it to 0 when the
  user turns off "keep original timestamps".
- Writers set mode `0644` for files and `0755` for directories, uid and gid 0,
  and empty `uname` and `gname`. Readers ignore those fields.
- Writers MUST use a pax `path` record when the path is not ASCII or does not
  fit the ustar name and prefix fields. They MUST use a pax `size` record when
  the size is 8 GiB or more.

A standard `tar` can read the decrypted payload, for example
`tar -xf payload.tar`.

### 7.2 Paths

Paths are relative and use `/` as the separator. A directory entry MAY end
with one `/`, which is not part of the name. Every path, in an archive or in
ENCRYPTED_NAME, MUST satisfy all of these rules; a reader MUST reject the
entry otherwise and MUST NOT write anything outside the output location:

- 1 to 4 096 bytes of valid UTF-8.
- Does not start with `/`, and does not look like a Windows drive (`C:`).
- Contains no NUL and no `\`.
- No empty segment, and no `.` or `..` segment.
- Within one archive, no two entries have the same path.

Turning a valid path into a name that the local file system accepts (for
example, characters Windows forbids) is up to the decryptor. It MUST never
widen what the path can address.

## 8. Failure handling (normative)

- A decryptor MUST NOT release a chunk's plaintext before that chunk's tag has
  been verified.
- If any chunk of a file fails, or the stream ends early, the decryptor MUST
  discard all plaintext already produced for that file: delete it, abort the
  write, or, if neither is possible, clearly mark it as incomplete and
  untrusted. For ARCHIVE mode the "file" is the whole archive, so entries
  already extracted MUST be removed or marked the same way.
- Error reports SHOULD name the failing chunk by index, for example "The file
  was modified, truncated or has data appended (chunk 312 of 2048 failed
  authentication)". Bytes appended after a final chunk that was not full
  become part of that chunk, so they surface as an authentication failure
  rather than as "extra data".

## 9. Multi-file jobs

When one job produces several `.filehusk` files, for example the per-file
mirror of a folder, every file in the job uses the same `key_sources`, `kdf`,
`p1`–`p3` and `salt`, so IKM is derived once. Each file has its own
`file_key`, `wrap_nonce` and `nonce_prefix`. A decryptor MAY cache IKM keyed
by `(key_sources, kdf, p1, p2, p3, salt)`. One job MUST NOT produce more than
2^24 files, which keeps the chance of two random `wrap_nonce` values colliding
under one KEK negligible, even with 96-bit nonces.

## 10. Security notes (informative)

- Randomness comes from `crypto.getRandomValues`.
- Each fresh file key gives a fresh payload key, so chunk nonces cannot repeat
  across files. The random `nonce_prefix` is defence in depth.
- With PASSPHRASE alone, the file is only as strong as the passphrase. The
  KDF only slows down guessing.
- With KEYFILE, the file is only as strong as the key file is secret and
  unpredictable. A photo that also exists elsewhere is a poor key file.
- Compression before encryption can reveal information through the output
  length when an attacker can influence part of the plaintext and observe the
  size. It is off by default.
- The format hides content, names (in modes 2 and 3) and structure (mode 2).
  It does not hide the approximate total size, the time a file was written, or
  the algorithms and parameters chosen.
- JavaScript cannot guarantee that memory is wiped. Implementations SHOULD
  overwrite key buffers after use; this is best effort.

## 11. Test vectors

`tests/vectors/` holds `.filehusk` files with their plaintexts and credentials.
Appendix A reproduces one of them in hex.

## Appendix A. Example file

Vector `tests/vectors/v1-rawkey-aesgcm-file.filehusk` (146 bytes). Raw key
`000102…1e1f` (the bytes 0 to 31), plaintext `Hello, Coffer!\n` (15 bytes).

| Offset | Field | Bytes (hex) |
|---|---|---|
| 0x00 | magic | `894346520d0a1a0a` |
| 0x08 | version = 1 | `0001` |
| 0x0A | header_length = 115 | `00000073` |
| 0x0E | mode FILE, AES-256-GCM, no compression, chunk_log2 16, RAWKEY, kdf none | `010100100400` |
| 0x14 | p1, p2, p3 = 0 | `000000000000000000000000` |
| 0x20 | salt | `1b0b87a7d44a1bd9c754bbf89355a441` |
| 0x30 | wrap_nonce | `0b8bd74fc634a3149a9fdcbe` |
| 0x3C | wrapped_key | `83ff97acd93b0168bde0341e58d996719233c0f543b4417b209320fea9c3257c4100664e77ae7865062aea92e9d864c4` |
| 0x6C | nonce_prefix | `6b0cb855f1c0d2` |
| 0x73 | chunk 0 (last): 15 bytes ciphertext + 16-byte tag | `b027accc4e32802e28a51b84d30a7007fb1d3fad87c65787a2544b82c96311` |

Intermediate values, for checking an implementation step by step:

- `KEK = HKDF(IKM = key, salt, "coffer/v1/kek" ‖ 01)`
- `file_key = AEAD-Decrypt(KEK, wrap_nonce, wrapped_key, aad = bytes 0x00–0x2F)`
- `payload_key = HKDF(file_key, salt, "coffer/v1/payload" ‖ 01)`
- chunk 0 nonce = `nonce_prefix ‖ 00000000 ‖ 01`, AAD = `SHA-256(bytes 0x00–0x72)`

The other vectors in `tests/vectors/` cover XChaCha20-Poly1305 with Argon2id
and NAMED_FILE, PBKDF2 plus a key file with ARCHIVE and DEFLATE, and scrypt
with an empty plaintext. Each has a `.plaintext.sha256` file next to it.
