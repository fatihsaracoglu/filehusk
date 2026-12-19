# Security

## Reporting a vulnerability

Please report it privately: open this repository's **Security** tab and choose
**Report a vulnerability**. Include the browser, its version and the steps, but
never a real passphrase or key file.

Anything that accepts a modified file, saves unverified data, leaks data or
keys, differs from [FORMAT.md](FORMAT.md), or misleads people about what is
protected counts as a vulnerability.

## How it works

- **Keys:** each file has its own random 256-bit key, wrapped by a key derived
  from your passphrase, key file or random key. Passphrase settings have
  enforced minimums, so a crafted file can't ask for weak ones.
- **Chunks:** each chunk is authenticated together with its position and whether
  it is the last, so chunks can't be changed, reordered, dropped or cut off
  unnoticed.
- **Fail closed:** a chunk is released only after it has been verified. If a
  file fails, its output is discarded (streamed downloads have a limit, see
  below). Existing files are never overwritten.
- **Isolation:** encryption runs in a worker. Cancelling ends the worker and
  drops its keys.
- **Network:** the page can't connect to anything (`connect-src 'none'`). The
  service worker fetches only the app's own files.
- **Storage:** only the theme and language choices are stored. Encrypt and
  Decrypt each have their own passphrase and key fields. They are cleared when a
  job starts in that section, and all of them after five minutes without
  activity.

The tests cover published test vectors, tampering with every part of a file, and
a separate decryptor (`tools/decrypt.ts`) written only from FORMAT.md.

## Limits of a browser

- **Memory can't be wiped for certain.** Filehusk zeroes its key buffers, but
  typed text stays in memory until the browser frees it, and the system may
  write memory to disk.
- **Streamed downloads can't be recalled.** If a later chunk fails, the browser
  marks the download as failed but may keep the verified part. To avoid that,
  use "Verify only" first, or save to a folder in Chrome or Edge.
- **Decrypted files are ordinary files.** Sync clients, backups and other
  programs can read them.
- **The page is only as trustworthy as its server.** An installed copy runs
  offline and changes only after every tab has been closed.
- **Extensions, password managers and clipboard managers** may see or keep what
  you type or copy.
- **XChaCha20-Poly1305 runs in JavaScript**, which can't promise constant timing. AES-256-GCM, the default, uses the browser's own
  implementation.
- **Some hosts can't send HTTP headers**, such as GitHub Pages. Filehusk then
  refuses to run inside another page, to prevent clickjacking. Sites that share
  its origin could still tamper with its offline copy.

## Dependencies

AES-256-GCM, HKDF, SHA-256 and PBKDF2 come from the browser's Web Crypto.
Versions are pinned exactly, and nothing is loaded at run time from elsewhere.

| Package | Used for | Why it is trusted |
|---|---|---|
| [@noble/ciphers](https://github.com/paulmillr/noble-ciphers) 2.5.0 (MIT) | XChaCha20-Poly1305 | Small, with no dependencies. Checked here against published test vectors and the separate decryptor. |
| [hash-wasm](https://github.com/Daninet/hash-wasm) 4.13.0 (MIT) | Argon2id, scrypt | No dependencies. Checked here against published test vectors and the separate decryptor. |
| [@zxcvbn-ts](https://github.com/zxcvbn-ts/zxcvbn) 4.x (MIT) | Passphrase strength meter | Only gives advice: it has no part in the encryption. |
| [React](https://react.dev) 19.3.1 (MIT) | Interface | Widely used. The page it runs in has no network access. |
