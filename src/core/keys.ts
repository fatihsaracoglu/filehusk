import { createSHA256 } from 'hash-wasm';
import { importHkdfKey } from './aead';
import { type Bytes, concat, encodeUtf8, type RandomSource, systemRandom, zeroize } from './bytes';
import { Kdf, type KdfParams, KEY_LENGTH, KeySource, SALT_LENGTH } from './constants';
import { VaultError } from './errors';
import type { Header } from './header';
import { validateKdfParams } from './header';
import { runKdf } from './kdf';

/**
 * Secrets supplied by the user. Every buffer is owned by the core once passed
 * in and is wiped after use. Passphrases travel as bytes (never as strings)
 * past the UI boundary so they can be wiped.
 */
export interface Credentials {
  /** UTF-8 of the NFC-normalised passphrase (see `passphraseBytes`). */
  passphrase?: Bytes | undefined;
  /** SHA-256 of the key file (see `digestKeyFile`). */
  keyFileDigest?: Bytes | undefined;
  /** 32-byte raw key. */
  rawKey?: Bytes | undefined;
}

/** Key material shared by every file of one job: IKM is derived once. */
export interface KeyContext {
  readonly keySources: number;
  readonly kdf: KdfParams;
  readonly salt: Bytes;
  /** Non-extractable HKDF base key holding IKM. */
  readonly ikm: CryptoKey;
}

export function passphraseBytes(s: string): Bytes {
  return encodeUtf8(s.normalize('NFC'));
}

export function wipeCredentials(c: Credentials): void {
  zeroize(c.passphrase, c.keyFileDigest, c.rawKey);
}

/** Stream a key file through SHA-256 without holding it in memory. */
export async function digestKeyFile(source: AsyncIterable<Uint8Array>): Promise<Bytes> {
  const h = await createSHA256();
  h.init();
  let n = 0;
  for await (const piece of source) {
    n += piece.length;
    h.update(piece);
  }
  if (n === 0) throw new VaultError('INVALID_CREDENTIAL', 'The key file is empty. Choose a file with content.');
  return h.digest('binary') as Bytes;
}

function keySourcesOf(c: Credentials): number {
  let s = 0;
  if (c.passphrase) s |= KeySource.Passphrase;
  if (c.keyFileDigest) s |= KeySource.KeyFile;
  if (c.rawKey) s |= KeySource.RawKey;
  return s;
}

/** IKM = P ‖ K ‖ R (FORMAT.md §5.1). Wipes nothing it did not create. */
async function buildIkm(keySources: number, kdf: KdfParams, salt: Bytes, c: Credentials): Promise<Bytes> {
  const parts: Bytes[] = [];
  try {
    if (keySources & KeySource.Passphrase) {
      if (!c.passphrase) throw new VaultError('MISSING_CREDENTIAL', 'This file needs a passphrase.');
      parts.push(await runKdf(kdf, c.passphrase, salt));
    }
    if (keySources & KeySource.KeyFile) {
      if (!c.keyFileDigest) throw new VaultError('MISSING_CREDENTIAL', 'This file needs its key file.');
      if (c.keyFileDigest.length !== KEY_LENGTH) throw new VaultError('INTERNAL', 'Bad key-file digest length.');
      parts.push(c.keyFileDigest);
    }
    if (keySources & KeySource.RawKey) {
      if (!c.rawKey) throw new VaultError('MISSING_CREDENTIAL', 'This file needs its 256-bit key.');
      if (c.rawKey.length !== KEY_LENGTH) {
        throw new VaultError('INVALID_CREDENTIAL', 'The key must be exactly 256 bits (32 bytes).');
      }
      parts.push(c.rawKey);
    }
    return concat(...parts);
  } finally {
    // Only the KDF output belongs to us; caller-owned credentials are wiped by the caller.
    if (keySources & KeySource.Passphrase) zeroize(parts[0]);
  }
}

/** Encrypt side: pick a salt, run the KDF once, and hold IKM as a non-extractable key. */
export async function createKeyContext(
  credentials: Credentials,
  kdfParams: KdfParams,
  random: RandomSource = systemRandom,
): Promise<KeyContext> {
  const keySources = keySourcesOf(credentials);
  if ((keySources & KeySource.RawKey) && keySources !== KeySource.RawKey) {
    throw new VaultError('INVALID_OPTIONS', 'A raw key cannot be combined with a passphrase or key file.');
  }
  if (keySources === 0) throw new VaultError('MISSING_CREDENTIAL', 'Enter a passphrase or choose a key file.');
  const kdf: KdfParams = keySources & KeySource.Passphrase ? kdfParams : { kdf: Kdf.None, p1: 0, p2: 0, p3: 0 };
  validateKdfParams(kdf);
  const salt = random(SALT_LENGTH);
  const ikm = await importHkdfKey(await buildIkm(keySources, kdf, salt, credentials));
  return { keySources, kdf, salt, ikm };
}

/**
 * Decrypt side: derives IKM on demand from the header and caches it by
 * (key_sources, kdf, p1, p2, p3, salt), so a folder of per-file vaults from one
 * job runs the KDF once.
 */
export class KeyRing {
  readonly #credentials: Credentials;
  readonly #cache = new Map<string, Promise<KeyContext>>();

  constructor(credentials: Credentials) {
    this.#credentials = credentials;
  }

  contextFor(h: Header): Promise<KeyContext> {
    const k = h.kdf;
    const id = [h.keySources, k.kdf, k.p1, k.p2, k.p3, ...h.salt].join(',');
    let ctx = this.#cache.get(id);
    if (!ctx) {
      ctx = buildIkm(h.keySources, k, h.salt, this.#credentials).then(async (ikm) => ({
        keySources: h.keySources,
        kdf: k,
        salt: h.salt,
        ikm: await importHkdfKey(ikm),
      }));
      // Do not cache failures (e.g. a missing key file the user then supplies).
      ctx.catch(() => this.#cache.delete(id));
      this.#cache.set(id, ctx);
    }
    return ctx;
  }

  destroy(): void {
    this.#cache.clear();
    wipeCredentials(this.#credentials);
  }
}
