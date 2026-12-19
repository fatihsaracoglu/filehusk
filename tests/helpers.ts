import { createHash } from 'node:crypto';
import { type Bytes, concat, type RandomSource } from '../src/core/bytes';
import { Cipher, Compression, Kdf, type KdfParams, Mode } from '../src/core/constants';
import { VaultError, type ErrorCode } from '../src/core/errors';
import { createKeyContext, type Credentials, KeyRing, type KeyContext } from '../src/core/keys';
import { encryptStream, readHeader, unlock, type EncryptOptions } from '../src/core/stream';

/** Deterministic randomness for reproducible vectors: SHA-256(seed ‖ counter). */
export function seededRandom(seed: string): RandomSource {
  let counter = 0;
  return (n) => {
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const block = createHash('sha256').update(`${seed}:${counter++}`).digest();
      const take = Math.min(32, n - off);
      out.set(block.subarray(0, take), off);
      off += take;
    }
    return out;
  };
}

/** Pseudo-random plaintext of a given length (fast, not crypto). */
export function pattern(len: number, seed = 1): Bytes {
  const out = new Uint8Array(len);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < len; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out[i] = x & 0xff;
  }
  return out;
}

export async function collect(src: AsyncIterable<Uint8Array>): Promise<Bytes> {
  const parts: Uint8Array[] = [];
  for await (const p of src) parts.push(p);
  return concat(...parts);
}

/** Feed bytes in uneven pieces to exercise re-chunking. */
export async function* pieces(data: Uint8Array, sizes = [1, 7, 4096, 65_537, 1 << 20]): AsyncGenerator<Uint8Array> {
  let off = 0;
  let i = 0;
  while (off < data.length) {
    const n = Math.min(sizes[i++ % sizes.length]!, data.length - off);
    yield data.slice(off, off + n);
    off += n;
  }
}

export const RAW_KEY = new Uint8Array(32).fill(0x42);
export const rawCreds = (key: Uint8Array = RAW_KEY): Credentials => ({ rawKey: key.slice() });
export const passCreds = (pw: string): Credentials => ({ passphrase: new TextEncoder().encode(pw.normalize('NFC')) });

/** Floors from FORMAT.md §3.2, so tests run fast but stay valid. */
export const FAST_KDF: Record<'argon2id' | 'scrypt' | 'pbkdf2', KdfParams> = {
  argon2id: { kdf: Kdf.Argon2id, p1: 19_456, p2: 2, p3: 1 },
  scrypt: { kdf: Kdf.Scrypt, p1: 14, p2: 8, p3: 1 },
  pbkdf2: { kdf: Kdf.Pbkdf2Sha256, p1: 600_000, p2: 0, p3: 0 },
};
export const NO_KDF: KdfParams = { kdf: Kdf.None, p1: 0, p2: 0, p3: 0 };

export interface EncOpts extends Partial<EncryptOptions> {
  kdf?: KdfParams;
  random?: RandomSource;
}

export async function encryptBytes(
  plaintext: Uint8Array,
  creds: Credentials,
  o: EncOpts = {},
  ctx?: KeyContext,
): Promise<Bytes> {
  const context = ctx ?? (await createKeyContext(creds, o.kdf ?? NO_KDF, o.random));
  const opts: EncryptOptions = {
    mode: o.mode ?? Mode.File,
    cipher: o.cipher ?? Cipher.Aes256Gcm,
    compression: o.compression ?? Compression.None,
    chunkLog2: o.chunkLog2 ?? 16,
    ...(o.path !== undefined ? { path: o.path } : {}),
  };
  return collect(encryptStream(context, opts, pieces(plaintext), o.random ? { random: o.random } : {}));
}

export interface DecResult {
  plaintext: Bytes;
  path: string | undefined;
}

export async function decryptBytes(vault: Uint8Array, creds: Credentials, keys?: KeyRing): Promise<DecResult> {
  const ring = keys ?? new KeyRing(creds);
  const opened = await readHeader(pieces(vault));
  const u = await unlock(opened, ring, { fileSize: vault.length });
  return { plaintext: await collect(u.plaintext), path: u.path };
}

/**
 * Decrypt and record what plaintext was released before the failure, so tests
 * can check that nothing from a failing chunk leaks out.
 */
export async function decryptExpectingError(
  vault: Uint8Array,
  creds: Credentials,
): Promise<{ error: VaultError; released: number }> {
  let released = 0;
  try {
    const opened = await readHeader(pieces(vault));
    const u = await unlock(opened, new KeyRing(creds), { fileSize: vault.length });
    for await (const p of u.plaintext) released += p.length;
  } catch (e) {
    if (e instanceof VaultError) return { error: e, released };
    throw e;
  }
  throw new Error('expected decryption to fail');
}

export async function expectCode(p: Promise<unknown>, code: ErrorCode): Promise<VaultError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof VaultError && e.code === code) return e;
    throw new Error(`expected ${code}, got ${e instanceof VaultError ? `${e.code}: ${e.message}` : String(e)}`);
  }
  throw new Error(`expected ${code}, but it succeeded`);
}
