/** Format constants. Every value here is normative: see FORMAT.md. */

/** "\x89CFR\r\n\x1a\n" — frozen; predates the product name. */
export const MAGIC = new Uint8Array([0x89, 0x43, 0x46, 0x52, 0x0d, 0x0a, 0x1a, 0x0a]);
export const FORMAT_VERSION = 1;
export const FILE_EXTENSION = '.filehusk';

export const MAX_HEADER_LENGTH = 65_536;
export const TAG_LENGTH = 16;
export const KEY_LENGTH = 32;
export const SALT_LENGTH = 16;
/** Offset of wrap_nonce; header[0..48) is the key-wrap AAD. */
export const WRAP_AAD_END = 48;

export const Mode = { File: 1, Archive: 2, NamedFile: 3 } as const;
export type Mode = (typeof Mode)[keyof typeof Mode];

export const Cipher = { Aes256Gcm: 1, XChaCha20Poly1305: 2 } as const;
export type Cipher = (typeof Cipher)[keyof typeof Cipher];

export const Kdf = { None: 0, Argon2id: 1, Scrypt: 2, Pbkdf2Sha256: 3 } as const;
export type Kdf = (typeof Kdf)[keyof typeof Kdf];

export const Compression = { None: 0, DeflateRaw: 1 } as const;
export type Compression = (typeof Compression)[keyof typeof Compression];

export const KeySource = { Passphrase: 0x01, KeyFile: 0x02, RawKey: 0x04 } as const;
/** The only valid key_sources values. */
export const VALID_KEY_SOURCES: readonly number[] = [0x01, 0x02, 0x03, 0x04];

export const ExtType = { EncryptedName: 1 } as const;

export const CHUNK_LOG2_MIN = 16;
export const CHUNK_LOG2_MAX = 22;
export const CHUNK_LOG2_DEFAULT = 20;

export const MAX_PATH_BYTES = 4096;
export const MAX_FILES_PER_JOB = 2 ** 24;
export const MAX_CHUNKS = 2 ** 32;

export function nonceLength(cipher: Cipher): number {
  return cipher === Cipher.Aes256Gcm ? 12 : 24;
}

/** Fixed header size F = 91 + 2·Nn. */
export function fixedHeaderLength(cipher: Cipher): number {
  return 91 + 2 * nonceLength(cipher);
}

export interface KdfParams {
  readonly kdf: Kdf;
  readonly p1: number;
  readonly p2: number;
  readonly p3: number;
}

export const KDF_DEFAULTS: Readonly<Record<Exclude<Kdf, 0>, KdfParams>> = {
  [Kdf.Argon2id]: { kdf: Kdf.Argon2id, p1: 65_536, p2: 3, p3: 1 },
  [Kdf.Scrypt]: { kdf: Kdf.Scrypt, p1: 17, p2: 8, p3: 1 },
  [Kdf.Pbkdf2Sha256]: { kdf: Kdf.Pbkdf2Sha256, p1: 600_000, p2: 0, p3: 0 },
};

export const ARGON2_LIMITS = { mMin: 19_456, mMax: 1_048_576, tMin: 2, tMax: 32, pMin: 1, pMax: 16 } as const;
export const SCRYPT_LIMITS = {
  logNMin: 1,
  logNMax: 22,
  rMin: 1,
  rMax: 32,
  pMin: 1,
  pMax: 16,
  memMin: 16 * 2 ** 20,
  memMax: 2 ** 30,
} as const;
export const PBKDF2_LIMITS = { cMin: 600_000, cMax: 20_000_000 } as const;

const enc = new TextEncoder();
// Frozen protocol constants (FORMAT.md §5.2). They predate the name "Filehusk"
// and must never be renamed: changing them breaks every existing file.
export const LABEL_KEK = enc.encode('coffer/v1/kek');
export const LABEL_PAYLOAD = enc.encode('coffer/v1/payload');
export const LABEL_NAME = enc.encode('coffer/v1/name');
