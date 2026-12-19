import { type Bytes, equalBytes } from './bytes';
import {
  ARGON2_LIMITS,
  CHUNK_LOG2_MAX,
  CHUNK_LOG2_MIN,
  Cipher,
  Compression,
  ExtType,
  FORMAT_VERSION,
  fixedHeaderLength,
  Kdf,
  type KdfParams,
  KeySource,
  MAGIC,
  MAX_HEADER_LENGTH,
  MAX_PATH_BYTES,
  Mode,
  nonceLength,
  PBKDF2_LIMITS,
  SALT_LENGTH,
  SCRYPT_LIMITS,
  TAG_LENGTH,
  VALID_KEY_SOURCES,
} from './constants';
import { VaultError } from './errors';

export interface Header {
  readonly mode: Mode;
  readonly cipher: Cipher;
  readonly compression: Compression;
  readonly chunkLog2: number;
  readonly keySources: number;
  readonly kdf: KdfParams;
  readonly salt: Bytes;
  readonly wrapNonce: Bytes;
  readonly wrappedKey: Bytes;
  readonly noncePrefix: Bytes;
  readonly encryptedName?: Bytes | undefined;
}

export const PREAMBLE_LENGTH = 14;
const WRAPPED_KEY_LENGTH = 32 + TAG_LENGTH;
const EXT_RECORD_OVERHEAD = 6;
const NAME_EXT_MIN = 1 + TAG_LENGTH;
const NAME_EXT_MAX = MAX_PATH_BYTES + TAG_LENGTH;

const isOneOf = <T extends number>(v: number, values: Record<string, T>): v is T =>
  (Object.values(values) as number[]).includes(v);

function bad(msg: string): never {
  throw new VaultError('INVALID_HEADER', `Invalid file header: ${msg}.`);
}

function unknown(what: string, id: number): never {
  throw new VaultError(
    'UNKNOWN_ALGORITHM',
    `This file uses an unknown ${what} (ID ${id}). It may come from a newer version of the app.`,
  );
}

function outOfRange(msg: string): never {
  throw new VaultError('PARAMS_OUT_OF_RANGE', `Key-derivation parameters are outside the safe range: ${msg}.`);
}

/** Throws PARAMS_OUT_OF_RANGE unless the parameters are inside the FORMAT.md §3.2 bounds. */
export function validateKdfParams(k: KdfParams): void {
  const ints = [k.p1, k.p2, k.p3];
  if (!ints.every((x) => Number.isInteger(x) && x >= 0 && x <= 0xffff_ffff)) outOfRange('not 32-bit integers');
  switch (k.kdf) {
    case Kdf.None:
      if (k.p1 || k.p2 || k.p3) outOfRange('parameters must be zero when no KDF is used');
      return;
    case Kdf.Argon2id: {
      const L = ARGON2_LIMITS;
      if (k.p1 < L.mMin || k.p1 > L.mMax) outOfRange(`Argon2id memory ${k.p1} KiB (allowed ${L.mMin}–${L.mMax})`);
      if (k.p2 < L.tMin || k.p2 > L.tMax) outOfRange(`Argon2id iterations ${k.p2} (allowed ${L.tMin}–${L.tMax})`);
      if (k.p3 < L.pMin || k.p3 > L.pMax) outOfRange(`Argon2id lanes ${k.p3} (allowed ${L.pMin}–${L.pMax})`);
      return;
    }
    case Kdf.Scrypt: {
      const L = SCRYPT_LIMITS;
      if (k.p1 < L.logNMin || k.p1 > L.logNMax) outOfRange(`scrypt log2(N) ${k.p1}`);
      if (k.p2 < L.rMin || k.p2 > L.rMax) outOfRange(`scrypt r ${k.p2}`);
      if (k.p3 < L.pMin || k.p3 > L.pMax) outOfRange(`scrypt p ${k.p3}`);
      const mem = 128 * k.p2 * 2 ** k.p1;
      if (mem < L.memMin || mem > L.memMax) outOfRange(`scrypt memory ${mem} bytes (allowed 16 MiB–1 GiB)`);
      return;
    }
    case Kdf.Pbkdf2Sha256:
      if (k.p1 < PBKDF2_LIMITS.cMin || k.p1 > PBKDF2_LIMITS.cMax) outOfRange(`PBKDF2 iterations ${k.p1}`);
      if (k.p2 || k.p3) outOfRange('PBKDF2 p2 and p3 must be zero');
      return;
    default:
      unknown('key-derivation function', k.kdf);
  }
}

export function validateKeySources(keySources: number, kdf: Kdf): void {
  if (!VALID_KEY_SOURCES.includes(keySources)) bad(`key source flags 0x${keySources.toString(16)}`);
  const hasPass = (keySources & KeySource.Passphrase) !== 0;
  if (hasPass !== (kdf !== Kdf.None)) bad('KDF must be set exactly when a passphrase is used');
}

export function headerLength(h: Header): number {
  let len = fixedHeaderLength(h.cipher);
  if (h.encryptedName) len += EXT_RECORD_OVERHEAD + h.encryptedName.length;
  return len;
}

export function serializeHeader(h: Header): Bytes {
  const nn = nonceLength(h.cipher);
  const F = fixedHeaderLength(h.cipher);
  const H = headerLength(h);
  if (H > MAX_HEADER_LENGTH) bad('header too long');
  if (h.salt.length !== SALT_LENGTH) bad('salt length');
  if (h.wrapNonce.length !== nn) bad('wrap nonce length');
  if (h.wrappedKey.length !== WRAPPED_KEY_LENGTH) bad('wrapped key length');
  if (h.noncePrefix.length !== nn - 5) bad('nonce prefix length');
  if ((h.mode === Mode.NamedFile) !== (h.encryptedName !== undefined)) bad('encrypted name / mode mismatch');

  const out = new Uint8Array(H);
  const dv = new DataView(out.buffer);
  out.set(MAGIC, 0);
  dv.setUint16(8, FORMAT_VERSION);
  dv.setUint32(10, H);
  out[14] = h.mode;
  out[15] = h.cipher;
  out[16] = h.compression;
  out[17] = h.chunkLog2;
  out[18] = h.keySources;
  out[19] = h.kdf.kdf;
  dv.setUint32(20, h.kdf.p1);
  dv.setUint32(24, h.kdf.p2);
  dv.setUint32(28, h.kdf.p3);
  out.set(h.salt, 32);
  out.set(h.wrapNonce, 48);
  out.set(h.wrappedKey, 48 + nn);
  out.set(h.noncePrefix, 96 + nn);
  if (h.encryptedName) {
    dv.setUint16(F, ExtType.EncryptedName);
    dv.setUint32(F + 2, h.encryptedName.length);
    out.set(h.encryptedName, F + 6);
  }
  return out;
}

/** True if `b` starts with the magic bytes. Used for auto-detection. */
export function hasMagic(b: Uint8Array): boolean {
  return b.length >= MAGIC.length && equalBytes(b.subarray(0, MAGIC.length), MAGIC);
}

/** Validate the first 14 bytes and return the total header length H. */
export function parsePreamble(b: Uint8Array): number {
  if (b.length < PREAMBLE_LENGTH || !hasMagic(b)) {
    throw new VaultError('NOT_A_VAULT', 'This is not a Filehusk file (the file signature does not match).');
  }
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const version = dv.getUint16(8);
  if (version !== FORMAT_VERSION) {
    throw new VaultError(
      'UNSUPPORTED_VERSION',
      `This file uses format version ${version}; this app reads version ${FORMAT_VERSION}.`,
    );
  }
  const H = dv.getUint32(10);
  if (H < fixedHeaderLength(Cipher.Aes256Gcm) || H > MAX_HEADER_LENGTH) bad(`header length ${H}`);
  return H;
}

/** Parse and fully validate a header. `b` must hold exactly H bytes. */
export function parseHeader(b: Bytes): Header {
  const H = parsePreamble(b);
  if (b.length !== H) bad('header is incomplete');
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);

  const mode = b[14]!;
  const cipher = b[15]!;
  const compression = b[16]!;
  const chunkLog2 = b[17]!;
  const keySources = b[18]!;
  const kdfId = b[19]!;
  if (!isOneOf(mode, Mode)) unknown('mode', mode);
  if (!isOneOf(cipher, Cipher)) unknown('cipher', cipher);
  if (!isOneOf(compression, Compression)) unknown('compression method', compression);
  if (chunkLog2 < CHUNK_LOG2_MIN || chunkLog2 > CHUNK_LOG2_MAX) bad(`chunk size 2^${chunkLog2}`);
  if (!isOneOf(kdfId, Kdf)) unknown('key-derivation function', kdfId);
  validateKeySources(keySources, kdfId);
  const kdf: KdfParams = { kdf: kdfId, p1: dv.getUint32(20), p2: dv.getUint32(24), p3: dv.getUint32(28) };
  validateKdfParams(kdf);

  const nn = nonceLength(cipher);
  const F = fixedHeaderLength(cipher);
  if (H < F) bad('header shorter than its fixed part');
  const copy = (off: number, len: number): Bytes => b.slice(off, off + len);

  let encryptedName: Bytes | undefined;
  let off = F;
  while (off < H) {
    if (H - off < EXT_RECORD_OVERHEAD) bad('truncated extension record');
    const type = dv.getUint16(off);
    const len = dv.getUint32(off + 2);
    off += EXT_RECORD_OVERHEAD;
    if (len > H - off) bad('extension runs past the header');
    if (type !== ExtType.EncryptedName) unknown('header extension', type);
    if (encryptedName) bad('duplicate encrypted-name extension');
    if (len < NAME_EXT_MIN || len > NAME_EXT_MAX) bad('encrypted name length');
    encryptedName = copy(off, len);
    off += len;
  }
  if ((mode === Mode.NamedFile) !== (encryptedName !== undefined)) bad('encrypted name does not match the mode');

  return {
    mode,
    cipher,
    compression,
    chunkLog2,
    keySources,
    kdf,
    salt: copy(32, SALT_LENGTH),
    wrapNonce: copy(48, nn),
    wrappedKey: copy(48 + nn, WRAPPED_KEY_LENGTH),
    noncePrefix: copy(96 + nn, nn - 5),
    encryptedName,
  };
}

/** Plain-language summary of a header for read-only display in the UI. */
export interface HeaderSummary {
  readonly mode: 'file' | 'archive' | 'named-file';
  readonly cipher: 'AES-256-GCM' | 'XChaCha20-Poly1305';
  readonly kdf: string;
  readonly needsPassphrase: boolean;
  readonly needsKeyFile: boolean;
  readonly needsRawKey: boolean;
  readonly chunkSize: number;
  readonly compressed: boolean;
}

export function describeHeader(h: Header): HeaderSummary {
  const k = h.kdf;
  const kdf =
    k.kdf === Kdf.Argon2id
      ? `Argon2id · ${Math.round(k.p1 / 1024)} MiB · t=${k.p2} · p=${k.p3}`
      : k.kdf === Kdf.Scrypt
        ? `scrypt · N=2^${k.p1} · r=${k.p2} · p=${k.p3}`
        : k.kdf === Kdf.Pbkdf2Sha256
          ? `PBKDF2-SHA-256 · ${k.p1.toLocaleString('en')} iterations`
          : 'none';
  return {
    mode: h.mode === Mode.File ? 'file' : h.mode === Mode.Archive ? 'archive' : 'named-file',
    cipher: h.cipher === Cipher.Aes256Gcm ? 'AES-256-GCM' : 'XChaCha20-Poly1305',
    kdf,
    needsPassphrase: (h.keySources & KeySource.Passphrase) !== 0,
    needsKeyFile: (h.keySources & KeySource.KeyFile) !== 0,
    needsRawKey: (h.keySources & KeySource.RawKey) !== 0,
    chunkSize: 2 ** h.chunkLog2,
    compressed: h.compression !== Compression.None,
  };
}
