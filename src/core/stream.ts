/**
 * Streaming chunked AEAD (FORMAT.md §5–6). Memory use is bounded by a few
 * chunks regardless of file size.
 */
import { type AeadKey, deriveAead, importHkdfKey, sha256 } from './aead';
import { type Bytes, be32, decodeUtf8, encodeUtf8, type RandomSource, systemRandom, zeroize } from './bytes';
import {
  CHUNK_LOG2_DEFAULT,
  CHUNK_LOG2_MAX,
  CHUNK_LOG2_MIN,
  Cipher,
  Compression,
  fixedHeaderLength,
  KEY_LENGTH,
  LABEL_KEK,
  LABEL_NAME,
  LABEL_PAYLOAD,
  MAX_CHUNKS,
  Mode,
  nonceLength,
  TAG_LENGTH,
  WRAP_AAD_END,
} from './constants';
import { chunkLabel, VaultError } from './errors';
import { type Header, parseHeader, parsePreamble, PREAMBLE_LENGTH, serializeHeader } from './header';
import { blocks, BufferedReader, type ByteSource, deflate, inflate, iterate } from './io';
import type { KeyContext, KeyRing } from './keys';
import { validatePath } from './paths';

export interface EncryptOptions {
  readonly mode: Mode;
  readonly cipher: Cipher;
  readonly compression?: Compression;
  readonly chunkLog2?: number;
  /** Required for Mode.NamedFile: the relative path stored encrypted. */
  readonly path?: string;
}

export interface StreamHooks {
  readonly signal?: AbortSignal | undefined;
  /** Called after each chunk with the number of input bytes consumed so far. */
  readonly onProgress?: ((bytesIn: number) => void) | undefined;
  readonly random?: RandomSource | undefined;
}

function checkAbort(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new VaultError('CANCELLED', 'The job was cancelled.');
}

export function chunkNonce(prefix: Bytes, index: number, last: boolean): Bytes {
  if (!Number.isInteger(index) || index < 0 || index >= MAX_CHUNKS) {
    throw new VaultError('TOO_LARGE', 'The file has more chunks than the format allows.');
  }
  const n = new Uint8Array(prefix.length + 5);
  n.set(prefix);
  n.set(be32(index), prefix.length);
  n[prefix.length + 4] = last ? 1 : 0;
  return n;
}

/** Count input bytes as they pass through. */
async function* counted(src: ByteSource, onCount: (n: number) => void): AsyncGenerator<Uint8Array> {
  let n = 0;
  for await (const piece of iterate(src)) {
    n += piece.length;
    onCount(n);
    yield piece;
  }
}

/**
 * Encrypt one plaintext stream into one .filehusk stream. The KDF has already
 * run (it lives in `ctx`); this only generates the per-file key.
 */
export async function* encryptStream(
  ctx: KeyContext,
  opts: EncryptOptions,
  source: ByteSource,
  hooks: StreamHooks = {},
): AsyncGenerator<Bytes, void, undefined> {
  const random = hooks.random ?? systemRandom;
  const { cipher, mode } = opts;
  const compression = opts.compression ?? Compression.None;
  const chunkLog2 = opts.chunkLog2 ?? CHUNK_LOG2_DEFAULT;
  if (cipher !== Cipher.Aes256Gcm && cipher !== Cipher.XChaCha20Poly1305) {
    throw new VaultError('INVALID_OPTIONS', 'Unknown cipher.');
  }
  if (!Number.isInteger(chunkLog2) || chunkLog2 < CHUNK_LOG2_MIN || chunkLog2 > CHUNK_LOG2_MAX) {
    throw new VaultError('INVALID_OPTIONS', 'Chunk size must be a power of two between 64 KiB and 4 MiB.');
  }
  let pathBytes: Bytes | undefined;
  if (mode === Mode.NamedFile) {
    if (opts.path === undefined) throw new VaultError('INVALID_OPTIONS', 'Named-file mode needs a path.');
    pathBytes = encodeUtf8(validatePath(opts.path));
  } else if (opts.path !== undefined) {
    throw new VaultError('INVALID_OPTIONS', 'A path is only stored in named-file mode.');
  }

  const nn = nonceLength(cipher);
  const fileKey = random(KEY_LENGTH);
  const draft: Header = {
    mode,
    cipher,
    compression,
    chunkLog2,
    keySources: ctx.keySources,
    kdf: ctx.kdf,
    salt: ctx.salt,
    wrapNonce: random(nn),
    wrappedKey: new Uint8Array(KEY_LENGTH + TAG_LENGTH),
    noncePrefix: random(nn - 5),
    encryptedName: pathBytes ? new Uint8Array(pathBytes.length + TAG_LENGTH) : undefined,
  };

  let payloadKey: AeadKey | undefined;
  let header: Header;
  try {
    const kek = await deriveAead(ctx.ikm, ctx.salt, LABEL_KEK, cipher);
    try {
      const wrapAad = serializeHeader(draft).subarray(0, WRAP_AAD_END);
      header = { ...draft, wrappedKey: await kek.seal(draft.wrapNonce, fileKey, wrapAad) };
    } finally {
      kek.destroy();
    }
    const fileBase = await importHkdfKey(fileKey); // wipes fileKey
    payloadKey = await deriveAead(fileBase, ctx.salt, LABEL_PAYLOAD, cipher);
    if (pathBytes) {
      const nameKey = await deriveAead(fileBase, ctx.salt, LABEL_NAME, cipher);
      try {
        const nameAad = serializeHeader(header).subarray(0, fixedHeaderLength(cipher));
        header = { ...header, encryptedName: await nameKey.seal(new Uint8Array(nn), pathBytes, nameAad) };
      } finally {
        nameKey.destroy();
      }
    }
  } catch (e) {
    zeroize(fileKey);
    payloadKey?.destroy();
    throw e;
  }

  try {
    const headerBytes = serializeHeader(header);
    const aad = await sha256(headerBytes);
    yield headerBytes;

    let bytesIn = 0;
    let plain: AsyncIterable<Uint8Array> = counted(source, (n) => (bytesIn = n));
    if (compression === Compression.DeflateRaw) plain = deflate(plain);

    let index = 0;
    for await (const block of blocks(plain, 2 ** chunkLog2)) {
      checkAbort(hooks.signal);
      const sealed = await payloadKey.seal(chunkNonce(header.noncePrefix, index, block.last), block.data, aad);
      zeroize(block.data);
      index++;
      hooks.onProgress?.(bytesIn);
      yield sealed;
    }
  } finally {
    payloadKey.destroy();
  }
}

/** A vault whose header has been read and validated but not yet decrypted. */
export interface OpenedVault {
  readonly header: Header;
  readonly headerBytes: Bytes;
  readonly reader: BufferedReader;
}

/** Read and validate the header. Does not touch any key material. */
export async function readHeader(source: ByteSource): Promise<OpenedVault> {
  const reader = new BufferedReader(source);
  const notVault = () => new VaultError('NOT_A_VAULT', 'This is not a Filehusk file (it is too short).');
  try {
    const pre = await reader.readExact(PREAMBLE_LENGTH, notVault);
    const H = parsePreamble(pre);
    const rest = await reader.readExact(H - PREAMBLE_LENGTH, () =>
      new VaultError('TRUNCATED', 'The file is truncated: its header is incomplete.'),
    );
    const headerBytes = new Uint8Array(H);
    headerBytes.set(pre);
    headerBytes.set(rest, PREAMBLE_LENGTH);
    return { header: parseHeader(headerBytes), headerBytes, reader };
  } catch (e) {
    await reader.close();
    throw e;
  }
}

/** Total sealed chunks for a vault of `fileSize` bytes, when the size is known. */
export function expectedChunks(header: Header, headerLength: number, fileSize: number): number {
  const payload = fileSize - headerLength;
  const sealed = 2 ** header.chunkLog2 + TAG_LENGTH;
  return payload <= 0 ? 0 : Math.ceil(payload / sealed);
}

export interface DecryptHooks extends StreamHooks {
  /** Size of the whole .filehusk file, if known; used for "chunk i of n" messages. */
  readonly fileSize?: number | undefined;
}

export interface UnlockedVault {
  readonly header: Header;
  /** Decrypted relative path (NamedFile mode only). */
  readonly path: string | undefined;
  /** Authenticated plaintext, decompressed. Throws on the first bad chunk. */
  readonly plaintext: AsyncGenerator<Bytes, void, undefined>;
}

/** Unwrap the file key and return the plaintext stream. Fails fast on a wrong key. */
export async function unlock(opened: OpenedVault, keys: KeyRing, hooks: DecryptHooks = {}): Promise<UnlockedVault> {
  const { header, headerBytes, reader } = opened;
  const cipher = header.cipher;
  let fileKey: Bytes | null = null;
  let payloadKey: AeadKey | undefined;
  let path: string | undefined;
  try {
    const ctx = await keys.contextFor(header);
    const kek = await deriveAead(ctx.ikm, header.salt, LABEL_KEK, cipher);
    try {
      fileKey = await kek.open(header.wrapNonce, header.wrappedKey, headerBytes.subarray(0, WRAP_AAD_END));
    } finally {
      kek.destroy();
    }
    if (!fileKey) {
      throw new VaultError(
        'WRONG_KEY_OR_HEADER_MODIFIED',
        'Wrong passphrase or key file. If you are sure it is right, the file may have been modified.',
      );
    }
    const fileBase = await importHkdfKey(fileKey);
    payloadKey = await deriveAead(fileBase, header.salt, LABEL_PAYLOAD, cipher);
    if (header.encryptedName) {
      const nameKey = await deriveAead(fileBase, header.salt, LABEL_NAME, cipher);
      let name: Bytes | null;
      try {
        name = await nameKey.open(
          new Uint8Array(nonceLength(cipher)),
          header.encryptedName,
          headerBytes.subarray(0, fixedHeaderLength(cipher)),
        );
      } finally {
        nameKey.destroy();
      }
      if (!name) {
        throw new VaultError(
          'WRONG_KEY_OR_HEADER_MODIFIED',
          'The file header was modified: the stored file name failed authentication.',
        );
      }
      try {
        path = validatePath(decodeUtf8(name));
      } catch (e) {
        if (e instanceof VaultError) throw e;
        throw new VaultError('UNSAFE_PATH', 'Refusing an unsafe path: the stored name is not valid UTF-8.');
      }
    }
  } catch (e) {
    zeroize(fileKey);
    payloadKey?.destroy();
    await reader.close();
    throw e;
  }

  const total =
    hooks.fileSize === undefined ? undefined : expectedChunks(header, headerBytes.length, hooks.fileSize);
  let chunks = openChunks(header, headerBytes, reader, payloadKey, hooks, total);
  if (header.compression === Compression.DeflateRaw) chunks = inflate(chunks) as AsyncGenerator<Bytes>;
  return { header, path, plaintext: chunks };
}

async function* openChunks(
  header: Header,
  headerBytes: Bytes,
  reader: BufferedReader,
  key: AeadKey,
  hooks: DecryptHooks,
  total: number | undefined,
): AsyncGenerator<Bytes, void, undefined> {
  const detail = (chunk: number) => (total === undefined ? { chunk } : { chunk, total });
  try {
    const aad = await sha256(headerBytes);
    const prefix = header.noncePrefix;
    let index = 0;
    for await (const block of blocks(reader.rest(), 2 ** header.chunkLog2 + TAG_LENGTH)) {
      checkAbort(hooks.signal);
      if (block.last && block.data.length < TAG_LENGTH) {
        throw new VaultError(
          'TRUNCATED',
          index === 0
            ? 'The file is truncated: it has a header but no encrypted data.'
            : `The file is truncated: it ends partway through ${chunkLabel(detail(index))}.`,
          detail(index),
        );
      }
      const pt = await key.open(chunkNonce(prefix, index, block.last), block.data, aad);
      if (!pt) throw await diagnose(key, prefix, index, block, aad, detail(index));
      if (block.last && pt.length === 0 && index > 0) {
        throw new VaultError('NON_CANONICAL', 'The file is malformed: it ends with an empty chunk.', detail(index));
      }
      index++;
      hooks.onProgress?.(reader.consumed);
      if (pt.length) yield pt;
    }
  } finally {
    key.destroy();
    await reader.close();
  }
}

/** Work out a more specific message for a chunk that failed. Discards any plaintext. */
async function diagnose(
  key: AeadKey,
  prefix: Bytes,
  index: number,
  block: { data: Bytes; last: boolean },
  aad: Bytes,
  d: { chunk: number; total?: number },
): Promise<VaultError> {
  const alt = await key.open(chunkNonce(prefix, index, !block.last), block.data, aad);
  if (alt) {
    zeroize(alt);
    return block.last
      ? new VaultError('TRUNCATED', `The file is truncated: it ends after ${chunkLabel(d)}, before the final chunk.`, d)
      : new VaultError('TRAILING_DATA', `The file has extra data appended after its final chunk (${chunkLabel(d)}).`, d);
  }
  return new VaultError(
    'CHUNK_AUTH_FAILED',
    `The file was modified, truncated or has data appended (${chunkLabel(d)} failed authentication).`,
    d,
  );
}
