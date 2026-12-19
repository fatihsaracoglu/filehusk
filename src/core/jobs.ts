/**
 * Jobs: many inputs in, a stream of events out. Events are grouped into
 * *units*. One unit is one output vault on encrypt, or one input vault on
 * decrypt. If a unit fails, the sink MUST discard everything it wrote for that
 * unit (FORMAT.md §8). Other units carry on.
 */
import { type Bytes, type RandomSource, systemRandom } from './bytes';
import { Cipher, Compression, FILE_EXTENSION, type KdfParams, MAX_FILES_PER_JOB, Mode } from './constants';
import { toVaultError, type VaultError, VaultError as VE } from './errors';
import type { HeaderSummary } from './header';
import { describeHeader } from './header';
import type { ByteSource } from './io';
import { createKeyContext, type Credentials, KeyRing, type KeyContext } from './keys';
import { validatePath } from './paths';
import { encryptStream, readHeader, unlock } from './stream';
import { tarReader, tarWriter, type TarEntryInput } from './tar';

export interface InputFile {
  /** Relative path with '/' separators (just the name for a loose file). */
  readonly path: string;
  readonly size: number;
  /** Milliseconds since the epoch (File.lastModified). */
  readonly lastModified: number;
  open(): ByteSource;
}

export type Layout =
  /** Each input file becomes one vault (also used for a single file). */
  | 'per-file'
  /** All inputs become one ARCHIVE vault. */
  | 'archive';

export interface EncryptJobOptions {
  readonly layout: Layout;
  readonly cipher: Cipher;
  readonly kdf: KdfParams;
  readonly compression: Compression;
  readonly chunkLog2: number;
  /**
   * per-file only: store each path encrypted and write the vaults flat, under
   * random names, so neither file nor folder names are visible. Above
   * SHARD_THRESHOLD files, vaults go into subfolders named after the first two
   * characters of their random name. Empty folders cannot be kept this way.
   */
  readonly encryptNames: boolean;
  /** archive only: keep mtimes in the tar. */
  readonly keepTimestamps: boolean;
  /** archive only: output name without extension. */
  readonly archiveName: string;
}

export type JobEvent =
  | { readonly t: 'phase'; readonly phase: 'deriving-key' | 'processing' }
  /** Something the user should know that is not an error. */
  | { readonly t: 'notice'; readonly notice: 'empty-dirs-not-kept'; readonly count: number }
  | { readonly t: 'unit-start'; readonly unit: number; readonly label: string; readonly bytes: number }
  | { readonly t: 'header'; readonly unit: number; readonly summary: HeaderSummary }
  | { readonly t: 'dir'; readonly unit: number; readonly path: string }
  | { readonly t: 'file-start'; readonly unit: number; readonly path: string; readonly mtime?: number | undefined }
  | { readonly t: 'data'; readonly unit: number; readonly bytes: Bytes }
  | { readonly t: 'file-end'; readonly unit: number }
  | { readonly t: 'unit-done'; readonly unit: number; readonly files: number; readonly bytesOut: number }
  | { readonly t: 'unit-failed'; readonly unit: number; readonly error: VaultError };

export interface JobHooks {
  readonly signal?: AbortSignal | undefined;
  /** Bytes of input processed across the whole job, and the job's total. */
  readonly onProgress?: ((done: number, total: number) => void) | undefined;
  readonly random?: RandomSource | undefined;
}

/** Above this many files, encrypted-name output is spread over subfolders. */
export const SHARD_THRESHOLD = 1000;

function checkAbort(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new VE('CANCELLED', 'The job was cancelled.');
}

function parentDirs(path: string): string[] {
  const segs = path.split('/');
  const out: string[] = [];
  for (let i = 1; i < segs.length; i++) out.push(segs.slice(0, i).join('/'));
  return out;
}

/** Base32 (RFC 4648, lowercase, no padding) of 16 random bytes: 26 chars. */
function randomName(random: RandomSource): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  const b = random(16);
  let bits = 0;
  let acc = 0;
  let s = '';
  for (const x of b) {
    acc = (acc << 8) | x;
    bits += 8;
    while (bits >= 5) {
      s += alphabet[(acc >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) s += alphabet[(acc << (5 - bits)) & 31];
  return s;
}

export async function* runEncrypt(
  files: readonly InputFile[],
  emptyDirs: readonly string[],
  opts: EncryptJobOptions,
  credentials: Credentials,
  hooks: JobHooks = {},
): AsyncGenerator<JobEvent, void, undefined> {
  const random = hooks.random ?? systemRandom;
  if (files.length + emptyDirs.length === 0) throw new VE('INVALID_OPTIONS', 'Nothing to encrypt.');
  if (files.length > MAX_FILES_PER_JOB) throw new VE('TOO_LARGE', 'Too many files for one job.');
  const paths = new Set<string>();
  for (const f of files) {
    const p = validatePath(f.path);
    if (paths.has(p)) throw new VE('INVALID_OPTIONS', 'Two selected items have the same path.');
    paths.add(p);
  }
  const dirs = new Set<string>();
  for (const d of emptyDirs) dirs.add(validatePath(d, true));
  for (const p of paths) for (const d of parentDirs(p)) dirs.add(d);
  for (const d of dirs) if (paths.has(d)) throw new VE('INVALID_OPTIONS', 'A file and a folder have the same path.');

  const total = files.reduce((n, f) => n + f.size, 0);
  let doneBefore = 0;
  const progress = (n: number) => hooks.onProgress?.(doneBefore + n, total);

  yield { t: 'phase', phase: 'deriving-key' };
  let ctx: KeyContext;
  try {
    ctx = await createKeyContext(credentials, opts.kdf, random);
  } finally {
    // The KDF has run; the context holds IKM as a non-extractable key.
    credentials.passphrase?.fill(0);
    credentials.keyFileDigest?.fill(0);
    credentials.rawKey?.fill(0);
  }
  yield { t: 'phase', phase: 'processing' };

  const base = { cipher: opts.cipher, compression: opts.compression, chunkLog2: opts.chunkLog2 };

  if (opts.layout === 'archive') {
    const name = `${opts.archiveName}${FILE_EXTENSION}`;
    validatePath(name);
    yield { t: 'unit-start', unit: 0, label: name, bytes: total };
    const sortedDirs = [...dirs].sort();
    const entries: TarEntryInput[] = [
      ...sortedDirs.map((path): TarEntryInput => ({ path, type: 'dir', size: 0, mtime: 0 })),
      ...files.map(
        (f): TarEntryInput => ({
          path: f.path,
          type: 'file',
          size: f.size,
          mtime: opts.keepTimestamps ? Math.floor(f.lastModified / 1000) : 0,
          open: () => f.open(),
        }),
      ),
    ];
    let bytesOut = 0;
    try {
      yield { t: 'file-start', unit: 0, path: name };
      const out = encryptStream(ctx, { ...base, mode: Mode.Archive }, tarWriter(entries), {
        signal: hooks.signal,
        random,
        // Tar adds headers and padding, so scale to the real input total.
        onProgress: (n) => hooks.onProgress?.(Math.min(n, total), total),
      });
      for await (const bytes of out) {
        bytesOut += bytes.length;
        yield { t: 'data', unit: 0, bytes };
      }
      yield { t: 'file-end', unit: 0 };
      yield { t: 'unit-done', unit: 0, files: 1, bytesOut };
    } catch (e) {
      const err = toVaultError(e);
      yield { t: 'unit-failed', unit: 0, error: err };
      if (err.code === 'CANCELLED') throw err;
    }
    return;
  }

  // per-file
  const named = opts.encryptNames;
  if (named) {
    // Folder names would leak, so no folders are written; only truly empty
    // ones are lost, because every file's full path is stored encrypted.
    const parents = new Set([...paths].flatMap(parentDirs));
    const lost = [...dirs].filter((d) => !parents.has(d)).length;
    if (lost > 0) yield { t: 'notice', notice: 'empty-dirs-not-kept', count: lost };
  } else {
    for (const d of [...dirs].sort()) yield { t: 'dir', unit: -1, path: d };
  }
  const shard = named && files.length > SHARD_THRESHOLD;
  const used = new Set<string>();
  for (let i = 0; i < files.length; i++) {
    checkAbort(hooks.signal);
    const f = files[i]!;
    let outPath: string;
    if (named) {
      let id: string;
      do id = randomName(random);
      while (used.has(id)); // 128-bit IDs never collide in practice; be exact anyway
      used.add(id);
      outPath = `${shard ? `${id.slice(0, 2)}/` : ''}${id}${FILE_EXTENSION}`;
    } else {
      outPath = `${f.path}${FILE_EXTENSION}`;
    }
    yield { t: 'unit-start', unit: i, label: f.path, bytes: f.size };
    let bytesOut = 0;
    try {
      yield { t: 'file-start', unit: i, path: outPath };
      const out = encryptStream(
        ctx,
        named ? { ...base, mode: Mode.NamedFile, path: f.path } : { ...base, mode: Mode.File },
        f.open(),
        { signal: hooks.signal, random, onProgress: progress },
      );
      for await (const bytes of out) {
        bytesOut += bytes.length;
        yield { t: 'data', unit: i, bytes };
      }
      yield { t: 'file-end', unit: i };
      yield { t: 'unit-done', unit: i, files: 1, bytesOut };
    } catch (e) {
      const err = toVaultError(e);
      yield { t: 'unit-failed', unit: i, error: err };
      if (err.code === 'CANCELLED') throw err;
    }
    doneBefore += f.size;
  }
}

export interface DecryptJobOptions {
  /** Verify only: authenticate everything, emit no file data. */
  readonly verify: boolean;
  /**
   * Extract ARCHIVE vaults into their files (default). When false, an archive
   * is delivered as a single `.tar` file instead, for outputs that cannot
   * create folders (plain downloads). The tar is still parsed and validated
   * as it streams, so a malformed archive still fails the unit.
   */
  readonly extractArchives?: boolean;
}

function stripExtension(path: string): string {
  return path.toLowerCase().endsWith(FILE_EXTENSION) && path.length > FILE_EXTENSION.length
    ? path.slice(0, -FILE_EXTENSION.length)
    : `${path}.decrypted`;
}

export async function* runDecrypt(
  vaults: readonly InputFile[],
  credentials: Credentials,
  opts: DecryptJobOptions,
  hooks: JobHooks = {},
): AsyncGenerator<JobEvent, void, undefined> {
  const keys = new KeyRing(credentials);
  const total = vaults.reduce((n, f) => n + f.size, 0);
  let doneBefore = 0;
  const claimed = new Set<string>();
  const claim = (p: string) => {
    if (claimed.has(p)) throw new VE('INVALID_OPTIONS', 'Two encrypted files decrypt to the same path.');
    claimed.add(p);
  };
  let derived = false;

  try {
    for (let i = 0; i < vaults.length; i++) {
      checkAbort(hooks.signal);
      const v = vaults[i]!;
      yield { t: 'unit-start', unit: i, label: v.path, bytes: v.size };
      let files = 0;
      let bytesOut = 0;
      try {
        const opened = await readHeader(v.open());
        yield { t: 'header', unit: i, summary: describeHeader(opened.header) };
        if (!derived) {
          yield { t: 'phase', phase: 'deriving-key' };
        }
        const unlocked = await unlock(opened, keys, {
          signal: hooks.signal,
          fileSize: v.size,
          onProgress: (n) => hooks.onProgress?.(doneBefore + n, total),
        });
        if (!derived) {
          derived = true;
          yield { t: 'phase', phase: 'processing' };
        }

        if (unlocked.header.mode === Mode.Archive && opts.extractArchives === false && !opts.verify) {
          const outPath = `${stripExtension(v.path)}.tar`;
          claim(outPath);
          yield { t: 'file-start', unit: i, path: outPath };
          // The reader gets copies; the originals go out (and may be transferred).
          const pending: Bytes[] = [];
          async function* tapped(): AsyncGenerator<Bytes> {
            for await (const b of unlocked.plaintext) {
              pending.push(b);
              yield b.slice();
            }
          }
          for await (const ev of tarReader(tapped())) {
            if (ev.kind === 'entry' && ev.type === 'file') files++;
            while (pending.length) {
              const bytes = pending.shift()!;
              bytesOut += bytes.length;
              yield { t: 'data', unit: i, bytes };
            }
          }
          while (pending.length) {
            const bytes = pending.shift()!;
            bytesOut += bytes.length;
            yield { t: 'data', unit: i, bytes };
          }
          yield { t: 'file-end', unit: i };
        } else if (unlocked.header.mode === Mode.Archive) {
          let current: 'file' | 'dir' | null = null;
          for await (const ev of tarReader(unlocked.plaintext)) {
            if (ev.kind === 'entry') {
              current = ev.type;
              if (ev.type === 'file') files++;
              if (opts.verify) continue;
              claim(ev.path);
              yield ev.type === 'dir'
                ? { t: 'dir', unit: i, path: ev.path }
                : { t: 'file-start', unit: i, path: ev.path, mtime: ev.mtime * 1000 };
            } else if (ev.kind === 'data') {
              bytesOut += ev.bytes.length;
              if (opts.verify) ev.bytes.fill(0);
              else yield { t: 'data', unit: i, bytes: ev.bytes };
            } else {
              if (current === 'file' && !opts.verify) yield { t: 'file-end', unit: i };
              current = null;
            }
          }
        } else {
          const outPath = unlocked.path ?? stripExtension(v.path);
          files = 1;
          if (!opts.verify) {
            claim(outPath);
            yield { t: 'file-start', unit: i, path: outPath };
          }
          for await (const bytes of unlocked.plaintext) {
            bytesOut += bytes.length;
            if (!opts.verify) yield { t: 'data', unit: i, bytes };
            else bytes.fill(0);
          }
          if (!opts.verify) yield { t: 'file-end', unit: i };
        }
        yield { t: 'unit-done', unit: i, files, bytesOut };
      } catch (e) {
        const err = toVaultError(e);
        yield { t: 'unit-failed', unit: i, error: err };
        if (err.code === 'CANCELLED') throw err;
      }
      doneBefore += v.size;
    }
  } finally {
    keys.destroy();
  }
}
