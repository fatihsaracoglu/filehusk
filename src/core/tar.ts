/**
 * Minimal streaming pax tar writer and reader for the subset in FORMAT.md §7:
 * regular files and directories only, with pax `path`, `size` and `mtime`.
 */
import { type Bytes, decodeUtf8, encodeUtf8 } from './bytes';
import { VaultError } from './errors';
import { BufferedReader, iterate, type ByteSource } from './io';
import { validatePath } from './paths';

const BLOCK = 512;
const MAX_OCTAL_11 = 8 ** 11; // 8 GiB, the ustar size/mtime limit
const MAX_PAX_HEADER = 64 * 1024;
const DATA_PIECE = 1 << 20;

export interface TarEntryInput {
  readonly path: string;
  readonly type: 'file' | 'dir';
  /** Bytes; must match what `open` yields. 0 for directories. */
  readonly size: number;
  /** Seconds since the epoch; 0 when timestamps are not kept. */
  readonly mtime: number;
  readonly open?: () => ByteSource;
}

function bad(msg: string): never {
  throw new VaultError('ARCHIVE_INVALID', `The archive inside the file is invalid: ${msg}.`);
}

const ascii = (s: string) => /^[\x20-\x7e]*$/.test(s);

function writeString(block: Uint8Array, off: number, len: number, s: string): void {
  const b = encodeUtf8(s);
  block.set(b.subarray(0, len), off);
}

function writeOctal(block: Uint8Array, off: number, len: number, n: number): void {
  // len-1 octal digits, NUL-terminated.
  writeString(block, off, len, n.toString(8).padStart(len - 1, '0'));
}

function checksum(block: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : block[i]!;
  return sum;
}

function ustarHeader(name: string, prefix: string, typeflag: string, size: number, mtime: number, mode: number): Bytes {
  const h = new Uint8Array(BLOCK);
  writeString(h, 0, 100, name);
  writeOctal(h, 100, 8, mode);
  writeOctal(h, 108, 8, 0);
  writeOctal(h, 116, 8, 0);
  writeOctal(h, 124, 12, size);
  writeOctal(h, 136, 12, mtime);
  writeString(h, 156, 1, typeflag);
  writeString(h, 257, 6, 'ustar\0');
  writeString(h, 263, 2, '00');
  writeString(h, 345, 155, prefix);
  writeString(h, 148, 8, checksum(h).toString(8).padStart(6, '0') + '\0 ');
  return h;
}

function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`;
  const bodyLen = encodeUtf8(body).length;
  // The length prefix counts its own digits.
  let len = bodyLen + 1;
  while (String(len).length + bodyLen !== len) len = String(len).length + bodyLen;
  return `${len}${body}`;
}

/** Split into ustar prefix/name if possible (ASCII, name ≤ 100, prefix ≤ 155). */
function splitUstar(path: string): [string, string] | null {
  if (!ascii(path)) return null;
  if (path.length <= 100) return ['', path];
  for (let i = path.lastIndexOf('/'); i > 0; i = path.lastIndexOf('/', i - 1)) {
    const prefix = path.slice(0, i);
    const name = path.slice(i + 1);
    if (prefix.length <= 155 && name.length <= 100 && name.length > 0) return [prefix, name];
    if (prefix.length <= 155) break;
  }
  return null;
}

function padding(n: number): number {
  return (BLOCK - (n % BLOCK)) % BLOCK;
}

/** Stream a tar archive from entries. Verifies each file yields exactly `size` bytes. */
export async function* tarWriter(entries: Iterable<TarEntryInput> | AsyncIterable<TarEntryInput>): AsyncGenerator<Bytes> {
  const seen = new Set<string>();
  for await (const e of entries) {
    const clean = validatePath(e.path);
    if (seen.has(clean)) throw new VaultError('INVALID_OPTIONS', 'Two selected items have the same path.');
    seen.add(clean);
    const size = e.type === 'dir' ? 0 : e.size;
    if (!Number.isSafeInteger(size) || size < 0) throw new VaultError('INVALID_OPTIONS', 'Bad file size.');
    const mtime = Math.max(0, Math.floor(e.mtime));
    const fullPath = e.type === 'dir' ? `${clean}/` : clean;

    const records: string[] = [];
    let split = splitUstar(fullPath);
    if (!split) {
      records.push(paxRecord('path', fullPath));
      split = ['', ascii(fullPath) ? fullPath.slice(-100) : 'non-ascii-name'];
    }
    if (size >= MAX_OCTAL_11) records.push(paxRecord('size', String(size)));
    if (mtime >= MAX_OCTAL_11) records.push(paxRecord('mtime', String(mtime)));
    if (records.length) {
      const body = encodeUtf8(records.join(''));
      yield ustarHeader('PaxHeader', '', 'x', body.length, 0, 0o644);
      const padded = new Uint8Array(body.length + padding(body.length));
      padded.set(body);
      yield padded;
    }
    const [prefix, name] = split;
    yield ustarHeader(
      name,
      prefix,
      e.type === 'dir' ? '5' : '0',
      size < MAX_OCTAL_11 ? size : 0,
      mtime < MAX_OCTAL_11 ? mtime : 0,
      e.type === 'dir' ? 0o755 : 0o644,
    );
    if (e.type === 'file') {
      let written = 0;
      if (size > 0) {
        if (!e.open) throw new VaultError('INTERNAL', 'File entry without data.');
        for await (const piece of iterate(e.open())) {
          written += piece.length;
          if (written > size) break;
          yield piece as Bytes;
        }
      }
      if (written !== size) {
        throw new VaultError('INVALID_OPTIONS', 'A file changed size while it was being read. Try again.');
      }
      const pad = padding(size);
      if (pad) yield new Uint8Array(pad);
    }
  }
  yield new Uint8Array(BLOCK * 2);
}

export type TarEvent =
  | { readonly kind: 'entry'; readonly path: string; readonly type: 'file' | 'dir'; readonly size: number; readonly mtime: number }
  | { readonly kind: 'data'; readonly bytes: Bytes }
  | { readonly kind: 'end-entry' };

function readString(block: Uint8Array, off: number, len: number): string {
  const f = block.subarray(off, off + len);
  const nul = f.indexOf(0);
  return utf8OrBad(nul === -1 ? f : f.subarray(0, nul));
}

function utf8OrBad(b: Uint8Array): string {
  try {
    return decodeUtf8(b);
  } catch {
    bad('text field is not valid UTF-8');
  }
}

function readOctal(block: Uint8Array, off: number, len: number, what: string): number {
  if ((block[off]! & 0x80) !== 0) bad(`base-256 ${what} is not supported`);
  const s = readString(block, off, len).trim();
  if (s === '') return 0;
  if (!/^[0-7]+$/.test(s)) bad(`bad ${what} field`);
  const n = parseInt(s, 8);
  if (!Number.isSafeInteger(n)) bad(`${what} out of range`);
  return n;
}

function isZero(b: Uint8Array): boolean {
  for (const x of b) if (x !== 0) return false;
  return true;
}

function parsePax(body: Uint8Array): Map<string, string> {
  const out = new Map<string, string>();
  let off = 0;
  while (off < body.length) {
    const sp = body.indexOf(0x20, off);
    if (sp === -1) bad('malformed pax record');
    const lenStr = utf8OrBad(body.subarray(off, sp));
    if (!/^[1-9][0-9]*$/.test(lenStr)) bad('malformed pax record length');
    const len = Number(lenStr);
    const end = off + len;
    if (end > body.length || body[end - 1] !== 0x0a) bad('malformed pax record');
    const rec = utf8OrBad(body.subarray(sp + 1, end - 1));
    const eq = rec.indexOf('=');
    if (eq <= 0) bad('malformed pax record');
    out.set(rec.slice(0, eq), rec.slice(eq + 1));
    off = end;
  }
  return out;
}

/** Stream tar events. Rejects anything outside the FORMAT.md §7 subset. */
export async function* tarReader(src: ByteSource): AsyncGenerator<TarEvent> {
  const r = new BufferedReader(src);
  const short = () => new VaultError('ARCHIVE_INVALID', 'The archive inside the file is invalid: it ends early.');
  const seen = new Set<string>();
  let pax: Map<string, string> | null = null;
  try {
    for (;;) {
      const h = await r.readExact(BLOCK, short);
      if (isZero(h)) {
        if (pax) bad('pax header without an entry');
        if (!isZero(await r.readExact(BLOCK, short))) bad('lone zero block');
        for await (const tail of r.rest()) if (!isZero(tail)) bad('data after the end of the archive');
        return;
      }
      if (readString(h, 257, 6) !== 'ustar' || h[262] !== 0 || readString(h, 263, 2) !== '00') bad('not a ustar header');
      if (readOctal(h, 148, 8, 'checksum') !== checksum(h)) bad('header checksum mismatch');
      const typeflag = String.fromCharCode(h[156]!);
      let size = readOctal(h, 124, 12, 'size');

      if (typeflag === 'x') {
        if (pax) bad('two pax headers in a row');
        if (size > MAX_PAX_HEADER) bad('pax header too large');
        const body = await r.readExact(size + padding(size), short);
        pax = parsePax(body.subarray(0, size));
        continue;
      }
      if (typeflag !== '0' && typeflag !== '\0' && typeflag !== '5') bad(`unsupported entry type "${typeflag}"`);
      const type = typeflag === '5' ? 'dir' : 'file';

      let mtime = readOctal(h, 136, 12, 'mtime');
      const prefix = readString(h, 345, 155);
      let path = prefix ? `${prefix}/${readString(h, 0, 100)}` : readString(h, 0, 100);
      if (pax) {
        const p = pax.get('path');
        if (p !== undefined) path = p;
        const s = pax.get('size');
        if (s !== undefined) {
          if (!/^[0-9]+$/.test(s) || !Number.isSafeInteger(Number(s))) bad('bad pax size');
          size = Number(s);
        }
        const m = pax.get('mtime');
        if (m !== undefined) {
          if (!/^-?[0-9]+(\.[0-9]+)?$/.test(m)) bad('bad pax mtime');
          mtime = Math.max(0, Math.floor(Number(m)));
        }
        pax = null;
      }
      if (type === 'dir' && size !== 0) bad('directory with data');
      const clean = validatePath(path, type === 'dir');
      if (seen.has(clean)) bad('duplicate path');
      seen.add(clean);

      yield { kind: 'entry', path: clean, type, size, mtime };
      let left = size;
      while (left > 0) {
        const piece = await r.readSome(Math.min(left, DATA_PIECE));
        if (piece.length === 0) throw short();
        left -= piece.length;
        yield { kind: 'data', bytes: piece };
      }
      const pad = padding(size);
      if (pad) await r.readExact(pad, short);
      yield { kind: 'end-entry' };
    }
  } finally {
    await r.close();
  }
}
