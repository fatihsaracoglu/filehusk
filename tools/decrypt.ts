#!/usr/bin/env node
/**
 * Reference decryptor for the Filehusk format, version 1.
 *
 * Written from FORMAT.md alone. It deliberately shares no code with the app
 * (nothing under src/ is imported) and uses Node's own OpenSSL for AES-GCM,
 * HKDF, SHA-256, Argon2id, scrypt and PBKDF2. XChaCha20-Poly1305 comes from
 * @noble/ciphers because Node has no XChaCha. Archive payloads are written
 * out as a .tar file; extract them with any tar.
 *
 * Usage:
 *   node tools/decrypt.ts <in.filehusk> <out> [--key-file <path>] [--raw-key <base64url|hex>]
 *   The passphrase, if needed, is read from the FILEHUSK_PASSPHRASE environment
 *   variable or, failing that, from the first line of stdin.
 *
 * Output is written to <out>.partial and renamed only after every chunk has
 * been authenticated (FORMAT.md §8).
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import * as nc from 'node:crypto';
import * as fs from 'node:fs';
import { pipeline } from 'node:stream/promises';
import * as zlib from 'node:zlib';

export class FormatError extends Error {
  readonly kind: string;
  constructor(kind: string, msg: string) {
    super(msg);
    this.kind = kind;
  }
}

export interface Secrets {
  passphrase?: string;
  keyFile?: string;
  rawKey?: Uint8Array;
}

export interface Result {
  mode: 'FILE' | 'ARCHIVE' | 'NAMED_FILE';
  storedPath?: string;
  bytes: number;
}

// §4 constants
const MAGIC = Buffer.from([0x89, 0x43, 0x46, 0x52, 0x0d, 0x0a, 0x1a, 0x0a]);
const NONCE_LEN: Record<number, number> = { 1: 12, 2: 24 };

const fail = (kind: string, msg: string): never => {
  throw new FormatError(kind, msg);
};

function readAt(fd: number, pos: number, len: number): Buffer {
  const b = Buffer.alloc(len);
  let got = 0;
  while (got < len) {
    const n = fs.readSync(fd, b, got, len - got, pos + got);
    if (n === 0) break;
    got += n;
  }
  return b.subarray(0, got);
}

// §3.1 AEAD
function aeadOpen(cipher: number, key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array, aad: Uint8Array): Buffer | null {
  if (sealed.length < 16) return null;
  if (cipher === 1) {
    try {
      const d = nc.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
      d.setAAD(aad);
      d.setAuthTag(sealed.subarray(sealed.length - 16));
      return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
    } catch {
      return null;
    }
  }
  try {
    return Buffer.from(xchacha20poly1305(key, nonce, aad).decrypt(sealed));
  } catch {
    return null;
  }
}

// §2 HKDF-SHA-256 with L = 32
const hkdf = (ikm: Uint8Array, salt: Uint8Array, label: string, cipher: number): Buffer =>
  Buffer.from(nc.hkdfSync('sha256', ikm, salt, Buffer.concat([Buffer.from(label, 'ascii'), Buffer.from([cipher])]), 32));

// §3.2
function kdf(id: number, p1: number, p2: number, p3: number, pass: Buffer, salt: Buffer): Buffer {
  if (id === 1) {
    if (!(p1 >= 19456 && p1 <= 1048576 && p2 >= 2 && p2 <= 32 && p3 >= 1 && p3 <= 16)) fail('PARAMS', 'Argon2id params out of range');
    return nc.argon2Sync('argon2id', { message: pass, nonce: salt, memory: p1, passes: p2, parallelism: p3, tagLength: 32 });
  }
  if (id === 2) {
    const mem = 128 * p2 * 2 ** p1;
    if (!(p1 >= 1 && p1 <= 22 && p2 >= 1 && p2 <= 32 && p3 >= 1 && p3 <= 16 && mem >= 16 * 2 ** 20 && mem <= 2 ** 30)) {
      fail('PARAMS', 'scrypt params out of range');
    }
    return nc.scryptSync(pass, salt, 32, { N: 2 ** p1, r: p2, p: p3, maxmem: mem + 64 * 2 ** 20 });
  }
  if (id === 3) {
    if (!(p1 >= 600000 && p1 <= 20000000 && p2 === 0 && p3 === 0)) fail('PARAMS', 'PBKDF2 params out of range');
    return nc.pbkdf2Sync(pass, salt, p1, 32, 'sha256');
  }
  if (id === 0) {
    if (p1 || p2 || p3) fail('PARAMS', 'KDF none with non-zero params');
    return Buffer.alloc(0);
  }
  return fail('UNKNOWN', `unknown KDF ${id}`);
}

// §7.2
function checkPath(p: string): string {
  const len = Buffer.byteLength(p, 'utf8');
  if (len < 1 || len > 4096 || p.startsWith('/') || /^[A-Za-z]:/.test(p) || p.includes('\0') || p.includes('\\')) {
    fail('PATH', 'unsafe stored path');
  }
  if (p.split('/').some((s) => s === '' || s === '.' || s === '..')) fail('PATH', 'unsafe stored path');
  return p;
}

export async function decryptFile(inPath: string, outPath: string, secrets: Secrets): Promise<Result> {
  const fd = fs.openSync(inPath, 'r');
  const tmp = `${outPath}.partial`;
  const tmpZ = `${outPath}.partial.deflate`;
  let out: number | null = null;
  try {
    const size = fs.fstatSync(fd).size;

    // §4: magic, version, header_length, then the rest.
    const pre = readAt(fd, 0, 14);
    if (pre.length < 14 || !pre.subarray(0, 8).equals(MAGIC)) fail('NOT_FILEHUSK', 'not a Filehusk file');
    if (pre.readUInt16BE(8) !== 1) fail('VERSION', `unsupported version ${pre.readUInt16BE(8)}`);
    const H = pre.readUInt32BE(10);
    if (H < 115 || H > 65536) fail('HEADER', 'bad header length');
    const hdr = readAt(fd, 0, H);
    if (hdr.length !== H) fail('TRUNCATED', 'header incomplete');

    const mode = hdr[14]!;
    const cipher = hdr[15]!;
    const compression = hdr[16]!;
    const chunkLog2 = hdr[17]!;
    const sources = hdr[18]!;
    const kdfId = hdr[19]!;
    if (![1, 2, 3].includes(mode)) fail('UNKNOWN', `unknown mode ${mode}`);
    const Nn = NONCE_LEN[cipher] ?? fail('UNKNOWN', `unknown cipher ${cipher}`);
    if (![0, 1].includes(compression)) fail('UNKNOWN', `unknown compression ${compression}`);
    if (chunkLog2 < 16 || chunkLog2 > 22) fail('HEADER', 'bad chunk size');
    if (![1, 2, 3, 4].includes(sources)) fail('HEADER', 'bad key sources');
    if (![0, 1, 2, 3].includes(kdfId)) fail('UNKNOWN', `unknown KDF ${kdfId}`);
    if ((sources & 1) !== 0 !== (kdfId !== 0)) fail('HEADER', 'KDF / passphrase mismatch');
    const p1 = hdr.readUInt32BE(20);
    const p2 = hdr.readUInt32BE(24);
    const p3 = hdr.readUInt32BE(28);
    const salt = hdr.subarray(32, 48);
    const wrapNonce = hdr.subarray(48, 48 + Nn);
    const wrapped = hdr.subarray(48 + Nn, 96 + Nn);
    const prefix = hdr.subarray(96 + Nn, 91 + 2 * Nn);
    const F = 91 + 2 * Nn;
    if (H < F) fail('HEADER', 'header shorter than fixed part');

    // §4.1 extensions
    let encName: Buffer | null = null;
    for (let off = F; off < H; ) {
      if (H - off < 6) fail('HEADER', 'truncated extension');
      const type = hdr.readUInt16BE(off);
      const L = hdr.readUInt32BE(off + 2);
      off += 6;
      if (L > H - off) fail('HEADER', 'extension overrun');
      if (type !== 1) fail('UNKNOWN', `unknown extension ${type}`);
      if (encName) fail('HEADER', 'duplicate extension');
      if (L < 17 || L > 4112) fail('HEADER', 'bad name length');
      encName = hdr.subarray(off, off + L);
      off += L;
    }
    if ((mode === 3) !== (encName !== null)) fail('HEADER', 'name / mode mismatch');

    // §5.1 IKM — the KDF runs only after the whole header has been checked.
    const parts: Buffer[] = [];
    if (sources & 1) {
      if (secrets.passphrase === undefined) fail('MISSING', 'passphrase required');
      const pw = Buffer.from(secrets.passphrase!.normalize('NFC'), 'utf8');
      if (pw.length === 0) fail('MISSING', 'empty passphrase');
      parts.push(kdf(kdfId, p1, p2, p3, pw, salt));
    } else {
      kdf(kdfId, p1, p2, p3, Buffer.alloc(0), salt); // validates "none" params
    }
    if (sources & 2) {
      if (!secrets.keyFile) fail('MISSING', 'key file required');
      const h = nc.createHash('sha256');
      const kfd = fs.openSync(secrets.keyFile!, 'r');
      try {
        const buf = Buffer.alloc(1 << 20);
        let pos = 0;
        for (let n; (n = fs.readSync(kfd, buf, 0, buf.length, pos)) > 0; pos += n) h.update(buf.subarray(0, n));
        if (pos === 0) fail('MISSING', 'empty key file');
      } finally {
        fs.closeSync(kfd);
      }
      parts.push(h.digest());
    }
    if (sources & 4) {
      if (!secrets.rawKey || secrets.rawKey.length !== 32) fail('MISSING', '32-byte raw key required');
      parts.push(Buffer.from(secrets.rawKey!));
    }
    const ikm = Buffer.concat(parts);

    // §5.2–5.3
    const kek = hkdf(ikm, salt, 'coffer/v1/kek', cipher);
    const fileKey = aeadOpen(cipher, kek, wrapNonce, wrapped, hdr.subarray(0, 48));
    if (!fileKey) fail('WRONG_KEY', 'Wrong passphrase or key file. If you are sure it is right, the file may have been modified.');
    const payloadKey = hkdf(fileKey!, salt, 'coffer/v1/payload', cipher);

    let storedPath: string | undefined;
    if (encName) {
      const nameKey = hkdf(fileKey!, salt, 'coffer/v1/name', cipher);
      const name = aeadOpen(cipher, nameKey, Buffer.alloc(Nn), encName, hdr.subarray(0, F));
      if (!name) fail('WRONG_KEY', 'stored name failed authentication');
      storedPath = checkPath(new TextDecoder('utf-8', { fatal: true }).decode(name!));
    }

    // §6.1–6.2
    const headerHash = nc.createHash('sha256').update(hdr).digest();
    const C = 2 ** chunkLog2;
    const L = size - H;
    if (L < 16) fail('TRUNCATED', 'no encrypted data');
    const n = Math.ceil(L / (C + 16));
    const lastLen = L - (n - 1) * (C + 16);
    if (lastLen < 16) fail('TRUNCATED', 'final chunk shorter than a tag');
    if (n > 2 ** 32) fail('HEADER', 'too many chunks');

    // With compression, authenticated (still compressed) data goes to tmpZ
    // first and is inflated only after every chunk has passed.
    out = fs.openSync(compression === 1 ? tmpZ : tmp, 'w');
    let written = 0;
    const emit = (b: Buffer) => {
      if (b.length) {
        fs.writeSync(out!, b);
        written += b.length;
      }
    };
    for (let i = 0; i < n; i++) {
      const last = i === n - 1;
      const sealed = readAt(fd, H + i * (C + 16), last ? lastLen : C + 16);
      const nonce = Buffer.alloc(Nn);
      prefix.copy(nonce, 0);
      nonce.writeUInt32BE(i, Nn - 5);
      nonce[Nn - 1] = last ? 1 : 0;
      const pt = aeadOpen(cipher, payloadKey, nonce, sealed, headerHash);
      if (!pt) fail('CHUNK', `The file was modified, truncated or has data appended (chunk ${i + 1} of ${n} failed authentication).`);
      if (last && pt!.length === 0 && n > 1) fail('CANONICAL', 'empty final chunk');
      emit(pt!);
    }
    fs.closeSync(out);
    out = null;
    if (compression === 1) {
      try {
        await pipeline(fs.createReadStream(tmpZ), zlib.createInflateRaw(), fs.createWriteStream(tmp));
      } catch {
        fail('DECOMPRESS', 'decompression failed');
      }
      written = fs.statSync(tmp).size;
    }
    fs.renameSync(tmp, outPath);
    return { mode: mode === 1 ? 'FILE' : mode === 2 ? 'ARCHIVE' : 'NAMED_FILE', ...(storedPath ? { storedPath } : {}), bytes: written };
  } catch (e) {
    if (out !== null) fs.closeSync(out);
    fs.rmSync(tmp, { force: true }); // §8: discard partial plaintext
    throw e;
  } finally {
    fs.rmSync(tmpZ, { force: true });
    fs.closeSync(fd);
  }
}

function parseRawKey(s: string): Uint8Array {
  const b = /^[0-9a-fA-F]{64}$/.test(s) ? Buffer.from(s, 'hex') : Buffer.from(s, 'base64url');
  if (b.length !== 32) throw new FormatError('MISSING', 'raw key must be 32 bytes');
  return b;
}

async function main(argv: string[]): Promise<number> {
  const args = [...argv];
  const take = (flag: string) => {
    const i = args.indexOf(flag);
    if (i === -1) return undefined;
    const v = args[i + 1];
    args.splice(i, 2);
    return v;
  };
  const keyFile = take('--key-file');
  const rawKey = take('--raw-key');
  const [inPath, outPath] = args;
  if (!inPath || !outPath) {
    process.stderr.write('usage: node tools/decrypt.ts <in.filehusk> <out> [--key-file F] [--raw-key K]\n');
    return 2;
  }
  const secrets: Secrets = {};
  if (keyFile) secrets.keyFile = keyFile;
  if (rawKey) secrets.rawKey = parseRawKey(rawKey);
  const env = process.env['FILEHUSK_PASSPHRASE'];
  if (env !== undefined) secrets.passphrase = env;
  else if (!rawKey && !process.stdin.isTTY) {
    const chunks: Buffer[] = [];
    for await (const c of process.stdin) chunks.push(c as Buffer);
    secrets.passphrase = Buffer.concat(chunks).toString('utf8').split(/\r?\n/)[0] ?? '';
  }
  try {
    const r = await decryptFile(inPath, outPath, secrets);
    process.stdout.write(
      `ok: ${r.mode}${r.storedPath ? ` (stored path: ${r.storedPath})` : ''}, ${r.bytes} bytes` +
        `${r.mode === 'ARCHIVE' ? ' of tar; extract with: tar -xf <out>' : ''}\n`,
    );
    return 0;
  } catch (e) {
    process.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 1;
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).then((code) => process.exit(code));
}
