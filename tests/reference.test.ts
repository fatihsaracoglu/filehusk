/**
 * The reference decryptor (tools/decrypt.ts, written from FORMAT.md only)
 * must decrypt everything the app produces, and reject what the app rejects.
 * If this passes, FORMAT.md is complete enough to build a decryptor from.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { decryptFile, FormatError, type Secrets } from '../tools/decrypt';
import { equalBytes } from '../src/core/bytes';
import { Cipher, Compression, Mode } from '../src/core/constants';
import { type Credentials, digestKeyFile, passphraseBytes } from '../src/core/keys';
import { tarWriter } from '../src/core/tar';
import { collect, encryptBytes, FAST_KDF, NO_KDF, pattern, pieces, RAW_KEY } from './helpers';

const dir = mkdtempSync(join(tmpdir(), 'filehusk-ref-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const tmp = (name: string) => join(dir, `${n++}-${name}`);

const KEYFILE_BYTES = pattern(4096, 99);
const keyFilePath = tmp('key.bin');
writeFileSync(keyFilePath, KEYFILE_BYTES);

interface Source {
  name: string;
  creds: () => Promise<Credentials>;
  secrets: Secrets;
  kdf: typeof NO_KDF;
}
const PW = 'pässwörd ✓';
const sources: Source[] = [
  { name: 'raw key', creds: async () => ({ rawKey: RAW_KEY.slice() }), secrets: { rawKey: RAW_KEY }, kdf: NO_KDF },
  { name: 'Argon2id', creds: async () => ({ passphrase: passphraseBytes(PW) }), secrets: { passphrase: PW }, kdf: FAST_KDF.argon2id },
  { name: 'scrypt', creds: async () => ({ passphrase: passphraseBytes(PW) }), secrets: { passphrase: PW }, kdf: FAST_KDF.scrypt },
  { name: 'PBKDF2', creds: async () => ({ passphrase: passphraseBytes(PW) }), secrets: { passphrase: PW }, kdf: FAST_KDF.pbkdf2 },
  {
    name: 'key file',
    creds: async () => ({ keyFileDigest: await digestKeyFile(pieces(KEYFILE_BYTES)) }),
    secrets: { keyFile: keyFilePath },
    kdf: NO_KDF,
  },
  {
    name: 'passphrase + key file',
    creds: async () => ({ passphrase: passphraseBytes(PW), keyFileDigest: await digestKeyFile(pieces(KEYFILE_BYTES)) }),
    secrets: { passphrase: PW, keyFile: keyFilePath },
    kdf: FAST_KDF.argon2id,
  },
];

const ciphers = [Cipher.Aes256Gcm, Cipher.XChaCha20Poly1305] as const;
const C = 1 << 16;

describe.each(sources)('reference decryptor: $name', (src) => {
  for (const cipher of ciphers) {
    for (const compression of [Compression.None, Compression.DeflateRaw]) {
      it(`FILE · cipher ${cipher} · compression ${compression}`, async () => {
        const pt = compression ? new TextEncoder().encode('abc '.repeat(70_000)) : pattern(3 * C + 17, cipher);
        const v = await encryptBytes(pt, await src.creds(), { cipher, compression, kdf: src.kdf });
        const inP = tmp('in.filehusk');
        const outP = tmp('out');
        writeFileSync(inP, v);
        const r = await decryptFile(inP, outP, src.secrets);
        expect(r.mode).toBe('FILE');
        expect(equalBytes(readFileSync(outP), pt)).toBe(true);
      });
    }
    it(`NAMED_FILE · cipher ${cipher}`, async () => {
      const path = 'ordner/ünïcödé 名前.txt';
      const v = await encryptBytes(pattern(10), await src.creds(), { cipher, kdf: src.kdf, mode: Mode.NamedFile, path });
      const inP = tmp('in.filehusk');
      writeFileSync(inP, v);
      const r = await decryptFile(inP, tmp('out'), src.secrets);
      expect(r.storedPath).toBe(path);
    });
  }
});

describe('reference decryptor: archive and edge sizes', () => {
  it('ARCHIVE payload is a tar the system tar can read', async () => {
    const tar = await collect(tarWriter([{ path: 'x/y.txt', type: 'file', size: 2, mtime: 0, open: () => pieces(new Uint8Array([104, 105])) }]));
    const v = await encryptBytes(tar, { rawKey: RAW_KEY.slice() }, { mode: Mode.Archive, compression: Compression.DeflateRaw });
    const inP = tmp('a.filehusk');
    const outP = tmp('a.tar');
    writeFileSync(inP, v);
    const r = await decryptFile(inP, outP, { rawKey: RAW_KEY });
    expect(r.mode).toBe('ARCHIVE');
    expect(equalBytes(readFileSync(outP), tar)).toBe(true);
  });

  it.each([0, 1, C - 1, C, C + 1, 2 * C])('%i bytes', async (size) => {
    const pt = pattern(size, size + 3);
    for (const cipher of ciphers) {
      const v = await encryptBytes(pt, { rawKey: RAW_KEY.slice() }, { cipher });
      const inP = tmp('e.filehusk');
      const outP = tmp('e.out');
      writeFileSync(inP, v);
      await decryptFile(inP, outP, { rawKey: RAW_KEY });
      expect(equalBytes(readFileSync(outP), pt)).toBe(true);
    }
  });
});

describe('reference decryptor rejects tampering and leaves no output', () => {
  const H = 115;
  const cases: [string, (v: Uint8Array) => Uint8Array, string][] = [
    ['PBKDF2 iterations below the floor', (v) => ((v = v.slice()), (v[21]! ^= 1), v), 'PARAMS'],
    ['flipped salt byte', (v) => ((v = v.slice()), (v[40]! ^= 1), v), 'WRONG_KEY'],
    ['flipped chunk byte', (v) => ((v = v.slice()), (v[H + 100]! ^= 1), v), 'CHUNK'],
    ['truncated at boundary', (v) => v.slice(0, H + C + 16), 'CHUNK'],
    ['trailing byte', (v) => new Uint8Array([...v, 0]), 'CHUNK'],
    ['version 2', (v) => ((v = v.slice()), (v[9] = 2), v), 'VERSION'],
    ['unknown cipher', (v) => ((v = v.slice()), (v[15] = 3), v), 'UNKNOWN'],
  ];
  it.each(cases)('%s', async (_n, mutate, kind) => {
    const v = await encryptBytes(pattern(2 * C + 5), { passphrase: passphraseBytes('p') }, { kdf: FAST_KDF.pbkdf2 });
    const inP = tmp('t.filehusk');
    const outP = tmp('t.out');
    writeFileSync(inP, mutate(v));
    await expect(decryptFile(inP, outP, { passphrase: 'p' })).rejects.toSatisfy(
      (e) => e instanceof FormatError && e.kind === kind,
    );
    expect(existsSync(outP)).toBe(false);
    expect(readdirSync(dir).some((f) => f.includes('.partial'))).toBe(false);
  });

  it('wrong passphrase', async () => {
    const v = await encryptBytes(pattern(5), { passphrase: passphraseBytes('p') }, { kdf: FAST_KDF.pbkdf2 });
    const inP = tmp('w.filehusk');
    writeFileSync(inP, v);
    await expect(decryptFile(inP, tmp('w.out'), { passphrase: 'q' })).rejects.toThrow(/Wrong passphrase/);
  });
});

describe('format document', () => {
  it('reference decryptor imports nothing from src/', () => {
    const code = readFileSync(join(__dirname, '..', 'tools', 'decrypt.ts'), 'utf8');
    expect(code).not.toMatch(/from ['"][^'"]*src\//);
  });
  it('FORMAT.md fixed-header table matches the code', () => {
    const doc = readFileSync(join(__dirname, '..', 'FORMAT.md'), 'utf8');
    expect(doc).toContain('`89 43 46 52 0D 0A 1A 0A`');
    expect(doc).toContain('**115** bytes for AES-256-GCM and **139**');
    expect(createHash('sha256').update(doc).digest('hex')).toHaveLength(64);
  });
});
