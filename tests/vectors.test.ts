/**
 * Fixed test vectors. They are generated with a seeded random source, so the
 * bytes are reproducible. Committed copies in tests/vectors/ catch any
 * accidental change to the on-disk format. To regenerate after a deliberate
 * format change, delete tests/vectors/*.filehusk and run the tests again.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { decryptFile, type Secrets } from '../tools/decrypt';
import { toHex } from '../src/core/bytes';
import { Cipher, Compression, Mode } from '../src/core/constants';
import { type Credentials, digestKeyFile, passphraseBytes } from '../src/core/keys';
import { tarWriter } from '../src/core/tar';
import { collect, decryptBytes, encryptBytes, type EncOpts, FAST_KDF, pattern, pieces, seededRandom } from './helpers';

const VDIR = join(__dirname, 'vectors');
const work = mkdtempSync(join(tmpdir(), 'filehusk-vec-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));

const KEYFILE = new TextEncoder().encode('This text is the key file for vector 3.\n');

interface Vector {
  name: string;
  plaintext: () => Promise<Uint8Array>;
  creds: () => Promise<Credentials>;
  secrets: Secrets;
  opts: EncOpts;
}

const vectors: Vector[] = [
  {
    name: 'v1-rawkey-aesgcm-file',
    plaintext: async () => new TextEncoder().encode('Hello, Coffer!\n'),
    creds: async () => ({ rawKey: new Uint8Array(32).map((_, i) => i) }),
    secrets: { rawKey: new Uint8Array(32).map((_, i) => i) },
    opts: { cipher: Cipher.Aes256Gcm, chunkLog2: 16 },
  },
  {
    name: 'v2-argon2id-xchacha-named',
    plaintext: async () => pattern(150_000, 2),
    creds: async () => ({ passphrase: passphraseBytes('correct horse battery staple') }),
    secrets: { passphrase: 'correct horse battery staple' },
    opts: { cipher: Cipher.XChaCha20Poly1305, chunkLog2: 16, kdf: FAST_KDF.argon2id, mode: Mode.NamedFile, path: 'notes/ünïcode.txt' },
  },
  {
    name: 'v3-pbkdf2-keyfile-aesgcm-archive-deflate',
    plaintext: async () =>
      collect(
        tarWriter([
          { path: 'a', type: 'dir', size: 0, mtime: 0 },
          { path: 'a/b.txt', type: 'file', size: 4000, mtime: 1_700_000_000, open: () => pieces(new Uint8Array(4000).fill(97)) },
        ]),
      ),
    creds: async () => ({ passphrase: passphraseBytes('pw'), keyFileDigest: await digestKeyFile(pieces(KEYFILE)) }),
    secrets: { passphrase: 'pw', keyFile: join(work, 'vector3.key') },
    opts: { cipher: Cipher.Aes256Gcm, chunkLog2: 16, kdf: FAST_KDF.pbkdf2, mode: Mode.Archive, compression: Compression.DeflateRaw },
  },
  {
    name: 'v4-scrypt-xchacha-empty',
    plaintext: async () => new Uint8Array(0),
    creds: async () => ({ passphrase: passphraseBytes('empty') }),
    secrets: { passphrase: 'empty' },
    opts: { cipher: Cipher.XChaCha20Poly1305, chunkLog2: 16, kdf: FAST_KDF.scrypt },
  },
];

writeFileSync(join(work, 'vector3.key'), KEYFILE);

describe.each(vectors)('vector $name', (v) => {
  it('is reproducible and matches the committed file', async () => {
    const pt = await v.plaintext();
    const vault = await encryptBytes(pt, await v.creds(), { ...v.opts, random: seededRandom(v.name) });
    const file = join(VDIR, `${v.name}.filehusk`);
    if (!existsSync(file)) {
      mkdirSync(VDIR, { recursive: true });
      writeFileSync(file, vault);
      writeFileSync(join(VDIR, `${v.name}.plaintext.sha256`), createHash('sha256').update(pt).digest('hex') + '\n');
    }
    expect(toHex(vault)).toBe(toHex(readFileSync(file)));
  });

  it('decrypts with the app and with the reference decryptor', async () => {
    const file = join(VDIR, `${v.name}.filehusk`);
    const want = readFileSync(join(VDIR, `${v.name}.plaintext.sha256`), 'utf8').trim();
    const app = await decryptBytes(readFileSync(file), await v.creds());
    expect(createHash('sha256').update(app.plaintext).digest('hex')).toBe(want);
    const out = join(work, `${v.name}.out`);
    await decryptFile(file, out, v.secrets);
    expect(createHash('sha256').update(readFileSync(out)).digest('hex')).toBe(want);
  });
});
