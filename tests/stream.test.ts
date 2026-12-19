import { describe, expect, it } from 'vitest';
import { concat, equalBytes } from '../src/core/bytes';
import { Cipher, Compression, fixedHeaderLength, Mode } from '../src/core/constants';
import { createKeyContext } from '../src/core/keys';
import {
  decryptBytes,
  decryptExpectingError,
  encryptBytes,
  expectCode,
  NO_KDF,
  pattern,
  RAW_KEY,
  rawCreds,
} from './helpers';

const C = 1 << 16; // smallest chunk size keeps the tests fast
const SEALED = C + 16;
const ciphers = [
  ['AES-256-GCM', Cipher.Aes256Gcm],
  ['XChaCha20-Poly1305', Cipher.XChaCha20Poly1305],
] as const;

describe.each(ciphers)('round trip: %s', (_name, cipher) => {
  const H = fixedHeaderLength(cipher);
  const sizes = [0, 1, 100, C - 1, C, C + 1, 2 * C - 1, 2 * C, 2 * C + 1, 3 * C, 5 * C + 12_345];

  it.each(sizes)('%i bytes', async (size) => {
    const pt = pattern(size, size + 1);
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const chunks = Math.max(1, Math.ceil(size / C));
    expect(v.length).toBe(H + size + 16 * chunks); // no padding beyond the tags
    const out = await decryptBytes(v, rawCreds());
    expect(equalBytes(out.plaintext, pt)).toBe(true);
  });

  it.each([16, 18, 22])('chunk size 2^%i', async (log2) => {
    const pt = pattern((1 << log2) * 2 + 3);
    const v = await encryptBytes(pt, rawCreds(), { cipher, chunkLog2: log2 });
    expect(equalBytes((await decryptBytes(v, rawCreds())).plaintext, pt)).toBe(true);
  });

  it('with compression', async () => {
    const pt = new TextEncoder().encode('compressible '.repeat(50_000));
    const v = await encryptBytes(pt, rawCreds(), { cipher, compression: Compression.DeflateRaw });
    expect(v.length).toBeLessThan(pt.length / 10);
    expect(equalBytes((await decryptBytes(v, rawCreds())).plaintext, pt)).toBe(true);
  });

  it('with compression of empty input', async () => {
    const v = await encryptBytes(new Uint8Array(0), rawCreds(), { cipher, compression: Compression.DeflateRaw });
    expect((await decryptBytes(v, rawCreds())).plaintext.length).toBe(0);
  });

  it('named file: stores the path encrypted', async () => {
    const path = 'Fotoğraflar/日本/über long name ' + 'x'.repeat(300) + '.jpg';
    const v = await encryptBytes(pattern(10), rawCreds(), { cipher, mode: Mode.NamedFile, path });
    expect(Buffer.from(v).includes(Buffer.from('Fotoğraflar'))).toBe(false);
    const out = await decryptBytes(v, rawCreds());
    expect(out.path).toBe(path);
  });

  it('two encryptions of the same data differ', async () => {
    const pt = pattern(1000);
    const a = await encryptBytes(pt, rawCreds(), { cipher });
    const b = await encryptBytes(pt, rawCreds(), { cipher });
    expect(equalBytes(a, b)).toBe(false);
  });
});

describe.each(ciphers)('tampering is detected: %s', (_name, cipher) => {
  const H = fixedHeaderLength(cipher);
  const pt = pattern(3 * C + 500, 7); // 4 chunks: 3 full + 1 partial

  it('wrong key → WRONG_KEY_OR_HEADER_MODIFIED, nothing released', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const { error, released } = await decryptExpectingError(v, rawCreds(new Uint8Array(32).fill(1)));
    expect(error.code).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
    expect(released).toBe(0);
  });

  it('every single header byte flipped is rejected, nothing released', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    for (let i = 0; i < H; i++) {
      const t = v.slice();
      t[i]! ^= 0x01;
      const { error, released } = await decryptExpectingError(t, rawCreds());
      expect(released, `byte ${i}`).toBe(0);
      expect(
        [
          'NOT_A_VAULT',
          'UNSUPPORTED_VERSION',
          'INVALID_HEADER',
          'TRUNCATED',
          'UNKNOWN_ALGORITHM',
          'PARAMS_OUT_OF_RANGE',
          'MISSING_CREDENTIAL',
          'WRONG_KEY_OR_HEADER_MODIFIED',
          'CHUNK_AUTH_FAILED',
        ],
        `byte ${i}: ${error.code}`,
      ).toContain(error.code);
    }
  });

  it('nonce-prefix tampering fails at chunk 1', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const t = v.slice();
    t[H - 1]! ^= 0x80; // last byte of nonce_prefix
    const { error, released } = await decryptExpectingError(t, rawCreds());
    expect(error.code).toBe('CHUNK_AUTH_FAILED');
    expect(error.detail).toEqual({ chunk: 0, total: 4 });
    expect(error.message).toContain('chunk 1 of 4');
    expect(released).toBe(0);
  });

  for (const [region, offset] of [
    ['first byte', 0],
    ['middle', C / 2],
    ['tag', SEALED - 1],
  ] as const) {
    for (const chunk of [0, 1, 3]) {
      it(`bit flip in chunk ${chunk} (${region}) fails at that chunk; earlier chunks only`, async () => {
        const v = await encryptBytes(pt, rawCreds(), { cipher });
        const chunkLen = chunk === 3 ? 500 + 16 : SEALED;
        const t = v.slice();
        t[H + chunk * SEALED + Math.min(offset, chunkLen - 1)]! ^= 0x04;
        const { error, released } = await decryptExpectingError(t, rawCreds());
        expect(error.code).toBe('CHUNK_AUTH_FAILED');
        expect(error.detail?.chunk).toBe(chunk);
        expect(released).toBe(chunk * C);
      });
    }
  }

  it('truncation at a chunk boundary → TRUNCATED', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const e = await decryptExpectingError(v.slice(0, H + 2 * SEALED), rawCreds());
    expect(e.error.code).toBe('TRUNCATED');
    expect(e.error.detail?.chunk).toBe(1);
  });

  it('truncation mid-chunk → fails', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const e = await decryptExpectingError(v.slice(0, H + SEALED + 100), rawCreds());
    expect(['TRUNCATED', 'CHUNK_AUTH_FAILED']).toContain(e.error.code);
  });

  it('truncation inside the last tag (< 16 bytes left) → TRUNCATED', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const e = await decryptExpectingError(v.slice(0, H + 3 * SEALED + 10), rawCreds());
    expect(e.error.code).toBe('TRUNCATED');
  });

  it('header only, no chunks → TRUNCATED', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    expect((await decryptExpectingError(v.slice(0, H), rawCreds())).error.code).toBe('TRUNCATED');
  });

  it('truncated inside the header → TRUNCATED', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    expect((await decryptExpectingError(v.slice(0, H - 3), rawCreds())).error.code).toBe('TRUNCATED');
  });

  it('extra trailing bytes after a partial last chunk → last chunk fails, not released', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const e = await decryptExpectingError(concat(v, new Uint8Array([0])), rawCreds());
    // The extra byte becomes part of the final sealed chunk, so its tag fails.
    expect(e.error.code).toBe('CHUNK_AUTH_FAILED');
    expect(e.error.detail?.chunk).toBe(3);
    expect(e.released).toBe(3 * C);
  });

  it('extra trailing bytes after a full last chunk → TRAILING_DATA, last chunk not released', async () => {
    const v = await encryptBytes(pattern(2 * C, 5), rawCreds(), { cipher });
    const e = await decryptExpectingError(concat(v, new Uint8Array([0, 0, 0])), rawCreds());
    expect(e.error.code).toBe('TRAILING_DATA');
    expect(e.released).toBe(C);
  });

  it('a whole extra chunk appended → fails', async () => {
    const small = pattern(2 * C, 3);
    const v = await encryptBytes(small, rawCreds(), { cipher });
    const extra = v.slice(H, H + SEALED);
    const e = await decryptExpectingError(concat(v, extra), rawCreds());
    expect(['TRAILING_DATA', 'CHUNK_AUTH_FAILED']).toContain(e.error.code);
  });

  it('swapped chunks → CHUNK_AUTH_FAILED at the first swapped one', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const c0 = v.slice(H, H + SEALED);
    const c1 = v.slice(H + SEALED, H + 2 * SEALED);
    const t = concat(v.subarray(0, H), c1, c0, v.subarray(H + 2 * SEALED));
    const e = await decryptExpectingError(t, rawCreds());
    expect(e.error.code).toBe('CHUNK_AUTH_FAILED');
    expect(e.error.detail?.chunk).toBe(0);
    expect(e.released).toBe(0);
  });

  it('duplicated chunk → fails', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const c0 = v.slice(H, H + SEALED);
    const t = concat(v.subarray(0, H + SEALED), c0, v.subarray(H + SEALED));
    expect((await decryptExpectingError(t, rawCreds())).error.detail?.chunk).toBe(1);
  });

  it('dropped middle chunk → fails', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const t = concat(v.subarray(0, H + SEALED), v.subarray(H + 2 * SEALED));
    const e = await decryptExpectingError(t, rawCreds());
    expect(e.error.code).toBe('CHUNK_AUTH_FAILED');
    expect(e.error.detail?.chunk).toBe(1);
  });

  it('chunk copied from another file of the same job → fails', async () => {
    const ctx = await createKeyContext(rawCreds(), NO_KDF);
    const a = await encryptBytes(pt, rawCreds(), { cipher }, ctx);
    const b = await encryptBytes(pt, rawCreds(), { cipher }, ctx);
    const t = concat(a.subarray(0, H + SEALED), b.subarray(H + SEALED, H + 2 * SEALED), a.subarray(H + 2 * SEALED));
    const e = await decryptExpectingError(t, rawCreds());
    expect(e.error.code).toBe('CHUNK_AUTH_FAILED');
    expect(e.error.detail?.chunk).toBe(1);
  });

  it('header of another file of the same job → fails before any plaintext', async () => {
    const ctx = await createKeyContext(rawCreds(), NO_KDF);
    const a = await encryptBytes(pt, rawCreds(), { cipher }, ctx);
    const b = await encryptBytes(pt, rawCreds(), { cipher }, ctx);
    const t = concat(b.subarray(0, H), a.subarray(H));
    const e = await decryptExpectingError(t, rawCreds());
    expect(e.error.code).toBe('CHUNK_AUTH_FAILED');
    expect(e.released).toBe(0);
  });

  it('encrypted name tampering → rejected', async () => {
    const v = await encryptBytes(pattern(10), rawCreds(), { cipher, mode: Mode.NamedFile, path: 'a/b.txt' });
    const t = v.slice();
    t[H + 6]! ^= 1; // first byte of the encrypted name
    expect((await decryptExpectingError(t, rawCreds())).error.code).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
  });

  it('cipher swapped in header → rejected', async () => {
    const v = await encryptBytes(pt, rawCreds(), { cipher });
    const t = v.slice();
    t[15] = cipher === Cipher.Aes256Gcm ? Cipher.XChaCha20Poly1305 : Cipher.Aes256Gcm;
    const e = await decryptExpectingError(t, rawCreds());
    expect(e.released).toBe(0);
  });
});

describe('inputs that are not vaults', () => {
  it('empty file', async () => {
    await expectCode(decryptBytes(new Uint8Array(0), rawCreds()), 'NOT_A_VAULT');
  });
  it('random file', async () => {
    await expectCode(decryptBytes(pattern(5000), rawCreds()), 'NOT_A_VAULT');
  });
  it('missing credential', async () => {
    const v = await encryptBytes(pattern(10), rawCreds());
    await expectCode(decryptBytes(v, {}), 'MISSING_CREDENTIAL');
  });
  it('raw key of wrong length', async () => {
    const v = await encryptBytes(pattern(10), rawCreds());
    await expectCode(decryptBytes(v, { rawKey: RAW_KEY.slice(0, 16) }), 'INVALID_CREDENTIAL');
  });
});
