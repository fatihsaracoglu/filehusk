import { describe, expect, it } from 'vitest';
import { toHex } from '../src/core/bytes';
import { Cipher, Compression, fixedHeaderLength, Kdf, KeySource, Mode } from '../src/core/constants';
import { VaultError } from '../src/core/errors';
import { type Header, parseHeader, serializeHeader, validateKdfParams } from '../src/core/header';
import { chunkNonce } from '../src/core/stream';
import { encryptBytes, expectCode, rawCreds } from './helpers';

const base = (cipher: Cipher = Cipher.Aes256Gcm): Header => {
  const nn = cipher === Cipher.Aes256Gcm ? 12 : 24;
  return {
    mode: Mode.File,
    cipher,
    compression: Compression.None,
    chunkLog2: 20,
    keySources: KeySource.Passphrase,
    kdf: { kdf: Kdf.Argon2id, p1: 65_536, p2: 3, p3: 1 },
    salt: new Uint8Array(16).fill(1),
    wrapNonce: new Uint8Array(nn).fill(2),
    wrappedKey: new Uint8Array(48).fill(3),
    noncePrefix: new Uint8Array(nn - 5).fill(4),
  };
};

const parseAsync = async (b: Uint8Array) => parseHeader(b as Uint8Array<ArrayBuffer>);

describe('header serialize / parse', () => {
  it('fixed sizes match FORMAT.md', () => {
    expect(fixedHeaderLength(Cipher.Aes256Gcm)).toBe(115);
    expect(fixedHeaderLength(Cipher.XChaCha20Poly1305)).toBe(139);
  });

  for (const cipher of [Cipher.Aes256Gcm, Cipher.XChaCha20Poly1305]) {
    it(`round-trips (cipher ${cipher})`, () => {
      const h = base(cipher);
      const bytes = serializeHeader(h);
      expect(bytes.length).toBe(fixedHeaderLength(cipher));
      expect(parseHeader(bytes)).toEqual({ ...h, encryptedName: undefined });
    });
  }

  it('round-trips with an encrypted name extension', () => {
    const h: Header = { ...base(), mode: Mode.NamedFile, encryptedName: new Uint8Array(40).fill(9) };
    const bytes = serializeHeader(h);
    expect(bytes.length).toBe(115 + 6 + 40);
    expect(parseHeader(bytes)).toEqual(h);
  });

  it('lays out fields at the documented offsets', () => {
    const b = serializeHeader(base());
    expect(toHex(b.subarray(0, 8))).toBe('894346520d0a1a0a');
    expect(toHex(b.subarray(8, 14))).toBe('000100000073'); // version 1, H = 115
    expect([...b.subarray(14, 20)]).toEqual([1, 1, 0, 20, 1, 1]);
    expect(toHex(b.subarray(20, 32))).toBe('000100000000000300000001');
    expect(b[32]).toBe(1);
    expect(b[48]).toBe(2);
    expect(b[60]).toBe(3);
    expect(b[108]).toBe(4);
  });

  const mutate = (f: (b: Uint8Array, dv: DataView) => void) => {
    const b = serializeHeader(base());
    f(b, new DataView(b.buffer));
    return b;
  };

  it('rejects wrong magic', async () => {
    await expectCode(parseAsync(mutate((b) => (b[1] = 0))), 'NOT_A_VAULT');
  });
  it('rejects unknown version', async () => {
    const e = await expectCode(parseAsync(mutate((_, dv) => dv.setUint16(8, 2))), 'UNSUPPORTED_VERSION');
    expect(e.message).toContain('version 2');
  });
  it('rejects header length out of bounds', async () => {
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(10, 10))), 'INVALID_HEADER');
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(10, 70_000))), 'INVALID_HEADER');
  });
  it('rejects unknown mode, cipher (incl. reserved GCM-SIV), compression and KDF', async () => {
    await expectCode(parseAsync(mutate((b) => (b[14] = 9))), 'UNKNOWN_ALGORITHM');
    await expectCode(parseAsync(mutate((b) => (b[15] = 3))), 'UNKNOWN_ALGORITHM');
    await expectCode(parseAsync(mutate((b) => (b[15] = 0))), 'UNKNOWN_ALGORITHM');
    await expectCode(parseAsync(mutate((b) => (b[16] = 2))), 'UNKNOWN_ALGORITHM');
    await expectCode(parseAsync(mutate((b) => (b[19] = 7))), 'UNKNOWN_ALGORITHM');
  });
  it('rejects chunk size outside 64 KiB – 4 MiB', async () => {
    await expectCode(parseAsync(mutate((b) => (b[17] = 15))), 'INVALID_HEADER');
    await expectCode(parseAsync(mutate((b) => (b[17] = 23))), 'INVALID_HEADER');
  });
  it('rejects invalid key-source combinations', async () => {
    await expectCode(parseAsync(mutate((b) => (b[18] = 0))), 'INVALID_HEADER');
    await expectCode(parseAsync(mutate((b) => (b[18] = 0x05))), 'INVALID_HEADER'); // raw + passphrase
    await expectCode(parseAsync(mutate((b) => (b[18] = 0x08))), 'INVALID_HEADER');
    await expectCode(parseAsync(mutate((b) => (b[18] = KeySource.KeyFile))), 'INVALID_HEADER'); // KDF set, no passphrase
  });
  it('rejects absurd KDF parameters before running anything', async () => {
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(20, 0xffff_ffff))), 'PARAMS_OUT_OF_RANGE');
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(20, 1_048_577))), 'PARAMS_OUT_OF_RANGE');
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(20, 1024))), 'PARAMS_OUT_OF_RANGE');
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(24, 1))), 'PARAMS_OUT_OF_RANGE');
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(24, 1000))), 'PARAMS_OUT_OF_RANGE');
    await expectCode(parseAsync(mutate((_, dv) => dv.setUint32(28, 64))), 'PARAMS_OUT_OF_RANGE');
  });
  it('rejects an unknown extension, a duplicate, and an overrun', async () => {
    const withExt = (type: number, len: number, declared = len) => {
      const h = serializeHeader(base());
      const b = new Uint8Array(h.length + 6 + len);
      b.set(h);
      const dv = new DataView(b.buffer);
      dv.setUint32(10, b.length);
      dv.setUint16(h.length, type);
      dv.setUint32(h.length + 2, declared);
      return b;
    };
    await expectCode(parseAsync(withExt(0x7777, 4)), 'UNKNOWN_ALGORITHM');
    await expectCode(parseAsync(withExt(1, 20)), 'INVALID_HEADER'); // name ext but mode 1
    await expectCode(parseAsync(withExt(1, 20, 999)), 'INVALID_HEADER');
    const named = serializeHeader({ ...base(), mode: Mode.NamedFile, encryptedName: new Uint8Array(20) });
    const dup = new Uint8Array(named.length + 26);
    dup.set(named);
    dup.set(named.subarray(115), named.length);
    new DataView(dup.buffer).setUint32(10, dup.length);
    await expectCode(parseAsync(dup), 'INVALID_HEADER');
  });
  it('NamedFile without the extension is rejected', async () => {
    await expectCode(parseAsync(mutate((b) => (b[14] = Mode.NamedFile))), 'INVALID_HEADER');
  });
});

describe('KDF parameter bounds', () => {
  const ok = (kdf: Kdf, p1: number, p2 = 0, p3 = 0) => () => validateKdfParams({ kdf, p1, p2, p3 });
  it('accepts the floors and defaults', () => {
    expect(ok(Kdf.Argon2id, 19_456, 2, 1)).not.toThrow();
    expect(ok(Kdf.Argon2id, 1_048_576, 32, 16)).not.toThrow();
    expect(ok(Kdf.Scrypt, 17, 8, 1)).not.toThrow();
    expect(ok(Kdf.Scrypt, 20, 8, 1)).not.toThrow(); // exactly 1 GiB
    expect(ok(Kdf.Pbkdf2Sha256, 600_000)).not.toThrow();
  });
  it('rejects below OWASP floors and above memory caps', () => {
    expect(ok(Kdf.Argon2id, 19_455, 2, 1)).toThrow(VaultError);
    expect(ok(Kdf.Argon2id, 65_536, 1, 1)).toThrow(VaultError);
    expect(ok(Kdf.Scrypt, 21, 8, 1)).toThrow(VaultError); // 2 GiB
    expect(ok(Kdf.Scrypt, 13, 8, 1)).toThrow(VaultError); // 8 MiB
    expect(ok(Kdf.Pbkdf2Sha256, 599_999)).toThrow(VaultError);
    expect(ok(Kdf.Pbkdf2Sha256, 600_000, 1)).toThrow(VaultError);
    expect(ok(Kdf.None, 1)).toThrow(VaultError);
  });
});

describe('chunk nonce', () => {
  it('is prefix ‖ BE32(index) ‖ last flag', () => {
    const prefix = new Uint8Array([1, 2, 3, 4, 5, 6, 7]);
    expect(toHex(chunkNonce(prefix, 0, false))).toBe('01020304050607' + '00000000' + '00');
    expect(toHex(chunkNonce(prefix, 0x01020304, true))).toBe('01020304050607' + '01020304' + '01');
    expect(chunkNonce(new Uint8Array(19), 5, false).length).toBe(24);
  });
  it('refuses index ≥ 2^32', () => {
    expect(() => chunkNonce(new Uint8Array(7), 2 ** 32, false)).toThrow(VaultError);
  });
});

describe('header from a real encryption', () => {
  it('parses back what the encryptor wrote', async () => {
    const v = await encryptBytes(new Uint8Array(10), rawCreds(), { cipher: Cipher.XChaCha20Poly1305 });
    const h = parseHeader(v.slice(0, 139));
    expect(h.cipher).toBe(Cipher.XChaCha20Poly1305);
    expect(h.keySources).toBe(KeySource.RawKey);
    expect(h.kdf.kdf).toBe(Kdf.None);
  });
});
