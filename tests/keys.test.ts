import { describe, expect, it } from 'vitest';
import { equalBytes } from '../src/core/bytes';
import { Cipher, Kdf, KeySource } from '../src/core/constants';
import { calibrate } from '../src/core/kdf';
import { createKeyContext, digestKeyFile, KeyRing, passphraseBytes } from '../src/core/keys';
import { validateKdfParams } from '../src/core/header';
import {
  decryptBytes,
  decryptExpectingError,
  encryptBytes,
  expectCode,
  FAST_KDF,
  pattern,
  pieces,
} from './helpers';

const pt = pattern(70_000, 3);

describe.each([
  ['AES-256-GCM', Cipher.Aes256Gcm],
  ['XChaCha20-Poly1305', Cipher.XChaCha20Poly1305],
] as const)('%s', (_c, cipher) => {
  describe.each(Object.entries(FAST_KDF))('passphrase with %s', (_k, kdf) => {
    it('round-trips', async () => {
      const v = await encryptBytes(pt, { passphrase: passphraseBytes('hunter2 🦆') }, { cipher, kdf });
      const out = await decryptBytes(v, { passphrase: passphraseBytes('hunter2 🦆') });
      expect(equalBytes(out.plaintext, pt)).toBe(true);
    });
    it('wrong passphrase → WRONG_KEY_OR_HEADER_MODIFIED, nothing released', async () => {
      const v = await encryptBytes(pt, { passphrase: passphraseBytes('right') }, { cipher, kdf });
      const e = await decryptExpectingError(v, { passphrase: passphraseBytes('wrong') });
      expect(e.error.code).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
      expect(e.error.message).toBe('Wrong passphrase or key file. If you are sure it is right, the file may have been modified.');
      expect(e.released).toBe(0);
    });
  });

  it('key file only', async () => {
    const kf = await digestKeyFile(pieces(pattern(5000, 9)));
    const v = await encryptBytes(pt, { keyFileDigest: kf.slice() }, { cipher });
    expect(equalBytes((await decryptBytes(v, { keyFileDigest: kf.slice() })).plaintext, pt)).toBe(true);
    const wrong = await digestKeyFile(pieces(pattern(5000, 10)));
    expect((await decryptExpectingError(v, { keyFileDigest: wrong })).error.code).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
  });

  it('passphrase + key file: both are required', async () => {
    const kf = await digestKeyFile(pieces(pattern(5000, 9)));
    const creds = () => ({ passphrase: passphraseBytes('pw'), keyFileDigest: kf.slice() });
    const v = await encryptBytes(pt, creds(), { cipher, kdf: FAST_KDF.argon2id });
    expect(v[18]).toBe(KeySource.Passphrase | KeySource.KeyFile);
    expect(equalBytes((await decryptBytes(v, creds())).plaintext, pt)).toBe(true);
    await expectCode(decryptBytes(v, { passphrase: passphraseBytes('pw') }), 'MISSING_CREDENTIAL');
    await expectCode(decryptBytes(v, { keyFileDigest: kf.slice() }), 'MISSING_CREDENTIAL');
    const wrongKf = await digestKeyFile(pieces(pattern(5000, 11)));
    expect(
      (await decryptExpectingError(v, { passphrase: passphraseBytes('pw'), keyFileDigest: wrongKf })).error.code,
    ).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
  });
});

describe('credentials', () => {
  it('passphrases are NFC-normalised (composed and decomposed é match)', async () => {
    const composed = 'café';
    const decomposed = 'café';
    expect(composed).not.toBe(decomposed);
    const v = await encryptBytes(pt, { passphrase: passphraseBytes(composed) }, { kdf: FAST_KDF.pbkdf2 });
    expect(equalBytes((await decryptBytes(v, { passphrase: passphraseBytes(decomposed) })).plaintext, pt)).toBe(true);
  });

  it('whitespace is significant', async () => {
    const v = await encryptBytes(pt, { passphrase: passphraseBytes('pw') }, { kdf: FAST_KDF.pbkdf2 });
    expect((await decryptExpectingError(v, { passphrase: passphraseBytes('pw ') })).error.code).toBe(
      'WRONG_KEY_OR_HEADER_MODIFIED',
    );
  });

  it('rejects an empty passphrase, an empty key file, and raw key + passphrase', async () => {
    await expectCode(createKeyContext({ passphrase: new Uint8Array(0) }, FAST_KDF.pbkdf2), 'INVALID_CREDENTIAL');
    await expectCode(digestKeyFile(pieces(new Uint8Array(0))), 'INVALID_CREDENTIAL');
    await expectCode(
      createKeyContext({ passphrase: passphraseBytes('x'), rawKey: new Uint8Array(32) }, FAST_KDF.pbkdf2),
      'INVALID_OPTIONS',
    );
  });

  it('refuses KDF parameters below the floor when encrypting', async () => {
    await expectCode(
      createKeyContext({ passphrase: passphraseBytes('x') }, { kdf: Kdf.Argon2id, p1: 1024, p2: 1, p3: 1 }),
      'PARAMS_OUT_OF_RANGE',
    );
  });

  it('wipes caller credentials after deriving', async () => {
    const pass = passphraseBytes('wipe me');
    const ring = new KeyRing({ passphrase: pass });
    const v = await encryptBytes(pt, { passphrase: passphraseBytes('wipe me') }, { kdf: FAST_KDF.pbkdf2 });
    await decryptBytes(v, {}, ring);
    ring.destroy();
    expect(pass.every((b) => b === 0)).toBe(true);
  });

  it('KeyRing derives once for many files from one job', async () => {
    const creds = () => ({ passphrase: passphraseBytes('pw') });
    const ctx = await createKeyContext(creds(), FAST_KDF.argon2id);
    const vaults = await Promise.all([1, 2, 3].map((n) => encryptBytes(pattern(100, n), creds(), {}, ctx)));
    const ring = new KeyRing(creds());
    const t0 = performance.now();
    await decryptBytes(vaults[0]!, {}, ring);
    const first = performance.now() - t0;
    const t1 = performance.now();
    await decryptBytes(vaults[1]!, {}, ring);
    await decryptBytes(vaults[2]!, {}, ring);
    const rest = performance.now() - t1;
    expect(rest).toBeLessThan(first); // the 2nd and 3rd skip the KDF
  });
});

describe('calibrate', () => {
  it.each([Kdf.Argon2id, Kdf.Scrypt, Kdf.Pbkdf2Sha256] as const)('kdf %i suggests valid parameters', async (kdf) => {
    const r = await calibrate(kdf, 200);
    expect(() => validateKdfParams(r.params)).not.toThrow();
    expect(r.estimatedMs).toBeGreaterThan(0);
  });
});
