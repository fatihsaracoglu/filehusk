/**
 * Known-answer tests: prove the libraries are wired up correctly, using
 * published vectors, and cross-check against Node's independent OpenSSL
 * implementations where Node has the primitive.
 */
import * as nodeCrypto from 'node:crypto';
import { argon2id, scrypt } from 'hash-wasm';
import { describe, expect, it } from 'vitest';
import { aesGcmKey, xchachaKey } from '../src/core/aead';
import { fromHex, toHex } from '../src/core/bytes';
import { Kdf } from '../src/core/constants';
import { runKdf } from '../src/core/kdf';

const enc = new TextEncoder();

describe('AES-256-GCM (Web Crypto)', () => {
  // McGrew & Viega, "The GCM mode", test case 16 (256-bit key, with AAD).
  const K = fromHex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
  const IV = fromHex('cafebabefacedbaddecaf888');
  const P = fromHex(
    'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
  );
  const A = fromHex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
  const C =
    '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662';
  const T = '76fc6ece0f4e1768cddf8853bb2d551b';

  it('matches test case 16', async () => {
    const key = await crypto.subtle.importKey('raw', K, 'AES-GCM', false, ['encrypt', 'decrypt']);
    const aead = aesGcmKey(key);
    const out = await aead.seal(IV, P, A);
    expect(toHex(out)).toBe(C + T);
    expect(toHex((await aead.open(IV, out, A))!)).toBe(toHex(P));
    out[0]! ^= 1;
    expect(await aead.open(IV, out, A)).toBeNull();
  });

  it('test case 13 (zero key, empty plaintext)', async () => {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, ['encrypt']);
    expect(toHex(await aesGcmKey(key).seal(new Uint8Array(12), new Uint8Array(0), new Uint8Array(0)))).toBe(
      '530f8afbc74536b9a963b4f1c4cb738b',
    );
  });
});

describe('XChaCha20-Poly1305 (@noble/ciphers)', () => {
  // draft-irtf-cfrg-xchacha-03, appendix A.3.1.
  it('matches the draft vector', async () => {
    const pt = enc.encode(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const aad = fromHex('50515253c0c1c2c3c4c5c6c7');
    const key = fromHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const nonce = fromHex('404142434445464748494a4b4c4d4e4f5051525354555657');
    const ct =
      'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e';
    const tag = 'c0875924c1c7987947deafd8780acf49';
    const aead = xchachaKey(key.slice());
    const out = await aead.seal(nonce, pt, aad);
    expect(toHex(out)).toBe(ct + tag);
    expect(new TextDecoder().decode((await aead.open(nonce, out, aad))!)).toBe(new TextDecoder().decode(pt));
    out[out.length - 1]! ^= 0x80;
    expect(await aead.open(nonce, out, aad)).toBeNull();
  });
});

describe('HKDF-SHA-256 (Web Crypto)', () => {
  it('RFC 5869 test case 1', async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = fromHex('000102030405060708090a0b0c');
    const info = fromHex('f0f1f2f3f4f5f6f7f8f9');
    const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const okm = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, 42 * 8);
    expect(toHex(new Uint8Array(okm))).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    );
  });
});

describe('password KDFs', () => {
  it('PBKDF2-HMAC-SHA-256: RFC 7914 §11 vector (Web Crypto)', async () => {
    const base = await crypto.subtle.importKey('raw', enc.encode('passwd'), 'PBKDF2', false, ['deriveBits']);
    const dk = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('salt'), iterations: 1 },
      base,
      64 * 8,
    );
    expect(toHex(new Uint8Array(dk))).toBe(
      '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
    );
  });

  it('scrypt: RFC 7914 §12 vector (hash-wasm)', async () => {
    const dk = await scrypt({
      password: 'password',
      salt: 'NaCl',
      costFactor: 1024,
      blockSize: 8,
      parallelism: 16,
      hashLength: 64,
      outputType: 'hex',
    });
    expect(dk).toBe(
      'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640',
    );
  });

  it('Argon2id: reference implementation vector (hash-wasm)', async () => {
    // phc-winner-argon2 src/test.c: argon2id v=0x13, t=2, m=2^16, p=1, "password", "somesalt".
    const h = await argon2id({
      password: 'password',
      salt: 'somesalt',
      iterations: 2,
      memorySize: 65_536,
      parallelism: 1,
      hashLength: 32,
      outputType: 'hex',
    });
    expect(h).toBe('09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7');
  });

  it('Argon2id: RFC 9106 §5.3 vector cross-checked with Node', () => {
    // hash-wasm has no associated-data input, so the RFC vector (which uses
    // secret + ad) runs on Node's OpenSSL Argon2id to prove that path agrees.
    const out = nodeCrypto.argon2Sync('argon2id', {
      message: new Uint8Array(32).fill(1),
      nonce: new Uint8Array(16).fill(2),
      secret: new Uint8Array(8).fill(3),
      associatedData: new Uint8Array(12).fill(4),
      parallelism: 4,
      tagLength: 32,
      memory: 32,
      passes: 3,
    });
    expect(toHex(out)).toBe('0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
  });

  const salt = new Uint8Array(16).map((_, i) => i * 7);
  const pw = enc.encode('correct horse battery staple');

  it('runKdf(Argon2id) agrees with Node at the format floor', async () => {
    const ours = await runKdf({ kdf: Kdf.Argon2id, p1: 19_456, p2: 2, p3: 1 }, pw, salt);
    const node = nodeCrypto.argon2Sync('argon2id', {
      message: pw,
      nonce: salt,
      parallelism: 1,
      tagLength: 32,
      memory: 19_456,
      passes: 2,
    });
    expect(toHex(ours)).toBe(toHex(node));
  });

  it('runKdf(scrypt) agrees with Node', async () => {
    const ours = await runKdf({ kdf: Kdf.Scrypt, p1: 14, p2: 8, p3: 1 }, pw, salt);
    const node = nodeCrypto.scryptSync(pw, salt, 32, { N: 2 ** 14, r: 8, p: 1, maxmem: 64 * 2 ** 20 });
    expect(toHex(ours)).toBe(toHex(node));
  });

  it('runKdf(PBKDF2) agrees with Node', async () => {
    const ours = await runKdf({ kdf: Kdf.Pbkdf2Sha256, p1: 600_000, p2: 0, p3: 0 }, pw, salt);
    const node = nodeCrypto.pbkdf2Sync(pw, salt, 600_000, 32, 'sha256');
    expect(toHex(ours)).toBe(toHex(node));
  });
});
