import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { type Bytes, own, zeroize } from './bytes';
import { Cipher, KEY_LENGTH } from './constants';

/**
 * A keyed AEAD. `open` returns null on any authentication failure; callers
 * decide which error that means. Implementations never write a primitive:
 * AES-GCM is Web Crypto, XChaCha20-Poly1305 is @noble/ciphers.
 */
export interface AeadKey {
  readonly cipher: Cipher;
  seal(nonce: Bytes, plaintext: Uint8Array, aad: Uint8Array): Promise<Bytes>;
  open(nonce: Bytes, ciphertext: Uint8Array, aad: Uint8Array): Promise<Bytes | null>;
  /** Best-effort wipe of any raw key bytes this object holds. */
  destroy(): void;
}

const HKDF_ALG = (salt: Bytes, info: Bytes): HkdfParams => ({ name: 'HKDF', hash: 'SHA-256', salt, info });

/** Import key material as a non-extractable HKDF base key. Zeroes `ikm`. */
export async function importHkdfKey(ikm: Bytes): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey', 'deriveBits']);
  } finally {
    zeroize(ikm);
  }
}

/** HKDF-SHA-256 to 32 raw bytes. Only for keys a non-Web-Crypto cipher needs. */
export async function hkdfBytes(base: CryptoKey, salt: Bytes, info: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.deriveBits(HKDF_ALG(salt, info), base, KEY_LENGTH * 8));
}

/** Derive an AEAD key for `cipher` with HKDF(base, salt, label ‖ cipher). */
export async function deriveAead(base: CryptoKey, salt: Bytes, label: Bytes, cipher: Cipher): Promise<AeadKey> {
  const info = new Uint8Array(label.length + 1);
  info.set(label);
  info[label.length] = cipher;
  if (cipher === Cipher.Aes256Gcm) {
    const key = await crypto.subtle.deriveKey(HKDF_ALG(salt, info), base, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
    return aesGcmKey(key);
  }
  return xchachaKey(await hkdfBytes(base, salt, info));
}

export function aesGcmKey(key: CryptoKey): AeadKey {
  return {
    cipher: Cipher.Aes256Gcm,
    async seal(nonce, plaintext, aad) {
      return new Uint8Array(
        await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: own(aad), tagLength: 128 }, key, own(plaintext)),
      );
    },
    async open(nonce, ciphertext, aad) {
      try {
        return new Uint8Array(
          await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: own(aad), tagLength: 128 },
            key,
            own(ciphertext),
          ),
        );
      } catch {
        return null;
      }
    },
    destroy() {
      /* CryptoKey is non-extractable; nothing to wipe on our side. */
    },
  };
}

/** Takes ownership of `raw` and wipes it on destroy(). */
export function xchachaKey(raw: Bytes): AeadKey {
  if (raw.length !== KEY_LENGTH) throw new Error('XChaCha20-Poly1305 key must be 32 bytes');
  return {
    cipher: Cipher.XChaCha20Poly1305,
    async seal(nonce, plaintext, aad) {
      return xchacha20poly1305(raw, nonce, aad).encrypt(plaintext) as Bytes;
    },
    async open(nonce, ciphertext, aad) {
      try {
        return xchacha20poly1305(raw, nonce, aad).decrypt(ciphertext) as Bytes;
      } catch {
        return null;
      }
    },
    destroy() {
      zeroize(raw);
    },
  };
}

export async function sha256(data: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', own(data)));
}
