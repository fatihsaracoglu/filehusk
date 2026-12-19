/**
 * Text form of a generated 256-bit key: base64url without padding (43
 * characters), the same form tools/decrypt.ts accepts. Hex (64 characters) is
 * accepted too when decrypting.
 */
import { KEY_LENGTH } from '../core/constants';

export function encodeKey(key: Uint8Array): string {
  let bin = '';
  for (const b of key) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Returns the key bytes, or null if the text is not a well-formed 256-bit key. */
export function parseKey(text: string): Uint8Array<ArrayBuffer> | null {
  const s = text.replace(/\s+/g, '');
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    const out = new Uint8Array(KEY_LENGTH);
    for (let i = 0; i < KEY_LENGTH; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  if (/^[A-Za-z0-9_-]{43}$/.test(s)) {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '=');
    if (bin.length !== KEY_LENGTH) return null;
    const out = new Uint8Array(KEY_LENGTH);
    for (let i = 0; i < KEY_LENGTH; i++) out[i] = bin.charCodeAt(i);
    // Reject non-canonical encodings (stray bits in the last character).
    return encodeKey(out) === s ? out : null;
  }
  return null;
}
