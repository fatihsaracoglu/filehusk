import { encodeUtf8 } from './bytes';
import { MAX_PATH_BYTES } from './constants';
import { VaultError } from './errors';

function unsafe(reason: string): never {
  throw new VaultError('UNSAFE_PATH', `Refusing an unsafe path: ${reason}.`);
}

/**
 * Validate a relative path per FORMAT.md §7.2 and return it without a
 * trailing slash. Never echoes the path itself in the error (it is private).
 */
export function validatePath(path: string, allowTrailingSlash = false): string {
  let p = path;
  if (allowTrailingSlash && p.endsWith('/')) p = p.slice(0, -1);
  const len = encodeUtf8(p).length;
  if (len === 0) unsafe('empty path');
  if (len > MAX_PATH_BYTES) unsafe(`path longer than ${MAX_PATH_BYTES} bytes`);
  if (p.startsWith('/')) unsafe('absolute path');
  if (/^[A-Za-z]:/.test(p)) unsafe('drive-letter path');
  if (p.includes('\0')) unsafe('NUL in path');
  if (p.includes('\\')) unsafe('backslash in path');
  // Lone surrogates cannot be encoded as valid UTF-8.
  if (!p.isWellFormed()) unsafe('invalid Unicode in path');
  for (const seg of p.split('/')) {
    if (seg === '') unsafe('empty path segment');
    if (seg === '.' || seg === '..') unsafe('"." or ".." segment');
  }
  return p;
}
