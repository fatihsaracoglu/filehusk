import { encodeUtf8 } from './bytes';
import { MAX_PATH_BYTES } from './constants';
import type { PathProblem } from './error-text';
import { VaultError } from './errors';

function unsafe(problem: PathProblem): never {
  throw new VaultError('UNSAFE_PATH', ['unsafePath', problem]);
}

/** FORMAT.md §7.2. Never echoes the path itself in the error (it is private). */
export function validatePath(path: string, allowTrailingSlash = false): string {
  let p = path;
  if (allowTrailingSlash && p.endsWith('/')) p = p.slice(0, -1);
  const len = encodeUtf8(p).length;
  if (len === 0) unsafe('empty');
  if (len > MAX_PATH_BYTES) unsafe('long');
  if (p.startsWith('/')) unsafe('absolute');
  if (/^[A-Za-z]:/.test(p)) unsafe('drive');
  if (p.includes('\0')) unsafe('nul');
  if (p.includes('\\')) unsafe('backslash');
  // Lone surrogates cannot be encoded as valid UTF-8.
  if (!p.isWellFormed()) unsafe('unicode');
  for (const seg of p.split('/')) {
    if (seg === '') unsafe('segment');
    if (seg === '.' || seg === '..') unsafe('dots');
  }
  return p;
}
