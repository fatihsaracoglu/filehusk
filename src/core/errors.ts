import { type ChunkErrorDetail, ERROR_TEXT, type ErrorText, renderError } from './error-text';

export type { ChunkErrorDetail, ErrorText };

export type ErrorCode =
  | 'NOT_A_VAULT'
  | 'UNSUPPORTED_VERSION'
  | 'UNKNOWN_ALGORITHM'
  | 'INVALID_HEADER'
  | 'PARAMS_OUT_OF_RANGE'
  | 'MISSING_CREDENTIAL'
  | 'INVALID_CREDENTIAL'
  | 'WRONG_KEY_OR_HEADER_MODIFIED'
  | 'CHUNK_AUTH_FAILED'
  | 'TRUNCATED'
  | 'TRAILING_DATA'
  | 'NON_CANONICAL'
  | 'DECOMPRESSION_FAILED'
  | 'ARCHIVE_INVALID'
  | 'UNSAFE_PATH'
  | 'TOO_LARGE'
  | 'INVALID_OPTIONS'
  | 'CANCELLED'
  | 'INTERNAL';

export class VaultError extends Error {
  readonly code: ErrorCode;
  /** What to show, in any language; `message` is the English version. */
  readonly text: ErrorText;
  readonly detail: ChunkErrorDetail | undefined;

  constructor(code: ErrorCode, text: ErrorText, detail?: ChunkErrorDetail) {
    super(renderError(ERROR_TEXT, text));
    this.name = 'VaultError';
    this.code = code;
    this.text = text;
    this.detail = detail;
  }
}

export function isVaultError(e: unknown, code?: ErrorCode): e is VaultError {
  return e instanceof VaultError && (code === undefined || e.code === code);
}

/** Wrap unknown errors so nothing raw (possibly containing data) crosses the worker boundary. */
export function toVaultError(e: unknown): VaultError {
  if (e instanceof VaultError) return e;
  if (e instanceof DOMException && e.name === 'AbortError') {
    return new VaultError('CANCELLED', ['cancelled']);
  }
  const name = e instanceof Error ? e.name : typeof e;
  return new VaultError('INTERNAL', ['unexpected', name]);
}
