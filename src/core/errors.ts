/**
 * Every failure the core can report. The `code` is stable and is what the UI
 * keys messages on; `message` is a specific, human-readable default.
 */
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

export interface ChunkErrorDetail {
  /** Zero-based index of the chunk that failed. */
  readonly chunk: number;
  /** Total chunk count, when the input size is known. */
  readonly total?: number;
}

export class VaultError extends Error {
  readonly code: ErrorCode;
  readonly detail: ChunkErrorDetail | undefined;

  constructor(code: ErrorCode, message: string, detail?: ChunkErrorDetail) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
    this.detail = detail;
  }
}

export function isVaultError(e: unknown, code?: ErrorCode): e is VaultError {
  return e instanceof VaultError && (code === undefined || e.code === code);
}

export function chunkLabel(d: ChunkErrorDetail): string {
  const n = d.chunk + 1;
  return d.total === undefined ? `chunk ${n}` : `chunk ${n} of ${d.total}`;
}

/** Wrap unknown errors so nothing raw (possibly containing data) crosses the worker boundary. */
export function toVaultError(e: unknown): VaultError {
  if (e instanceof VaultError) return e;
  if (e instanceof DOMException && e.name === 'AbortError') {
    return new VaultError('CANCELLED', 'The job was cancelled.');
  }
  const name = e instanceof Error ? e.name : typeof e;
  return new VaultError('INTERNAL', `Unexpected internal error (${name}).`);
}
