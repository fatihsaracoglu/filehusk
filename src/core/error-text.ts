export interface ChunkErrorDetail {
  /** Zero-based index of the chunk that failed. */
  readonly chunk: number;
  readonly total?: number;
}

export type PathProblem = 'empty' | 'long' | 'absolute' | 'drive' | 'nul' | 'backslash' | 'unicode' | 'segment' | 'dots';
export type UnknownPart = 'mode' | 'cipher' | 'compression' | 'kdf' | 'extension';
export type KdfLimit =
  | 'argon2Memory'
  | 'argon2Passes'
  | 'argon2Lanes'
  | 'scryptCost'
  | 'scryptBlock'
  | 'scryptParallel'
  | 'scryptMemory'
  | 'pbkdf2Iterations';

const chunk = (d: ChunkErrorDetail) => `chunk ${d.chunk + 1}${d.total === undefined ? '' : ` of ${d.total}`}`;

const PATHS: Record<PathProblem, string> = {
  empty: 'empty path',
  long: 'path too long',
  absolute: 'absolute path',
  drive: 'drive-letter path',
  nul: 'NUL in path',
  backslash: 'backslash in path',
  unicode: 'invalid Unicode in path',
  segment: 'empty path segment',
  dots: '"." or ".." segment',
};

const PARTS: Record<UnknownPart, string> = {
  mode: 'mode',
  cipher: 'cipher',
  compression: 'compression method',
  kdf: 'key-derivation function',
  extension: 'header extension',
};

const LIMITS: Record<KdfLimit, (v: number) => string> = {
  argon2Memory: (v) => `Argon2id memory ${v} KiB`,
  argon2Passes: (v) => `Argon2id passes ${v}`,
  argon2Lanes: (v) => `Argon2id lanes ${v}`,
  scryptCost: (v) => `scrypt log2(N) ${v}`,
  scryptBlock: (v) => `scrypt r ${v}`,
  scryptParallel: (v) => `scrypt p ${v}`,
  scryptMemory: (v) => `scrypt memory ${v} MiB`,
  pbkdf2Iterations: (v) => `PBKDF2 iterations ${v}`,
};

/** English error texts. `detail` arguments are technical and stay in English in every language. */
export const ERROR_TEXT = {
  technical: (detail: string) => detail,
  unexpected: (name: string) => `Unexpected internal error (${name}).`,
  cancelled: 'The job was cancelled.',
  downloadCancelled: 'The download was cancelled in the browser.',
  downloadHelper: 'The download helper did not respond.',
  downloadNotStarted: 'The browser did not start the download.',
  notVault: 'This is not a Filehusk file (the file signature does not match).',
  notVaultShort: 'This is not a Filehusk file (it is too short).',
  version: (found: number, supported: number) => `This file uses format version ${found}; this app reads version ${supported}.`,
  unknownPart: (part: UnknownPart, id: number) => `This file uses an unknown ${PARTS[part]} (ID ${id}). It may come from a newer version of the app.`,
  invalidHeader: (detail: string) => `Invalid file header: ${detail}.`,
  invalidArchive: (detail: string) => `The archive inside the file is invalid: ${detail}.`,
  kdfLimit: (what: KdfLimit, value: number, min: number, max: number) =>
    `Key-derivation parameters are outside the safe range: ${LIMITS[what](value)} (allowed ${min}–${max}).`,
  passphraseEmpty: 'The passphrase is empty.',
  keyFileEmpty: 'The key file is empty. Choose a file with content.',
  needsPassphrase: 'This file needs a passphrase.',
  needsKeyFile: 'This file needs its key file.',
  needsRawKey: 'This file needs its 256-bit key.',
  rawKeyLength: 'The key must be exactly 256 bits (32 bytes).',
  wrongKey: 'Wrong passphrase or key file. If you are sure it is right, the file may have been modified.',
  nameModified: 'The file header was modified: the stored file name failed authentication.',
  chunkFailed: (d: ChunkErrorDetail) => `The file was modified, truncated or has data appended (${chunk(d)} failed authentication).`,
  truncatedHeader: 'The file is truncated: its header is incomplete.',
  truncatedEmpty: 'The file is truncated: it has a header but no encrypted data.',
  truncatedIn: (d: ChunkErrorDetail) => `The file is truncated: it ends partway through ${chunk(d)}.`,
  truncatedAfter: (d: ChunkErrorDetail) => `The file is truncated: it ends after ${chunk(d)}, before the final chunk.`,
  trailingData: (d: ChunkErrorDetail) => `The file has extra data appended after its final chunk (${chunk(d)}).`,
  emptyLastChunk: 'The file is malformed: it ends with an empty chunk.',
  decompression: 'The decrypted data could not be decompressed.',
  unsafePath: (problem: PathProblem) => `Refusing an unsafe path: ${PATHS[problem]}.`,
  samePath: 'Two selected items have the same path.',
  fileAndFolder: 'A file and a folder have the same path.',
  sameOutput: 'Two encrypted files decrypt to the same path.',
  fileChanged: 'A file changed size while it was being read. Try again.',
  tooManyChunks: 'The file has more chunks than the format allows.',
  tooManyFiles: 'Too many files for one job.',
  notTakenBack: 'Stopped: part of a failed file had already been saved and could not be taken back, so nothing more was written.',
  noFreeName: 'Could not find a free file name.',
};

export type ErrorTable = typeof ERROR_TEXT;
type Args<V> = V extends (...a: infer A) => string ? A : [];
/** A key in the table and its arguments, as plain data that can cross the worker boundary. */
export type ErrorText = { [K in keyof ErrorTable]: readonly [K, ...Args<ErrorTable[K]>] }[keyof ErrorTable];

export function renderError(table: ErrorTable, [key, ...args]: ErrorText): string {
  const text = table[key];
  return typeof text === 'string' ? text : (text as (...a: readonly unknown[]) => string)(...args);
}
