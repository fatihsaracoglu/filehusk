/**
 * Pure planning for the workbench: checks the inputs and writes the
 * "what will happen" sentence. No DOM, so it is unit-tested directly.
 */
import { Cipher, FILE_EXTENSION, Kdf, type KdfParams } from '../core/constants';
import { VaultError } from '../core/errors';
import { type HeaderSummary, validateKdfParams } from '../core/header';
import type { Layout } from '../core/jobs';
import { BLOB_WARN_BYTES, type OutputTier } from '../io/capabilities';
import { defaultArchiveName, type Selection, totals } from '../io/selection';
import { formatBinary, formatBytes, int, plural } from './format';
import { parseKey } from './rawkey';

export type KeyMode = 'passphrase' | 'keyfile' | 'both' | 'random';

export interface EncryptSettings {
  readonly keyMode: KeyMode;
  readonly layout: Layout;
  readonly encryptNames: boolean;
  /** Empty: use the suggested name. */
  readonly archiveName: string;
  readonly cipher: Cipher;
  readonly kdf: KdfParams;
  readonly chunkLog2: number;
  readonly compression: boolean;
  readonly keepTimestamps: boolean;
}

export interface Secrets {
  readonly passphrase: string;
  readonly confirm: string;
  readonly keyFile: File | null;
  /** Decrypt only: a generated key typed or pasted back in. */
  readonly rawKey: string;
}

export const EMPTY_SECRETS: Secrets = { passphrase: '', confirm: '', keyFile: null, rawKey: '' };

export type VaultInfo =
  | { readonly state: 'ok'; readonly summary: HeaderSummary }
  | { readonly state: 'error'; readonly code: string; readonly message: string };

export type Field = 'files' | 'passphrase' | 'confirm' | 'keyFile' | 'rawKey' | 'archiveName' | 'kdf';

export interface Problem {
  readonly field: Field;
  readonly message: string;
}

export interface Plan {
  readonly sentence: string;
  readonly problems: readonly Problem[];
  readonly warnings: readonly string[];
  /** Where the results go, in one sentence. */
  readonly where: string;
  /** Number of output files (encrypt) or vaults (decrypt). */
  readonly outputs: number;
  /** Name of the new folder results go into, if any. */
  readonly subfolder: string | null;
  /** Suggested name when there is exactly one output file. */
  readonly singleName: string | null;
}

export const usesPassphrase = (m: KeyMode) => m === 'passphrase' || m === 'both';
export const usesKeyFile = (m: KeyMode) => m === 'keyfile' || m === 'both';

export function cipherName(c: Cipher): string {
  return c === Cipher.Aes256Gcm ? 'AES-256-GCM' : 'XChaCha20-Poly1305';
}

export function kdfName(k: KdfParams): string {
  switch (k.kdf) {
    case Kdf.Argon2id:
      return `Argon2id (${formatBinary(k.p1 * 1024)}, ${plural(k.p2, 'pass', 'passes')})`;
    case Kdf.Scrypt:
      return `scrypt (N = 2^${k.p1}, ${formatBinary(128 * k.p2 * 2 ** k.p1)})`;
    case Kdf.Pbkdf2Sha256:
      return `PBKDF2-SHA-256 (${int.format(k.p1)} iterations)`;
    default:
      return 'no key derivation';
  }
}

export function kdfProblem(k: KdfParams): string | null {
  try {
    validateKdfParams(k);
    return null;
  } catch (e) {
    return e instanceof VaultError ? e.message : 'These key derivation settings are not allowed.';
  }
}

export function effectiveArchiveName(sel: Selection, s: EncryptSettings): string {
  return s.archiveName.trim() || defaultArchiveName(sel);
}

function hasFolders(sel: Selection): boolean {
  for (const p of sel.files.keys()) if (p.includes('/')) return true;
  return sel.emptyDirs.size > 0;
}

function listWhat(sel: Selection): string {
  const t = totals(sel);
  if (t.files === 1 && t.emptyDirs === 0) {
    const only = [...sel.files.values()][0]!;
    return `${only.path.split('/').pop()} (${formatBytes(t.bytes)})`;
  }
  const dirs = t.emptyDirs ? ` and ${plural(t.emptyDirs, 'empty folder')}` : '';
  return `${plural(t.files, 'file')}${dirs} (${formatBytes(t.bytes)})`;
}

function blobWarning(tier: OutputTier, bytes: number): string | null {
  return tier === 'blob-download' && bytes > BLOB_WARN_BYTES
    ? `This is ${formatBytes(bytes)}, and this browser has to hold the result in memory before it can download, so it may fail. Chrome or Edge can stream any size.`
    : null;
}

// ---------- encrypt ----------

export function planEncrypt(sel: Selection, s: EncryptSettings, secrets: Secrets, tier: OutputTier): Plan {
  const problems: Problem[] = [];
  const warnings: string[] = [];
  const t = totals(sel);
  const nothing = t.files === 0 && t.emptyDirs === 0;
  if (nothing) problems.push({ field: 'files', message: 'Add files or a folder to encrypt.' });

  if (usesPassphrase(s.keyMode)) {
    if (!secrets.passphrase) problems.push({ field: 'passphrase', message: 'Enter a passphrase.' });
    else if (secrets.confirm !== secrets.passphrase) {
      problems.push({
        field: 'confirm',
        message: secrets.confirm ? "The two passphrases don't match." : 'Type the passphrase again to confirm it.',
      });
    }
    const k = kdfProblem(s.kdf);
    if (k) problems.push({ field: 'kdf', message: k });
  }
  if (usesKeyFile(s.keyMode)) {
    if (!secrets.keyFile) problems.push({ field: 'keyFile', message: 'Choose a key file.' });
    else if (secrets.keyFile.size === 0) problems.push({ field: 'keyFile', message: 'The key file is empty. Choose a file with something in it.' });
  }

  const name = effectiveArchiveName(sel, s);
  if (s.layout === 'archive') {
    if (/[/\\]/.test(name)) problems.push({ field: 'archiveName', message: 'The archive name can’t contain / or \\.' });
  }

  const single = s.layout === 'archive' || (t.files === 1 && t.emptyDirs === 0);
  const outputs = s.layout === 'archive' ? 1 : t.files;
  const onlyFile = t.files === 1 ? [...sel.files.values()][0]!.path.split('/').pop()! : null;
  const singleName = s.layout === 'archive' ? `${name}${FILE_EXTENSION}` : single && onlyFile ? `${onlyFile}${FILE_EXTENSION}` : null;
  const subfolder = single ? null : `${name === 'archive' ? 'Encrypted files' : name} (encrypted)`;

  const where = whereEncrypt(tier, outputs, subfolder);
  let sentence: string;
  if (nothing) sentence = 'Add files or a folder to encrypt.';
  else if (s.layout === 'archive') sentence = `Encrypts ${listWhat(sel)} into one archive, ${singleName},`;
  else if (single) sentence = `Encrypts ${listWhat(sel)} into ${singleName},`;
  else sentence = `Encrypts ${listWhat(sel)} one by one, ${s.encryptNames ? 'hiding their names' : 'keeping their names'},`;
  if (!nothing) {
    sentence += ` with ${cipherName(s.cipher)}${s.compression ? ' after compressing' : ''}. `;
    // Key
    const kf = secrets.keyFile ? `the key file ${secrets.keyFile.name}` : 'a key file';
    sentence +=
      s.keyMode === 'passphrase'
        ? `The key comes from your passphrase through ${kdfName(s.kdf)}. `
        : s.keyMode === 'keyfile'
          ? `The key comes from ${kf}. `
          : s.keyMode === 'both'
            ? `The key needs both your passphrase (through ${kdfName(s.kdf)}) and ${kf}. `
            : 'A new random key is made and shown to you once before it starts. ';
    sentence += where;
  }

  if (s.layout === 'per-file' && !single) {
    warnings.push(
      s.encryptNames
        ? 'Anyone who can see the encrypted files can still see how many there are and roughly how big each one is.'
        : 'Anyone who can see the encrypted files can still see their names, the folder structure and roughly how big each one is.',
    );
    if (tier !== 'filesystem' && hasFolders(sel)) {
      warnings.push('This browser can’t save folders, so the folder structure is lost. Choose “One archive” to keep it.');
    }
    if (s.encryptNames && t.emptyDirs) {
      warnings.push(`${plural(t.emptyDirs, 'empty folder')} can’t be kept when names are hidden.`);
    }
  }
  const bw = blobWarning(tier, t.bytes);
  if (bw) warnings.push(bw);

  return { sentence: sentence.trim(), problems, warnings, where, outputs, subfolder, singleName };
}

function whereEncrypt(tier: OutputTier, outputs: number, subfolder: string | null): string {
  if (tier === 'filesystem') {
    return subfolder ? `You choose a folder, and the files go into a new folder “${subfolder}” inside it.` : 'You choose where to save it.';
  }
  const many = outputs > 1 ? `Each of the ${int.format(outputs)} files downloads separately` : 'It downloads';
  return tier === 'stream-download' ? `${many} to your Downloads folder.` : `${many} when everything is finished.`;
}

// ---------- decrypt ----------

export interface Needs {
  readonly passphrase: number;
  readonly keyFile: number;
  readonly rawKey: number;
  /** Vaults whose header was read. */
  readonly known: number;
  readonly archives: number;
}

export function needsOf(sel: Selection, info: ReadonlyMap<Blob, VaultInfo>): Needs {
  let passphrase = 0;
  let keyFile = 0;
  let rawKey = 0;
  let known = 0;
  let archives = 0;
  for (const f of sel.files.values()) {
    const i = info.get(f.file);
    if (i?.state !== 'ok') continue;
    known++;
    if (i.summary.needsPassphrase) passphrase++;
    if (i.summary.needsKeyFile) keyFile++;
    if (i.summary.needsRawKey) rawKey++;
    if (i.summary.mode === 'archive') archives++;
  }
  return { passphrase, keyFile, rawKey, known, archives };
}

export function decryptFolderName(sel: Selection): string {
  const tops = new Set<string>();
  for (const p of sel.files.keys()) tops.add(p.split('/')[0]!);
  if (tops.size !== 1) return 'Decrypted files';
  let base = [...tops][0]!;
  if (base.toLowerCase().endsWith(FILE_EXTENSION)) base = base.slice(0, -FILE_EXTENSION.length);
  base = base.replace(/ \(encrypted\)$/, '');
  return `${base || 'Decrypted files'} (decrypted)`;
}

export function planDecrypt(sel: Selection, secrets: Secrets, info: ReadonlyMap<Blob, VaultInfo>, tier: OutputTier): Plan {
  const problems: Problem[] = [];
  const warnings: string[] = [];
  const t = totals(sel);
  const n = needsOf(sel, info);
  let pending = 0;
  const bad: string[] = [];
  for (const f of sel.files.values()) {
    const i = info.get(f.file);
    if (!i) pending++;
    else if (i.state === 'error') bad.push(f.path);
  }

  if (t.files === 0) problems.push({ field: 'files', message: 'Add .filehusk files to decrypt.' });
  else if (bad.length) {
    problems.push({
      field: 'files',
      message: bad.length === 1 ? `${bad[0]} can’t be decrypted. Remove it to continue.` : `${int.format(bad.length)} files can’t be decrypted. Remove them to continue.`,
    });
  } else if (pending) problems.push({ field: 'files', message: 'Reading the file headers…' });

  if (n.passphrase && !secrets.passphrase) problems.push({ field: 'passphrase', message: 'Enter the passphrase.' });
  if (n.keyFile) {
    if (!secrets.keyFile) problems.push({ field: 'keyFile', message: 'Choose the key file.' });
    else if (secrets.keyFile.size === 0) problems.push({ field: 'keyFile', message: 'The key file is empty, so it can’t be the right one.' });
  }
  if (n.rawKey) {
    if (!secrets.rawKey.trim()) problems.push({ field: 'rawKey', message: 'Enter the key that was shown when these files were encrypted.' });
    else if (!parseKey(secrets.rawKey)) problems.push({ field: 'rawKey', message: 'That isn’t a complete key. It should be 43 characters (or 64 hex digits).' });
  }

  const extractInPlace = t.files === 1 && n.archives === 0;
  const subfolder = tier === 'filesystem' && !extractInPlace ? decryptFolderName(sel) : null;

  let where: string;
  if (tier === 'filesystem') {
    where = subfolder ? `You choose a folder, and the results go into a new folder “${subfolder}” inside it.` : 'You choose a folder to save it in.';
  } else {
    where = tier === 'stream-download' ? 'Results download to your Downloads folder' : 'Results download when everything is finished';
    where += n.archives ? `; ${n.archives === 1 ? 'the archive arrives' : 'archives arrive'} as a .tar file, because this browser can’t save folders.` : '.';
  }

  let sentence: string;
  if (t.files === 0) sentence = 'Add .filehusk files to decrypt.';
  else {
    const what = t.files === 1 ? `${[...sel.files.values()][0]!.path.split('/').pop()} (${formatBytes(t.bytes)})` : `${plural(t.files, 'file')} (${formatBytes(t.bytes)})`;
    sentence = `Decrypts ${what}`;
    const creds = [n.passphrase && 'your passphrase', n.keyFile && 'the key file', n.rawKey && 'the generated key'].filter(Boolean) as string[];
    sentence += creds.length ? ` using ${creds.join(' and ')}. ` : '. ';
    sentence += where;
  }
  const bw = blobWarning(tier, t.bytes);
  if (bw) warnings.push(bw);

  return { sentence, problems, warnings, where, outputs: t.files, subfolder, singleName: null };
}

/** Defaults: Argon2id at the spec's parameters, AES-256-GCM, 1 MiB chunks, one archive. */
export const DEFAULT_ENCRYPT: EncryptSettings = {
  keyMode: 'passphrase',
  layout: 'archive',
  encryptNames: true,
  archiveName: '',
  cipher: Cipher.Aes256Gcm,
  kdf: { kdf: Kdf.Argon2id, p1: 65_536, p2: 3, p3: 1 },
  chunkLog2: 20,
  compression: false,
  keepTimestamps: true,
};
