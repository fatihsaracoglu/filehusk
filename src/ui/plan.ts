import { Cipher, FILE_EXTENSION, Kdf, type KdfParams } from '../core/constants';
import { VaultError } from '../core/errors';
import { type HeaderSummary, validateKdfParams } from '../core/header';
import type { Layout } from '../core/jobs';
import { BLOB_WARN_BYTES, type OutputTier } from '../io/capabilities';
import { defaultArchiveName, type Selection, totals } from '../io/selection';
import { errorText, LANGUAGES, msg } from '../i18n';
import type { Credential, What } from '../i18n/en';
import { formatBinary, formatBytes } from './format';
import { parseKey } from './rawkey';

export type KeyMode = 'passphrase' | 'keyfile' | 'both' | 'random';

export interface EncryptSettings {
  readonly keyMode: KeyMode;
  readonly layout: Layout;
  readonly encryptNames: boolean;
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
  readonly rawKey: string;
}

export const EMPTY_SECRETS: Secrets = { passphrase: '', confirm: '', keyFile: null, rawKey: '' };

export const hasSecrets = (s: Secrets): boolean => s.passphrase !== '' || s.confirm !== '' || s.keyFile !== null || s.rawKey !== '';

export type VaultInfo =
  | { readonly state: 'ok'; readonly summary: HeaderSummary }
  | { readonly state: 'error'; readonly error: VaultError };

export type Field = 'files' | 'passphrase' | 'confirm' | 'keyFile' | 'rawKey' | 'archiveName' | 'kdf';

export interface Problem {
  readonly field: Field;
  readonly message: string;
}

export interface Plan {
  readonly sentence: string;
  readonly problems: readonly Problem[];
  readonly warnings: readonly string[];
  readonly tooBig: boolean;
  readonly where: string;
  readonly outputs: number;
  readonly subfolder: string | null;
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
      return msg.kdf.argon2id(formatBinary(k.p1 * 1024), k.p2);
    case Kdf.Scrypt:
      return msg.kdf.scrypt(k.p1, formatBinary(128 * k.p2 * 2 ** k.p1));
    case Kdf.Pbkdf2Sha256:
      return msg.kdf.pbkdf2(k.p1);
    default:
      return msg.kdf.none;
  }
}

export function kdfProblem(k: KdfParams): string | null {
  try {
    validateKdfParams(k);
    return null;
  } catch (e) {
    return e instanceof VaultError ? errorText(e) : msg.plan.badKdf;
  }
}

export function effectiveArchiveName(sel: Selection, s: EncryptSettings): string {
  return s.archiveName.trim() || (defaultArchiveName(sel) ?? msg.names.archive);
}

function hasFolders(sel: Selection): boolean {
  for (const p of sel.files.keys()) if (p.includes('/')) return true;
  return sel.emptyDirs.size > 0;
}

function whatIn(sel: Selection): What {
  const t = totals(sel);
  const only = t.files === 1 && t.emptyDirs === 0 ? [...sel.files.values()][0]! : null;
  return { name: only ? only.path.split('/').pop()! : null, files: t.files, emptyDirs: t.emptyDirs, size: formatBytes(t.bytes) };
}

const isTooBig = (tier: OutputTier, bytes: number) => tier === 'blob-download' && bytes > BLOB_WARN_BYTES;

export function planEncrypt(sel: Selection, s: EncryptSettings, secrets: Secrets, tier: OutputTier): Plan {
  const problems: Problem[] = [];
  const warnings: string[] = [];
  const t = totals(sel);
  const nothing = t.files === 0 && t.emptyDirs === 0;
  if (nothing) problems.push({ field: 'files', message: msg.plan.addToEncrypt });

  if (usesPassphrase(s.keyMode)) {
    if (!secrets.passphrase) problems.push({ field: 'passphrase', message: msg.plan.enterNewPassphrase });
    else if (secrets.confirm !== secrets.passphrase) {
      problems.push({
        field: 'confirm',
        message: secrets.confirm ? msg.plan.passphraseMismatch : msg.plan.confirmPassphrase,
      });
    }
    const k = kdfProblem(s.kdf);
    if (k) problems.push({ field: 'kdf', message: k });
  }
  if (usesKeyFile(s.keyMode)) {
    if (!secrets.keyFile) problems.push({ field: 'keyFile', message: msg.plan.chooseNewKeyFile });
    else if (secrets.keyFile.size === 0) problems.push({ field: 'keyFile', message: msg.plan.newKeyFileEmpty });
  }

  const name = effectiveArchiveName(sel, s);
  if (s.layout === 'archive') {
    if (/[/\\]/.test(name)) problems.push({ field: 'archiveName', message: msg.plan.archiveNameSlash });
  }

  const single = s.layout === 'archive' || (t.files === 1 && t.emptyDirs === 0);
  const outputs = s.layout === 'archive' ? 1 : t.files;
  const onlyFile = t.files === 1 ? [...sel.files.values()][0]!.path.split('/').pop()! : null;
  const singleName = s.layout === 'archive' ? `${name}${FILE_EXTENSION}` : single && onlyFile ? `${onlyFile}${FILE_EXTENSION}` : null;
  const subfolder = single ? null : `${name === msg.names.archive ? msg.names.encryptedFiles : name}${msg.names.encryptedSuffix}`;

  const where = whereEncrypt(tier, outputs, subfolder);
  let sentence: string;
  if (nothing) sentence = msg.plan.addToEncrypt;
  else {
    const what = whatIn(sel);
    const cipher = cipherName(s.cipher);
    const job =
      s.layout === 'archive'
        ? msg.plan.encryptArchive(what, singleName!, cipher, s.compression)
        : single
          ? msg.plan.encryptOne(what, singleName!, cipher, s.compression)
          : msg.plan.encryptEach(what, s.encryptNames, cipher, s.compression);
    const keyFile = secrets.keyFile?.name ?? null;
    const key = {
      passphrase: () => msg.plan.fromPassphrase(kdfName(s.kdf)),
      keyfile: () => msg.plan.fromKeyFile(keyFile),
      both: () => msg.plan.fromBoth(kdfName(s.kdf), keyFile),
      random: () => msg.plan.fromRandom,
    }[s.keyMode]();
    sentence = `${job} ${key} ${where}`;
  }

  if (s.layout === 'per-file' && !single) {
    warnings.push(
      s.encryptNames
        ? msg.plan.leaksSizes
        : msg.plan.leaksNames,
    );
    if (tier !== 'filesystem' && hasFolders(sel)) {
      warnings.push(msg.plan.losesFolders);
    }
    if (s.encryptNames && t.emptyDirs) {
      warnings.push(msg.plan.losesEmptyFolders(t.emptyDirs));
    }
  }
  const tooBig = isTooBig(tier, t.bytes);
  if (tooBig) warnings.push(msg.plan.tooBig(formatBytes(t.bytes)));

  return { sentence, problems, warnings, tooBig, where, outputs, subfolder, singleName };
}

function whereEncrypt(tier: OutputTier, outputs: number, subfolder: string | null): string {
  if (tier === 'filesystem') {
    return subfolder ? msg.plan.filesIntoFolder(subfolder) : msg.plan.chooseWhere;
  }
  return msg.plan.downloads(outputs, tier === 'stream-download');
}

export interface Needs {
  readonly passphrase: number;
  readonly keyFile: number;
  readonly rawKey: number;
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
  if (tops.size !== 1) return msg.names.decryptedFiles;
  let base = [...tops][0]!;
  if (base.toLowerCase().endsWith(FILE_EXTENSION)) base = base.slice(0, -FILE_EXTENSION.length);
  // The folder may have been made while another language was chosen.
  for (const l of Object.values(LANGUAGES)) {
    const suffix = l.messages.names.encryptedSuffix;
    if (base.endsWith(suffix)) base = base.slice(0, -suffix.length);
  }
  return `${base || msg.names.decryptedFiles}${msg.names.decryptedSuffix}`;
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

  if (t.files === 0) problems.push({ field: 'files', message: msg.plan.addToDecrypt });
  else if (bad.length) {
    problems.push({
      field: 'files',
      message: bad.length === 1 ? msg.plan.unreadableOne(bad[0]!) : msg.plan.unreadableMany(bad.length),
    });
  } else if (pending) problems.push({ field: 'files', message: msg.unlock.reading });

  if (n.passphrase && !secrets.passphrase) problems.push({ field: 'passphrase', message: msg.plan.enterPassphrase });
  if (n.keyFile) {
    if (!secrets.keyFile) problems.push({ field: 'keyFile', message: msg.plan.chooseKeyFile });
    else if (secrets.keyFile.size === 0) problems.push({ field: 'keyFile', message: msg.plan.keyFileEmpty });
  }
  if (n.rawKey) {
    if (!secrets.rawKey.trim()) problems.push({ field: 'rawKey', message: msg.plan.enterRawKey });
    else if (!parseKey(secrets.rawKey)) problems.push({ field: 'rawKey', message: msg.plan.incompleteRawKey });
  }

  const extractInPlace = t.files === 1 && n.archives === 0;
  const subfolder = tier === 'filesystem' && !extractInPlace ? decryptFolderName(sel) : null;

  const where =
    tier !== 'filesystem'
      ? msg.plan.resultsDownload(tier === 'stream-download', n.archives)
      : subfolder
        ? msg.plan.resultsIntoFolder(subfolder)
        : msg.plan.chooseFolder;

  const using: Credential[] = [];
  if (n.passphrase) using.push('passphrase');
  if (n.keyFile) using.push('keyFile');
  if (n.rawKey) using.push('rawKey');
  const sentence = t.files === 0 ? msg.plan.addToDecrypt : `${msg.plan.decrypt(whatIn(sel), using)} ${where}`;
  const tooBig = isTooBig(tier, t.bytes);
  if (tooBig) warnings.push(msg.plan.tooBig(formatBytes(t.bytes)));

  return { sentence, problems, warnings, tooBig, where, outputs: t.files, subfolder, singleName: null };
}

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
