import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { Cipher, Kdf } from '../src/core/constants';
import { VaultError } from '../src/core/errors';
import type { HeaderSummary } from '../src/core/header';
import { addPicked, emptySelection, type Selection } from '../src/io/selection';
import { EFF_WORDS, generatePassphrase, parseWordlist, uniformIndex } from '../src/ui/diceware';
import { formatBinary, formatBytes, formatDuration, formatPercent } from '../src/ui/format';
import { DEFAULT_ENCRYPT, decryptFolderName, EMPTY_SECRETS, needsOf, planDecrypt, planEncrypt, type VaultInfo } from '../src/ui/plan';
import { encodeKey, parseKey } from '../src/ui/rawkey';

const WORDLIST = new URL('../src/ui/assets/eff_large_wordlist.txt', import.meta.url);

const sel = (paths: [string, number][], emptyDirs: string[] = []): Selection =>
  addPicked(emptySelection, {
    files: paths.map(([p, n]) => ({ path: p, file: new File([new Uint8Array(n)], p.split('/').pop()!) })),
    emptyDirs,
  }).selection;

const pass = { ...EMPTY_SECRETS, passphrase: 'a long enough passphrase', confirm: 'a long enough passphrase' };

describe('format', () => {
  it.each([
    [0, '0 B'],
    [999, '999 B'],
    [1000, '1.0 kB'],
    [182_000, '182 kB'],
    [999_960, '1.0 MB'],
    [48_200_000, '48.2 MB'],
    [10e9, '10.0 GB'],
  ])('formatBytes(%d) = %s', (n, s) => expect(formatBytes(n)).toBe(s));
  it('binary units for chunk sizes and KDF memory', () => {
    expect(formatBinary(65_536)).toBe('64 KiB');
    expect(formatBinary(2 ** 20)).toBe('1 MiB');
    expect(formatBinary(64 * 2 ** 20)).toBe('64 MiB');
    expect(formatBinary(2 ** 30)).toBe('1 GiB');
  });
  it('durations and percent', () => {
    expect(formatDuration(7.4)).toBe('0:07');
    expect(formatDuration(245)).toBe('4:05');
    expect(formatDuration(3723)).toBe('1:02:03');
    expect(formatPercent(0.999)).toBe('99%');
    expect(formatPercent(2)).toBe('100%');
  });
});

describe('diceware', () => {
  const text = readFileSync(WORDLIST, 'utf8');
  it('the bundled list is the published EFF large list', () => {
    // SHA-256 of https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
    expect(createHash('sha256').update(text).digest('hex')).toBe('addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e');
    expect(parseWordlist(text)).toHaveLength(EFF_WORDS);
  });
  it('rejects a damaged list', () => {
    expect(() => parseWordlist(text.replace('abacus', 'Abacus'))).toThrow();
    expect(() => parseWordlist(text.split('\n').slice(1).join('\n'))).toThrow();
  });
  it('uniformIndex rejects the biased tail', () => {
    const limit = Math.floor(2 ** 32 / 7776) * 7776;
    const seq = [limit, limit + 5, 7777];
    let i = 0;
    const fill = (b: Uint32Array<ArrayBuffer>) => ((b[0] = seq[i++]!), b);
    expect(uniformIndex(7776, fill)).toBe(1);
    expect(i).toBe(3);
  });
  it('generates six words with exact entropy', () => {
    const g = generatePassphrase(parseWordlist(text));
    expect(g.phrase.split(' ')).toHaveLength(6);
    expect(g.bits).toBeCloseTo(77.55, 2);
  });
});

describe('raw key text', () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i * 7);
  it('round-trips as base64url and hex', () => {
    const t = encodeKey(key);
    expect(t).toHaveLength(43);
    expect(parseKey(t)).toEqual(key);
    expect(parseKey(` ${t.slice(0, 20)}\n${t.slice(20)} `)).toEqual(key);
    expect(parseKey(Buffer.from(key).toString('hex'))).toEqual(key);
  });
  it('rejects anything else, including non-canonical base64url', () => {
    const t = encodeKey(key);
    expect(parseKey(t.slice(0, 42))).toBeNull();
    expect(parseKey(`${t}A`)).toBeNull();
    expect(parseKey(t.replace(/.$/, (c) => String.fromCharCode(c.charCodeAt(0) + 1)))).toBeNull();
    expect(parseKey('zz'.repeat(32))).toBeNull();
  });
});

describe('planEncrypt', () => {
  it('asks for files, then a passphrase, then a matching confirmation', () => {
    expect(planEncrypt(emptySelection, DEFAULT_ENCRYPT, EMPTY_SECRETS, 'filesystem').problems.map((p) => p.field)).toEqual(['files', 'passphrase']);
    const s = sel([['a.txt', 3]]);
    expect(planEncrypt(s, DEFAULT_ENCRYPT, { ...EMPTY_SECRETS, passphrase: 'x' }, 'filesystem').problems[0]?.message).toMatch(/again to confirm/);
    expect(planEncrypt(s, DEFAULT_ENCRYPT, { ...EMPTY_SECRETS, passphrase: 'x', confirm: 'y' }, 'filesystem').problems[0]?.message).toMatch(/don't match/);
    expect(planEncrypt(s, DEFAULT_ENCRYPT, pass, 'filesystem').problems).toEqual([]);
  });

  it('describes an archive job in one sentence', () => {
    const p = planEncrypt(sel([['Taxes/2024/a.pdf', 1_000_000], ['Taxes/notes.txt', 500]]), DEFAULT_ENCRYPT, pass, 'filesystem');
    expect(p.sentence).toBe(
      'Encrypts 2 files (1.0 MB) into one archive, Taxes.filehusk, with AES-256-GCM. The key comes from your passphrase through Argon2id (64 MiB, 3 passes). You choose where to save it.',
    );
    expect(p.singleName).toBe('Taxes.filehusk');
    expect(p.subfolder).toBeNull();
    expect(p.warnings).toEqual([]);
  });

  it('per-file mode names the leak, and the lost folders on download-only browsers', () => {
    const s = sel([['Taxes/2024/a.pdf', 10], ['Taxes/b.pdf', 10]], ['Taxes/empty']);
    const hidden = planEncrypt(s, { ...DEFAULT_ENCRYPT, layout: 'per-file' }, pass, 'stream-download');
    expect(hidden.sentence).toContain('one by one, hiding their names');
    expect(hidden.sentence).toContain('Each of the 2 files downloads separately');
    expect(hidden.warnings.join(' ')).toMatch(/how many there are and roughly how big/);
    expect(hidden.warnings.join(' ')).toMatch(/can’t save folders/);
    expect(hidden.warnings.join(' ')).toMatch(/1 empty folder can’t be kept/);
    const shown = planEncrypt(s, { ...DEFAULT_ENCRYPT, layout: 'per-file', encryptNames: false }, pass, 'filesystem');
    expect(shown.warnings[0]).toMatch(/their names, the folder structure/);
    expect(shown.subfolder).toBe('Taxes (encrypted)');
  });

  it('key file and random key modes', () => {
    const s = sel([['a.txt', 3]]);
    const kf = { ...DEFAULT_ENCRYPT, keyMode: 'keyfile' as const };
    expect(planEncrypt(s, kf, EMPTY_SECRETS, 'filesystem').problems.map((p) => p.field)).toEqual(['keyFile']);
    const empty = new File([], 'empty.bin');
    expect(planEncrypt(s, kf, { ...EMPTY_SECRETS, keyFile: empty }, 'filesystem').problems[0]?.message).toMatch(/empty/);
    const ok = planEncrypt(s, kf, { ...EMPTY_SECRETS, keyFile: new File(['k'], 'photo.jpg') }, 'filesystem');
    expect(ok.problems).toEqual([]);
    expect(ok.sentence).toContain('The key comes from the key file photo.jpg.');
    const rnd = planEncrypt(s, { ...DEFAULT_ENCRYPT, keyMode: 'random' }, EMPTY_SECRETS, 'filesystem');
    expect(rnd.problems).toEqual([]);
    expect(rnd.sentence).toContain('shown to you once');
  });

  it('KDF floors come from the format rules', () => {
    const s = sel([['a.txt', 3]]);
    const low = planEncrypt(s, { ...DEFAULT_ENCRYPT, kdf: { kdf: Kdf.Argon2id, p1: 8192, p2: 3, p3: 1 } }, pass, 'filesystem');
    expect(low.problems.map((p) => p.field)).toEqual(['kdf']);
    const pb = planEncrypt(s, { ...DEFAULT_ENCRYPT, cipher: Cipher.XChaCha20Poly1305, kdf: { kdf: Kdf.Pbkdf2Sha256, p1: 600_000, p2: 0, p3: 0 } }, pass, 'filesystem');
    expect(pb.problems).toEqual([]);
    expect(pb.sentence).toContain('XChaCha20-Poly1305');
    expect(pb.sentence).toContain('PBKDF2-SHA-256 (600,000 iterations)');
  });

  it('warns before holding more than 1 GB in memory', () => {
    const big = { ...sel([['a.bin', 1]]) };
    const huge: Selection = { ...big, files: new Map([['a.bin', { ...[...big.files.values()][0]!, size: 2e9 }]]) };
    expect(planEncrypt(huge, DEFAULT_ENCRYPT, pass, 'blob-download').warnings[0]).toMatch(/2.0 GB.*memory/);
    expect(planEncrypt(huge, DEFAULT_ENCRYPT, pass, 'filesystem').warnings).toEqual([]);
  });

  it('rejects slashes in the archive name', () => {
    const p = planEncrypt(sel([['a.txt', 3]]), { ...DEFAULT_ENCRYPT, archiveName: 'a/b' }, pass, 'filesystem');
    expect(p.problems.map((x) => x.field)).toEqual(['archiveName']);
  });
});

describe('planDecrypt', () => {
  const summary = (o: Partial<HeaderSummary>): VaultInfo => ({
    state: 'ok',
    summary: {
      mode: 'file',
      cipher: 'AES-256-GCM',
      kdf: { kdf: Kdf.None, p1: 0, p2: 0, p3: 0 },
      needsPassphrase: false,
      needsKeyFile: false,
      needsRawKey: false,
      chunkSize: 2 ** 20,
      compressed: false,
      ...o,
    },
  });

  it('asks only for what the headers need', () => {
    const s = sel([['a.filehusk', 200], ['b.filehusk', 200]]);
    const [a, b] = [...s.files.values()];
    const info = new Map<Blob, VaultInfo>([
      [a!.file, summary({ needsPassphrase: true, mode: 'archive' })],
      [b!.file, summary({ needsRawKey: true })],
    ]);
    const n = needsOf(s, info);
    expect(n).toMatchObject({ passphrase: 1, rawKey: 1, keyFile: 0, known: 2, archives: 1 });
    const p = planDecrypt(s, EMPTY_SECRETS, info, 'filesystem');
    expect(p.problems.map((x) => x.field)).toEqual(['passphrase', 'rawKey']);
    expect(p.sentence).toContain('using your passphrase and the generated key');
    expect(p.subfolder).toBe('Decrypted files');
  });

  it('waits for headers and blocks on unreadable files', () => {
    const s = sel([['a.filehusk', 200], ['b.txt', 5]]);
    const [a, b] = [...s.files.values()];
    expect(planDecrypt(s, EMPTY_SECRETS, new Map(), 'filesystem').problems[0]?.message).toMatch(/Reading/);
    const info = new Map<Blob, VaultInfo>([
      [a!.file, summary({})],
      [b!.file, { state: 'error', error: new VaultError('NOT_A_VAULT', ['notVault']) }],
    ]);
    expect(planDecrypt(s, EMPTY_SECRETS, info, 'filesystem').problems[0]?.message).toBe('b.txt can’t be decrypted. Remove it to continue.');
  });

  it('archives arrive as .tar on download-only browsers', () => {
    const s = sel([['Taxes.filehusk', 200]]);
    const info = new Map<Blob, VaultInfo>([[[...s.files.values()][0]!.file, summary({ mode: 'archive', needsPassphrase: true })]]);
    const p = planDecrypt(s, { ...EMPTY_SECRETS, passphrase: 'x' }, info, 'stream-download');
    expect(p.problems).toEqual([]);
    expect(p.where).toContain('the archive arrives as a .tar file');
    expect(planDecrypt(s, { ...EMPTY_SECRETS, passphrase: 'x' }, info, 'filesystem').subfolder).toBe('Taxes (decrypted)');
  });

  it('folder names for decrypted output', () => {
    expect(decryptFolderName(sel([['Taxes (encrypted)/ab/x.filehusk', 1]]))).toBe('Taxes (decrypted)');
    expect(decryptFolderName(sel([['a.filehusk', 1], ['b.filehusk', 1]]))).toBe('Decrypted files');
  });
});
