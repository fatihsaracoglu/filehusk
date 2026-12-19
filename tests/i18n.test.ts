import { translations } from '@zxcvbn-ts/language-en';
import { afterEach, describe, expect, it } from 'vitest';
import { Kdf } from '../src/core/constants';
import { ERROR_TEXT } from '../src/core/error-text';
import { VaultError } from '../src/core/errors';
import { errorText, LANGUAGES, matchLanguage, setLanguage } from '../src/i18n';
import { en } from '../src/i18n/en';
import { addPicked, emptySelection } from '../src/io/selection';
import { formatBytes, formatDecimal, formatPercent, formatTime } from '../src/ui/format';
import { DEFAULT_ENCRYPT, decryptFolderName, EMPTY_SECRETS, kdfProblem, planEncrypt } from '../src/ui/plan';
import { describeJob, type FinishedJob } from '../src/ui/record';

afterEach(() => setLanguage('en'));

const languages = Object.entries(LANGUAGES);
const pick = (...paths: string[]) =>
  addPicked(emptySelection, { files: paths.map((path) => ({ path, file: new File([new Uint8Array(500)], path) })), emptyDirs: [] }).selection;

function leaves(o: object, at = ''): [string, unknown][] {
  return Object.entries(o).flatMap(([k, v]) => (v && typeof v === 'object' ? leaves(v, `${at}${k}.`) : [[`${at}${k}`, v] as [string, unknown]]));
}

describe('languages', () => {
  it('follows the browser, region or not, and falls back to English', () => {
    expect(matchLanguage(['tr-TR', 'en-US'])).toBe('tr');
    expect(matchLanguage(['de-DE', 'tr'])).toBe('tr');
    expect(matchLanguage(['en-GB', 'tr'])).toBe('en');
    expect(matchLanguage(['de', 'constructor', ''])).toBe('en');
    expect(matchLanguage([])).toBe('en');
  });

  it.each(languages)('%s has every text, and none is empty', (_code, l) => {
    const keys = (m: object) => leaves(m).map(([k]) => k).sort();
    expect(keys(l.messages)).toEqual(keys(en));
    for (const [key, text] of leaves(l.messages)) if (typeof text === 'string') expect(text.trim(), key).not.toBe('');
  });

  it('has a text for every zxcvbn message', () => {
    expect(Object.keys(en.strength.warnings).sort()).toEqual(Object.keys(translations.warnings).sort());
    expect(Object.keys(en.strength.suggestions).sort()).toEqual(Object.keys(translations.suggestions).sort());
  });

  it.each(languages)('%s fills in the details of every error', (_code, l) => {
    const d = { chunk: 2, total: 9 };
    const filled = [
      l.messages.errors.chunkFailed(d),
      l.messages.errors.truncatedIn(d),
      l.messages.errors.truncatedAfter(d),
      l.messages.errors.trailingData(d),
    ];
    for (const s of filled) expect(s).toMatch(/3.*9|9.*3/);
    expect(l.messages.errors.chunkFailed({ chunk: 2 })).toMatch(/3/);
    for (const p of ['empty', 'long', 'absolute', 'drive', 'nul', 'backslash', 'unicode', 'segment', 'dots'] as const) {
      expect(l.messages.errors.unsafePath(p)).not.toMatch(/undefined/);
    }
    for (const p of ['mode', 'cipher', 'compression', 'kdf', 'extension'] as const) expect(l.messages.errors.unknownPart(p, 7)).toMatch(/7/);
    expect(l.messages.errors.kdfLimit('scryptMemory', 8, 16, 1024)).toMatch(/8 MiB.*16.*1024/);
  });
});

describe('switching the language', () => {
  it('translates an error that already happened; its English message stays', () => {
    const e = new VaultError('CHUNK_AUTH_FAILED', ['chunkFailed', { chunk: 2, total: 9 }]);
    expect(errorText(e)).toBe(e.message);
    setLanguage('tr');
    expect(errorText(e)).toBe('Dosya değiştirilmiş, kesilmiş veya sonuna veri eklenmiş (9 parçanın 3. parçası doğrulanamadı).');
    expect(e.message).toBe(ERROR_TEXT.chunkFailed({ chunk: 2, total: 9 }));
    expect(kdfProblem({ kdf: Kdf.Argon2id, p1: 8192, p2: 3, p3: 1 })).toMatch(/Argon2id belleği 8192 KiB \(izin verilen 19456–1048576\)/);
  });

  it('formats numbers the local way', () => {
    expect([formatBytes(48_200_000), formatPercent(0.45), formatDecimal(77.55)]).toEqual(['48.2 MB', '45%', '77.6']);
    setLanguage('tr');
    expect([formatBytes(48_200_000), formatPercent(0.45), formatDecimal(77.55)]).toEqual(['48,2 MB', '%45', '77,6']);
    expect(formatTime(new Date(2026, 0, 2, 21, 5, 9))).toBe('21:05:09');
  });

  it('plans a job in Turkish', () => {
    setLanguage('tr');
    const pass = { ...EMPTY_SECRETS, passphrase: 'x', confirm: 'x' };
    const p = planEncrypt(pick('Vergi/a.pdf', 'Vergi/b.pdf'), DEFAULT_ENCRYPT, pass, 'filesystem');
    expect(p.sentence).toBe(
      '2 dosyayı (1,0 kB) AES-256-GCM ile şifreler ve tek bir arşive koyar: Vergi.filehusk. Anahtar, parolanızdan Argon2id (64 MiB, 3 geçiş) ile türetilir. Nereye kaydedileceğini siz seçersiniz.',
    );
    expect(planEncrypt(pick('a', 'b'), { ...DEFAULT_ENCRYPT, layout: 'per-file' }, pass, 'filesystem').subfolder).toBe('Şifreli dosyalar (şifreli)');
  });

  it('recognises folders named in another language', () => {
    expect(decryptFolderName(pick('Vergi (şifreli)/x.filehusk'))).toBe('Vergi (decrypted)');
    setLanguage('tr');
    expect(decryptFolderName(pick('Taxes (encrypted)/x.filehusk'))).toBe('Taxes (çözüldü)');
  });

  it('puts a finished job into words when it is shown', () => {
    const job: FinishedJob = {
      id: 1,
      at: new Date(2026, 0, 2, 9, 5, 0),
      kind: 'decrypt',
      result: {
        succeeded: [0],
        failed: [{ unit: 1, label: 'b.filehusk', error: new VaultError('WRONG_KEY_OR_HEADER_MODIFIED', ['wrongKey']) }],
        notices: [],
        stopped: null,
        report: { written: [] },
      },
      labels: new Map([[0, 'a.filehusk']]),
      done: new Map([[0, { files: 1, bytesOut: 1500 }]]),
      seconds: 3,
      inputFiles: 2,
    };
    const english = describeJob(job);
    expect(english.title).toBe('1 of 2 files decrypted, 1 failed');
    expect(english.rows.map((r) => r.detail)).toEqual(['1.5 kB', ERROR_TEXT.wrongKey]);
    setLanguage('tr');
    const turkish = describeJob(job);
    expect(turkish.title).toBe('2 dosyadan 1 tanesi çözüldü, 1 tanesi başarısız oldu');
    expect(turkish.rows[1]!.detail).toMatch(/^Parola veya anahtar dosyası yanlış/);
  });
});
