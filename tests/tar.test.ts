import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { concat, equalBytes } from '../src/core/bytes';
import { VaultError } from '../src/core/errors';
import { validatePath } from '../src/core/paths';
import { type TarEntryInput, type TarEvent, tarReader, tarWriter } from '../src/core/tar';
import { collect, pattern, pieces } from './helpers';

const file = (path: string, data: Uint8Array, mtime = 1_700_000_000): TarEntryInput => ({
  path,
  type: 'file',
  size: data.length,
  mtime,
  open: () => pieces(data),
});
const dir = (path: string): TarEntryInput => ({ path, type: 'dir', size: 0, mtime: 0 });

interface Extracted {
  type: 'file' | 'dir';
  data?: Uint8Array;
  mtime: number;
}

async function readAll(tar: Uint8Array): Promise<Map<string, Extracted>> {
  const out = new Map<string, Extracted>();
  let cur: { path: string; parts: Uint8Array[]; mtime: number; type: 'file' | 'dir' } | null = null;
  for await (const ev of tarReader(pieces(tar)) as AsyncGenerator<TarEvent>) {
    if (ev.kind === 'entry') cur = { path: ev.path, parts: [], mtime: ev.mtime, type: ev.type };
    else if (ev.kind === 'data') cur!.parts.push(ev.bytes);
    else {
      out.set(cur!.path, {
        type: cur!.type,
        mtime: cur!.mtime,
        ...(cur!.type === 'file' ? { data: concat(...cur!.parts) } : {}),
      });
      cur = null;
    }
  }
  return out;
}

async function expectArchiveError(tar: Uint8Array, code = 'ARCHIVE_INVALID') {
  try {
    await readAll(tar);
  } catch (e) {
    expect(e).toBeInstanceOf(VaultError);
    expect((e as VaultError).code).toBe(code);
    return;
  }
  throw new Error('expected failure');
}

describe('tar round trip', () => {
  it('files, empty files, empty folders, deep folders, Unicode and long names', async () => {
    const deep = Array.from({ length: 60 }, (_, i) => `d${i}`).join('/');
    const longName = 'ü'.repeat(1000) + '.txt'; // 2004 bytes, needs pax
    const entries = [
      dir('empty'),
      dir('photos'),
      dir('photos/日本語'),
      file('photos/日本語/写真 1.jpg', pattern(1500, 1)),
      file('zero.bin', new Uint8Array(0)),
      file('exactly-512.bin', pattern(512, 2)),
      file(`${deep}/leaf.txt`, pattern(3, 3)),
      file(longName, pattern(100, 4)),
      file(`${'a'.repeat(150)}/${'b'.repeat(99)}`, pattern(10, 5)), // fits ustar prefix+name
      file('emoji 🦆/r\u00e9sum\u00e9.pdf', pattern(70_000, 6)),
    ];
    const tar = await collect(tarWriter(entries));
    expect(tar.length % 512).toBe(0);
    const got = await readAll(tar);
    for (const e of entries) {
      const g = got.get(e.path);
      expect(g, e.path).toBeDefined();
      expect(g!.type).toBe(e.type);
      if (e.type === 'file') {
        const want = await collect(pieces((await collect(e.open!() as AsyncIterable<Uint8Array>))));
        expect(equalBytes(g!.data!, want)).toBe(true);
        expect(g!.mtime).toBe(e.mtime);
      }
    }
  });

  it('an empty archive is two zero blocks', async () => {
    const tar = await collect(tarWriter([]));
    expect(tar.length).toBe(1024);
    expect((await readAll(tar)).size).toBe(0);
  });

  it('system tar can list and extract it', async () => {
    const tar = await collect(
      tarWriter([dir('a'), file('a/b.txt', new TextEncoder().encode('hello')), file('c d.txt', pattern(1000))]),
    );
    const tmp = mkdtempSync(join(tmpdir(), 'filehusk-tar-'));
    try {
      writeFileSync(join(tmp, 'x.tar'), tar);
      const listing = execFileSync('tar', ['-tf', 'x.tar'], { cwd: tmp, encoding: 'utf8' });
      expect(listing.split(/\r?\n/).filter(Boolean).sort()).toEqual(['a/', 'a/b.txt', 'c d.txt']);
      execFileSync('tar', ['-xf', 'x.tar'], { cwd: tmp });
      expect(readFileSync(join(tmp, 'a', 'b.txt'), 'utf8')).toBe('hello');
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('writer refuses a file whose size changed', async () => {
    const bad: TarEntryInput = { path: 'x', type: 'file', size: 10, mtime: 0, open: () => pieces(pattern(9)) };
    await expect(collect(tarWriter([bad]))).rejects.toThrow(/changed size/);
  });
});

describe('tar reader rejects', () => {
  const one = async (entry: TarEntryInput) => collect(tarWriter([entry]));
  const patchHeader = (tar: Uint8Array, f: (h: Uint8Array) => void) => {
    const t = tar.slice();
    const h = t.subarray(0, 512);
    f(h);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : h[i]!;
    h.set(new TextEncoder().encode(sum.toString(8).padStart(6, '0') + '\0 '), 148);
    return t;
  };
  const setName = (name: string) => (h: Uint8Array) => {
    h.fill(0, 0, 100);
    h.set(new TextEncoder().encode(name), 0);
  };

  it('symlinks and other entry types', async () => {
    const t = patchHeader(await one(file('x', pattern(4))), (h) => (h[156] = '2'.charCodeAt(0)));
    await expectArchiveError(t);
    const g = patchHeader(await one(file('x', pattern(4))), (h) => (h[156] = 'g'.charCodeAt(0)));
    await expectArchiveError(g);
  });

  it.each(['../evil', 'a/../../evil', '/etc/passwd', 'C:/x', 'a//b', './a', 'a\\b'])('unsafe path %s', async (p) => {
    const t = patchHeader(await one(file('x', pattern(4))), setName(p));
    await expectArchiveError(t, 'UNSAFE_PATH');
  });

  it('bad checksum', async () => {
    const t = (await one(file('x', pattern(4)))).slice();
    t[0] = 'y'.charCodeAt(0);
    await expectArchiveError(t);
  });

  it('duplicate paths', async () => {
    const a = await collect(tarWriter([file('x', pattern(4))]));
    const t = concat(a.subarray(0, 1024), a);
    await expectArchiveError(t);
  });

  it('data after the end marker, a lone zero block, and a short stream', async () => {
    const a = await one(file('x', pattern(4)));
    await expectArchiveError(concat(a, new Uint8Array([1])));
    await expectArchiveError(a.subarray(0, 1024 + 511)); // ends inside the end marker
    await expectArchiveError(concat(a.subarray(0, 1024), new Uint8Array(512), pattern(512)));
  });
});

describe('validatePath', () => {
  it('accepts normal relative paths', () => {
    expect(validatePath('a/b c/ü.txt')).toBe('a/b c/ü.txt');
    expect(validatePath('dir/', true)).toBe('dir');
  });
  it.each(['', '/', 'a/', '..', 'a/./b', 'x\0y', 'D:', '\ud800', 'x'.repeat(4097)])('rejects %j', (p) => {
    expect(() => validatePath(p)).toThrow(VaultError);
  });
});
