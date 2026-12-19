import { describe, expect, it } from 'vitest';
import { detectCapabilities, tierNotice } from '../src/io/capabilities';
import { isVault } from '../src/io/input';
import { addPicked, buildTree, defaultArchiveName, emptySelection, removePath, totals } from '../src/io/selection';
import { encryptBytes, rawCreds } from './helpers';

const f = (name: string, size = 3) => new File([new Uint8Array(size)], name.split('/').pop()!, { lastModified: 1000 });
const pick = (paths: (string | [string, number])[], emptyDirs: string[] = []) => ({
  files: paths.map((p) => (typeof p === 'string' ? { path: p, file: f(p) } : { path: p[0], file: f(p[0], p[1]) })),
  emptyDirs,
});

describe('selection', () => {
  it('builds a tree with per-folder counts and sizes, folders first', () => {
    const r = addPicked(
      emptySelection,
      pick([['Photos/2024/a.jpg', 100], ['Photos/2024/b.jpg', 50], ['Photos/notes.txt', 7], ['z.txt', 1]], ['Photos/empty']),
    );
    expect(r.added).toBe(4);
    const tree = buildTree(r.selection);
    expect(tree.fileCount).toBe(4);
    expect(tree.size).toBe(158);
    expect(tree.children.map((c) => c.name)).toEqual(['Photos', 'z.txt']);
    const photos = tree.children[0]!;
    expect(photos).toMatchObject({ kind: 'dir', fileCount: 3, size: 157 });
    expect(photos.children.map((c) => `${c.kind}:${c.name}`)).toEqual(['dir:2024', 'dir:empty', 'file:notes.txt']);
    expect(photos.children[1]).toMatchObject({ fileCount: 0, size: 0 });
    expect(totals(r.selection)).toEqual({ files: 4, bytes: 158, emptyDirs: 1 });
  });

  it('counts duplicates and keeps the first copy', () => {
    const a = addPicked(emptySelection, pick(['x/a.txt']));
    const b = addPicked(a.selection, pick(['x/a.txt', 'x/b.txt']));
    expect(b.added).toBe(1);
    expect(b.duplicates).toBe(1);
    expect(b.selection.files.size).toBe(2);
  });

  it('rejects unsafe paths and file/folder clashes, with a reason', () => {
    const a = addPicked(emptySelection, pick(['a', 'back\\slash', '../up']));
    expect(a.added).toBe(1);
    expect(a.rejected.map((r) => r.path)).toEqual(['back\\slash', '../up']);
    const b = addPicked(a.selection, pick(['a/inner.txt']));
    expect(b.rejected[0]?.reason).toMatch(/same path/);
  });

  it('a folder that gains files is no longer empty', () => {
    const a = addPicked(emptySelection, pick([], ['d']));
    expect(a.selection.emptyDirs.has('d')).toBe(true);
    const b = addPicked(a.selection, pick(['d/x']));
    expect(b.selection.emptyDirs.has('d')).toBe(false);
  });

  it('removes a file or a whole folder', () => {
    const { selection } = addPicked(emptySelection, pick(['a/b/c.txt', 'a/b/d.txt', 'a/e.txt', 'a2/f.txt'], ['a/b/z']));
    const noB = removePath(selection, 'a/b');
    expect([...noB.files.keys()].sort()).toEqual(['a/e.txt', 'a2/f.txt']); // "a2" is not under "a"
    expect(noB.emptyDirs.size).toBe(0);
    expect(removePath(selection, 'a/e.txt').files.size).toBe(3);
  });

  it('suggests an archive name', () => {
    expect(defaultArchiveName(addPicked(emptySelection, pick(['Taxes/x', 'Taxes/y'])).selection)).toBe('Taxes');
    expect(defaultArchiveName(addPicked(emptySelection, pick(['report.pdf'])).selection)).toBe('report');
    expect(defaultArchiveName(addPicked(emptySelection, pick(['a', 'b'])).selection)).toBe('archive');
  });
});

describe('vault sniffing', () => {
  it('recognises the magic bytes and nothing else', async () => {
    const v = await encryptBytes(new Uint8Array(5), rawCreds());
    expect(await isVault(new Blob([v as Uint8Array<ArrayBuffer>]))).toBe(true);
    expect(await isVault(new Blob(['hello world, not a vault']))).toBe(false);
    expect(await isVault(new Blob([v.slice(0, 10) as Uint8Array<ArrayBuffer>]))).toBe(false);
  });
});

describe('capabilities (feature detection only)', () => {
  const fakeWin = (o: { pickers?: boolean; controller?: boolean; secure?: boolean; subtle?: boolean }) =>
    ({
      isSecureContext: o.secure ?? true,
      crypto: { subtle: o.subtle === false ? undefined : { importKey() {} } },
      Worker: class {
        constructor(_u: string, opts: { type: string }) {
          // Read the option the way a real engine does, then reject the URL.
          throw new SyntaxError(`bad url (${String(opts.type)})`);
        }
      },
      HTMLInputElement: { prototype: { webkitdirectory: false } },
      navigator: { serviceWorker: o.controller ? { controller: {} } : undefined },
      ReadableStream,
      MessageChannel,
      ...(o.pickers ? { showOpenFilePicker() {}, showDirectoryPicker() {}, showSaveFilePicker() {} } : {}),
    }) as never;

  it('Chromium-like → filesystem tier', () => {
    const c = detectCapabilities(fakeWin({ pickers: true, controller: true }));
    expect(c).toMatchObject({ tier: 'filesystem', directoryPicker: true, moduleWorker: true, blocker: null });
  });
  it('no pickers but a controlling service worker → stream-download tier', () => {
    const c = detectCapabilities(fakeWin({ controller: true }));
    expect(c.tier).toBe('stream-download');
    expect(tierNotice(c)).toMatch(/Chrome or Edge/);
  });
  it('neither → blob-download tier with a size warning', () => {
    const c = detectCapabilities(fakeWin({}));
    expect(c.tier).toBe('blob-download');
    expect(tierNotice(c)).toMatch(/1 GB/);
  });
  it('insecure context or no Web Crypto blocks the app with a clear reason', () => {
    expect(detectCapabilities(fakeWin({ secure: false })).blocker).toMatch(/HTTPS/);
    expect(detectCapabilities(fakeWin({ subtle: false })).blocker).toMatch(/Web Crypto/);
  });
});
