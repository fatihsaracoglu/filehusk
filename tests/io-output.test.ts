import { describe, expect, it } from 'vitest';
import { concat, equalBytes } from '../src/core/bytes';
import { Cipher, Compression } from '../src/core/constants';
import { VaultError } from '../src/core/errors';
import { passphraseBytes } from '../src/core/keys';
import { numbered, pipeJob, sanitizeName } from '../src/io/sink';
import { BlobDownloadSink, StreamDownloadSink } from '../src/io/sink-download';
import { DirectorySink } from '../src/io/sink-fs';
import { openStreamDownload, type ServiceWorkerEndpoint } from '../src/io/stream-download';
import { contentDisposition, createDownloadProxy } from '../src/sw/download-proxy';
import { type ClientEvent, type Endpoint, startJob } from '../src/worker/client';
import { serve } from '../src/worker/handler';
import type { FileRef } from '../src/worker/protocol';
import { asDir, enc, FakeDir, fakeJob } from './fakes';
import { FAST_KDF, pattern } from './helpers';

const err = (code: VaultError['code'] = 'CHUNK_AUTH_FAILED') => new VaultError(code, 'bad');

// A decrypt-like event stream: unit 0 = archive with 2 files, unit 1 = single file.
const twoUnits = (failUnit0At?: 'second-file'): ClientEvent[] => [
  { t: 'unit-start', unit: 0, label: 'a.filehusk', bytes: 1 },
  { t: 'dir', unit: 0, path: 'docs' },
  { t: 'dir', unit: 0, path: 'docs/sub' },
  { t: 'file-start', unit: 0, path: 'docs/sub/one.txt' },
  { t: 'data', unit: 0, bytes: enc('one') },
  { t: 'file-end', unit: 0 },
  { t: 'file-start', unit: 0, path: 'docs/two.txt' },
  { t: 'data', unit: 0, bytes: enc('tw') },
  ...(failUnit0At
    ? ([{ t: 'unit-failed', unit: 0, error: err() }] as ClientEvent[])
    : ([{ t: 'data', unit: 0, bytes: enc('o') }, { t: 'file-end', unit: 0 }, { t: 'unit-done', unit: 0, files: 2, bytesOut: 6 }] as ClientEvent[])),
  { t: 'unit-start', unit: 1, label: 'b.filehusk', bytes: 1 },
  { t: 'file-start', unit: 1, path: 'b.txt' },
  { t: 'data', unit: 1, bytes: enc('bee') },
  { t: 'file-end', unit: 1 },
  { t: 'unit-done', unit: 1, files: 1, bytesOut: 3 },
];

const text = (b: Uint8Array | null | undefined) => (b ? new TextDecoder().decode(b) : b);

describe('DirectorySink + pipeJob', () => {
  it('writes a tree into a fresh subfolder', async () => {
    const root = new FakeDir('out');
    const r = await pipeJob(fakeJob(twoUnits()), new DirectorySink(asDir(root), { subfolder: 'Result' }));
    expect(r.stopped).toBeNull();
    expect(r.succeeded).toEqual([0, 1]);
    expect(r.report?.folder).toBe('Result');
    const d = root.dump();
    expect(text(d.get('Result/docs/sub/one.txt'))).toBe('one');
    expect(text(d.get('Result/docs/two.txt'))).toBe('two');
    expect(text(d.get('Result/b.txt'))).toBe('bee');
  });

  it('fail-closed: a failed unit leaves nothing (not even its folders); other units are kept', async () => {
    const root = new FakeDir('out');
    const r = await pipeJob(fakeJob(twoUnits('second-file')), new DirectorySink(asDir(root), { subfolder: 'Result' }));
    expect(r.failed.map((f) => f.unit)).toEqual([0]);
    expect(r.failed[0]?.label).toBe('a.filehusk');
    expect([...root.dump().keys()]).toEqual(['Result/b.txt']);
  });

  it('never overwrites: existing names get " (2)", existing folders are entered not replaced', async () => {
    const root = new FakeDir('out');
    root.put('b.txt', enc('mine'));
    root.put('docs/two.txt', enc('mine too'));
    const r = await pipeJob(fakeJob(twoUnits()), new DirectorySink(asDir(root)));
    const d = root.dump();
    expect(text(d.get('b.txt'))).toBe('mine');
    expect(text(d.get('b (2).txt'))).toBe('bee');
    expect(text(d.get('docs/two.txt'))).toBe('mine too');
    expect(text(d.get('docs/two (2).txt'))).toBe('two');
    expect(r.report?.written.find((w) => w.path === 'b.txt')?.as).toBe('b (2).txt');
  });

  it('fail-closed without a subfolder: removes only what it created', async () => {
    const root = new FakeDir('out');
    root.put('docs/keep.txt', enc('keep'));
    await pipeJob(fakeJob(twoUnits('second-file')), new DirectorySink(asDir(root)));
    expect([...root.dump().keys()].sort()).toEqual(['b.txt', 'docs/keep.txt']);
  });

  it('the subfolder name is free too', async () => {
    const root = new FakeDir('out');
    root.put('Result/x', enc('x'));
    const r = await pipeJob(fakeJob(twoUnits()), new DirectorySink(asDir(root), { subfolder: 'Result' }));
    expect(r.report?.folder).toBe('Result (2)');
  });

  it('renames names the OS rejects instead of failing', async () => {
    const root = new FakeDir('out', /[:?]/);
    const events: ClientEvent[] = [
      { t: 'unit-start', unit: 0, label: 'x', bytes: 1 },
      { t: 'file-start', unit: 0, path: 'what?/a:b.txt' },
      { t: 'data', unit: 0, bytes: enc('z') },
      { t: 'file-end', unit: 0 },
      { t: 'unit-done', unit: 0, files: 1, bytesOut: 1 },
    ];
    const r = await pipeJob(fakeJob(events), new DirectorySink(asDir(root)));
    expect(text(root.dump().get('what_/a_b.txt'))).toBe('z');
    expect(r.report?.written[0]).toEqual({ path: 'what?/a:b.txt', as: 'what_/a_b.txt' });
  });

  it('a cancelled job removes the uncommitted unit and the empty subfolder', async () => {
    const root = new FakeDir('out');
    const events = twoUnits().slice(0, 5); // stops inside unit 0
    const job = fakeJob(events);
    const r = await pipeJob(
      { events: (async function* () { yield* job.events; throw new VaultError('CANCELLED', 'cancelled'); })(), cancel: job.cancel },
      new DirectorySink(asDir(root), { subfolder: 'Result' }),
    );
    expect(r.stopped?.code).toBe('CANCELLED');
    expect(root.dump().size).toBe(0);
  });
});

describe('BlobDownloadSink', () => {
  it('delivers only committed units, after the whole job', async () => {
    const got: [string, string][] = [];
    const sink = new BlobDownloadSink(async (name, blob) => void got.push([name, await blob.text()]));
    const r = await pipeJob(fakeJob(twoUnits('second-file')), sink);
    await new Promise((res) => setTimeout(res, 10));
    expect(got).toEqual([['b.txt', 'bee']]);
    expect(r.failed).toHaveLength(1);
  });
  it('reports that folders were flattened', async () => {
    const sink = new BlobDownloadSink(() => {});
    const r = await pipeJob(fakeJob(twoUnits()), sink);
    expect((r.report as { flattened?: boolean }).flattened).toBe(true);
  });
});

describe('streamed download (page ⇄ service-worker proxy)', () => {
  const SCOPE = 'https://filehusk.test/app/';

  /** Wire the page side to an in-process proxy; the trigger "downloads" by reading the Response. */
  function rig() {
    const proxy = createDownloadProxy();
    const downloads: { url: string; res: Response; body: Promise<Uint8Array> }[] = [];
    const sw: ServiceWorkerEndpoint = {
      scope: SCOPE,
      postMessage: (m, transfer) => {
        proxy.handleMessage(m, transfer.filter((t): t is MessagePort => t instanceof MessagePort));
      },
    };
    const trigger = (url: string) => {
      const res = proxy.handleFetch(new URL(url), SCOPE)!;
      const body = (async () => {
        const parts: Uint8Array[] = [];
        const reader = res.body!.getReader();
        for (;;) {
          const r = await reader.read();
          if (r.done) return concat(...parts);
          parts.push(r.value);
        }
      })();
      body.catch(() => {}); // tests that expect a failure await it themselves
      downloads.push({ url, res, body });
      return () => {};
    };
    return { proxy, sw, trigger, downloads };
  }

  it('streams bytes in order with correct headers, one chunk in flight', async () => {
    const { sw, trigger, downloads } = rig();
    const w = await openStreamDownload(sw, 'Résumé "final".pdf', { trigger });
    const data = pattern(300_000, 3);
    for (let off = 0; off < data.length; off += 65_536) await w.write(data.slice(off, off + 65_536));
    await w.close();
    const d = downloads[0]!;
    expect(d.url).toMatch(/^https:\/\/filehusk\.test\/app\/__filehusk_dl__\/[0-9a-f]{32}$/);
    expect(equalBytes(await d.body, data)).toBe(true);
    expect(d.res.headers.get('content-disposition')).toBe(contentDisposition('Résumé "final".pdf'));
    expect(d.res.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('abort errors the browser download (so it is marked failed, not saved)', async () => {
    const { sw, trigger, downloads } = rig();
    const w = await openStreamDownload(sw, 'x.bin', { trigger });
    await w.write(pattern(1000));
    await w.abort();
    await expect(downloads[0]!.body).rejects.toThrow(/stopped/);
  });

  it('the user cancelling the download stops the writer with CANCELLED', async () => {
    const { proxy, sw } = rig();
    const w = await openStreamDownload(sw, 'x.bin', {
      trigger: (url) => {
        const reader = proxy.handleFetch(new URL(url), SCOPE)!.body!.getReader();
        // Take one chunk, then cancel, like a user pressing Cancel in the downloads bar.
        void reader.read().then(() => reader.cancel());
        return () => {};
      },
    });
    let error: unknown = null;
    for (let i = 0; i < 20 && !error; i++) {
      try {
        await w.write(pattern(10, i + 1));
      } catch (e) {
        error = e;
      }
    }
    expect(error).toMatchObject({ code: 'CANCELLED', message: 'The download was cancelled in the browser.' });
  });

  it('gives up if the browser never starts the download', async () => {
    const { sw } = rig();
    const w = await openStreamDownload(sw, 'y.bin', { trigger: () => () => {}, startTimeoutMs: 50 });
    await expect(w.write(pattern(10))).rejects.toThrow(/did not start/);
    await w.abort();
  });

  it('links are one-shot and expire', async () => {
    const { proxy, sw, downloads } = rig();
    let seen = '';
    const w = await openStreamDownload(sw, 'z', {
      trigger: (url) => {
        seen = url;
        return () => {};
      },
      startTimeoutMs: 20,
    });
    expect(proxy.pendingCount()).toBe(1);
    const first = proxy.handleFetch(new URL(seen), SCOPE)!;
    expect(first.status).toBe(200);
    expect(proxy.handleFetch(new URL(seen), SCOPE)!.status).toBe(404);
    expect(proxy.handleFetch(new URL('https://filehusk.test/app/index.html'), SCOPE)).toBeNull();
    await first.body!.cancel();
    await w.abort();
    expect(downloads).toHaveLength(0);
  });

  it('rejects malformed registrations', () => {
    const proxy = createDownloadProxy();
    const { port2 } = new MessageChannel();
    expect(proxy.handleMessage({ type: 'filehusk-download', id: '../x', filename: 'a' }, [port2])).toBeNull();
    expect(proxy.handleMessage({ type: 'filehusk-download', id: 'a'.repeat(32), filename: 'a' }, [])).toBeNull();
    expect(proxy.handleMessage('junk', [port2])).toBeNull();
    port2.close();
  });

  it('StreamDownloadSink + pipeJob: one download per file; a failed unit stops if a file already finished', async () => {
    const { sw, trigger, downloads } = rig();
    const ok = await pipeJob(fakeJob(twoUnits()), new StreamDownloadSink(sw, { trigger }));
    expect(ok.stopped).toBeNull();
    expect(await Promise.all(downloads.map(async (d) => text(await d.body)))).toEqual(['one', 'two', 'bee']);

    const r2 = rig();
    const job = fakeJob(twoUnits('second-file'));
    const bad = await pipeJob(job, new StreamDownloadSink(r2.sw, { trigger: r2.trigger }));
    // one.txt was already a finished download: it cannot be recalled, so the job stops.
    expect(bad.stopped?.message).toMatch(/could not be taken back/);
    expect(job.cancelled).toBe(true);
    await expect(r2.downloads[1]!.body).rejects.toThrow();
  });

  it('StreamDownloadSink: a file that fails before its first chunk passes never starts a download', async () => {
    const { sw, trigger, downloads } = rig();
    const job = fakeJob([
      { t: 'unit-start', unit: 0, label: 'a.filehusk', bytes: 1 },
      { t: 'file-start', unit: 0, path: 'a.txt' },
      { t: 'unit-failed', unit: 0, error: err() },
      { t: 'unit-start', unit: 1, label: 'empty.filehusk', bytes: 1 },
      { t: 'file-start', unit: 1, path: 'empty.txt' },
      { t: 'file-end', unit: 1 },
      { t: 'unit-done', unit: 1, files: 1, bytesOut: 0 },
    ]);
    const r = await pipeJob(job, new StreamDownloadSink(sw, { trigger }));
    expect(r.stopped).toBeNull();
    // Only the empty file downloads; the failed one was never offered.
    expect(downloads).toHaveLength(1);
    expect(await text(await downloads[0]!.body)).toBe('');
  });
});

describe('names', () => {
  it.each([
    ['a:b', 'a_b'],
    ['CON', '_CON'],
    ['nul.txt', '_nul.txt'],
    ['trailing. ', 'trailing__'],
    ['ok name.txt', 'ok name.txt'],
    ['', '_'],
  ])('sanitizeName(%j) = %j', (a, b) => expect(sanitizeName(a)).toBe(b));
  it('numbered', () => {
    expect(numbered('a.pdf.filehusk', 2)).toBe('a.pdf (2).filehusk');
    expect(numbered('folder.v2', 3, true)).toBe('folder.v2 (3)');
    expect(numbered('.hidden', 2)).toBe('.hidden (2)');
  });
  it('content-disposition keeps an ASCII fallback and a UTF-8 name', () => {
    expect(contentDisposition('日本 "x".txt')).toBe(
      `attachment; filename="__ _x_.txt"; filename*=UTF-8''${encodeURIComponent('日本 _x_.txt')}`,
    );
  });
});

describe('end to end through the worker protocol into a folder', () => {
  function channel(): Endpoint {
    const { port1, port2 } = new MessageChannel();
    serve(port2 as never);
    port1.start();
    port2.start();
    return {
      postMessage: (m, t) => port1.postMessage(m, t),
      addEventListener: (type, l) => port1.addEventListener(type, l),
      terminate: () => {
        port1.close();
        port2.close();
      },
    };
  }
  const ref = (path: string, data: Uint8Array): FileRef => ({ path, blob: new Blob([data as Uint8Array<ArrayBuffer>]), lastModified: 0 });
  const tree: [string, Uint8Array][] = [
    ['Taxes/2025/invoice.pdf', pattern(200_000, 1)],
    ['Taxes/notes ü.txt', enc('notes')],
  ];

  it('encrypt folder → .filehusk in a folder → decrypt into a fresh subfolder, byte-identical', async () => {
    const out = new FakeDir('out');
    const encRes = await pipeJob(
      startJob(
        {
          kind: 'encrypt',
          files: tree.map(([p, d]) => ref(p, d)),
          emptyDirs: ['Taxes/empty'],
          options: {
            layout: 'archive',
            cipher: Cipher.Aes256Gcm,
            kdf: FAST_KDF.argon2id,
            compression: Compression.None,
            chunkLog2: 16,
            encryptNames: false,
            keepTimestamps: true,
            archiveName: 'Taxes',
          },
          credentials: { passphrase: passphraseBytes('pw') },
        },
        channel(),
      ),
      new DirectorySink(asDir(out)),
    );
    expect(encRes.report?.written.map((w) => w.as)).toEqual(['Taxes.filehusk']);
    const vault = out.dump().get('Taxes.filehusk')!;

    const dec = await pipeJob(
      startJob({ kind: 'decrypt', files: [ref('Taxes.filehusk', vault)], credentials: { passphrase: passphraseBytes('pw') } }, channel()),
      new DirectorySink(asDir(out), { subfolder: 'Taxes (decrypted)' }),
    );
    expect(dec.failed).toEqual([]);
    const d = out.dump();
    for (const [p, data] of tree) expect(equalBytes(d.get(`Taxes (decrypted)/${p}`)!, data)).toBe(true);
    expect(d.has('Taxes (decrypted)/Taxes/empty/')).toBe(true);

    // Tampered: nothing at all is left behind, not even the fresh subfolder.
    const bad = vault.slice();
    bad[bad.length - 5]! ^= 1;
    const before = [...out.dump().keys()];
    const r = await pipeJob(
      startJob({ kind: 'decrypt', files: [ref('Taxes.filehusk', bad)], credentials: { passphrase: passphraseBytes('pw') } }, channel()),
      new DirectorySink(asDir(out), { subfolder: 'Again' }),
    );
    expect(r.failed[0]?.error.code).toBe('CHUNK_AUTH_FAILED');
    expect(r.failed[0]?.error).toBeInstanceOf(VaultError);
    const after = [...out.dump().keys()].filter((k) => !before.includes(k));
    expect(after.filter((k) => !k.startsWith('Again'))).toEqual([]);
    expect(after.filter((k) => k !== 'Again/')).toEqual([]);
  });
});
