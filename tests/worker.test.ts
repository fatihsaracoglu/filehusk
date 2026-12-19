/**
 * The worker protocol, run over a Node MessageChannel. The browser uses a real
 * Worker with the same handler; that path is covered by the Playwright suite.
 */
import { describe, expect, it } from 'vitest';
import { concat, equalBytes } from '../src/core/bytes';
import { Cipher, Compression, Kdf, PBKDF2_LIMITS } from '../src/core/constants';
import { VaultError } from '../src/core/errors';
import { passphraseBytes } from '../src/core/keys';
import { type ClientEvent, type Endpoint, startJob } from '../src/worker/client';
import { serve } from '../src/worker/handler';
import type { EncryptRequest, FileRef } from '../src/worker/protocol';
import { FAST_KDF, pattern } from './helpers';

function channel(): Endpoint & { terminated: boolean } {
  const { port1, port2 } = new MessageChannel();
  serve(port2 as unknown as Parameters<typeof serve>[0]);
  const ep = {
    terminated: false,
    postMessage: (m: unknown, t: Transferable[]) => port1.postMessage(m, t),
    addEventListener: (type: 'message', l: (ev: MessageEvent) => void) => port1.addEventListener(type, l),
    terminate() {
      ep.terminated = true;
      port1.close();
      port2.close();
    },
  };
  port1.start();
  port2.start();
  return ep;
}

const ref = (path: string, data: Uint8Array): FileRef => ({
  path,
  blob: new Blob([data as Uint8Array<ArrayBuffer>]),
  lastModified: 0,
});

async function collectOutputs(events: AsyncIterable<ClientEvent>) {
  const files = new Map<string, Uint8Array>();
  const failed: VaultError[] = [];
  let cur: { path: string; parts: Uint8Array[] } | null = null;
  for await (const e of events) {
    if (e.t === 'file-start') cur = { path: e.path, parts: [] };
    else if (e.t === 'data') cur!.parts.push(e.bytes);
    else if (e.t === 'file-end') files.set(cur!.path, concat(...cur!.parts));
    else if (e.t === 'unit-failed') failed.push(e.error);
  }
  return { files, failed };
}

const encReq = (files: FileRef[], pass: string): EncryptRequest => ({
  kind: 'encrypt',
  files,
  emptyDirs: [],
  options: {
    layout: 'archive',
    cipher: Cipher.XChaCha20Poly1305,
    kdf: FAST_KDF.argon2id,
    compression: Compression.None,
    chunkLog2: 16,
    encryptNames: false,
    keepTimestamps: false,
    archiveName: 'out',
  },
  credentials: { passphrase: passphraseBytes(pass) },
});

describe('worker protocol', () => {
  it('encrypts and decrypts through the port, transferring the passphrase', async () => {
    const data = pattern(300_000, 4);
    const req = encReq([ref('f/x.bin', data)], 'pw');
    const pass = req.credentials.passphrase!;
    const progress: number[] = [];
    const ep = channel();
    const enc = await collectOutputs(startJob(req, ep, (d) => progress.push(d)).events);
    expect(pass.byteLength).toBe(0); // detached: moved to the worker, not copied
    expect(ep.terminated).toBe(true);
    expect(progress.at(-1)).toBe(300_000);

    const vault = enc.files.get('out.filehusk')!;
    const insp = startJob({ kind: 'inspect', files: [ref('out.filehusk', vault)] }, channel());
    const headers: ClientEvent[] = [];
    for await (const e of insp.events) if (e.t === 'header') headers.push(e);
    expect(headers[0]).toMatchObject({ summary: { cipher: 'XChaCha20-Poly1305', mode: 'archive', needsPassphrase: true } });

    const dec = await collectOutputs(
      startJob(
        { kind: 'decrypt', files: [ref('out.filehusk', vault)], credentials: { passphrase: passphraseBytes('pw') } },
        channel(),
      ).events,
    );
    expect(equalBytes(dec.files.get('f/x.bin')!, data)).toBe(true);
  });

  it('reports a wrong passphrase as a unit failure with a revived VaultError', async () => {
    const enc = await collectOutputs(startJob(encReq([ref('a', pattern(10))], 'right'), channel()).events);
    const dec = await collectOutputs(
      startJob(
        {
          kind: 'decrypt',
          files: [ref('out.filehusk', enc.files.get('out.filehusk')!)],
          credentials: { passphrase: passphraseBytes('wrong') },
        },
        channel(),
      ).events,
    );
    expect(dec.failed[0]).toBeInstanceOf(VaultError);
    expect(dec.failed[0]!.code).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
  });

  it('hashes a key file inside the worker', async () => {
    const keyFile = new Blob([pattern(1000, 77) as Uint8Array<ArrayBuffer>]);
    const req: EncryptRequest = { ...encReq([ref('a', pattern(10))], 'x'), credentials: { keyFile } };
    const enc = await collectOutputs(startJob(req, channel()).events);
    const dec = await collectOutputs(
      startJob({ kind: 'decrypt', files: [ref('o.filehusk', enc.files.get('out.filehusk')!)], credentials: { keyFile } }, channel())
        .events,
    );
    expect(dec.failed).toEqual([]);
    expect(dec.files.size).toBe(1);
  });

  it('job-level errors arrive as a thrown VaultError', async () => {
    const req: EncryptRequest = { ...encReq([ref('a', pattern(10))], 'x'), credentials: {} };
    await expect(collectOutputs(startJob(req, channel()).events)).rejects.toMatchObject({ code: 'MISSING_CREDENTIAL' });
  });

  it('cancel terminates the worker and ends the stream with CANCELLED', async () => {
    const ep = channel();
    const job = startJob(encReq([ref('big', pattern(3_000_000))], 'x'), ep);
    const it = job.events[Symbol.asyncIterator]();
    await it.next();
    job.cancel();
    await expect(it.next()).rejects.toMatchObject({ code: 'CANCELLED' });
    expect(ep.terminated).toBe(true);
  });

  it('calibrates a KDF in the worker and never suggests less than the floor', async () => {
    const events: ClientEvent[] = [];
    for await (const e of startJob({ kind: 'calibrate', kdf: Kdf.Pbkdf2Sha256, targetMs: 50 }, channel()).events) events.push(e);
    expect(events).toHaveLength(1);
    const c = events[0]!;
    if (c.t !== 'calibrated') throw new Error(c.t);
    expect(c.params.kdf).toBe(Kdf.Pbkdf2Sha256);
    expect(c.params.p1).toBeGreaterThanOrEqual(PBKDF2_LIMITS.cMin);
    expect(c.estimatedMs).toBeGreaterThan(0);
  });
});
