import type { Bytes } from '../core/bytes';
import { describeHeader } from '../core/header';
import { toVaultError, type VaultError } from '../core/errors';
import { iterate } from '../core/io';
import { type InputFile, type JobEvent, runDecrypt, runEncrypt } from '../core/jobs';
import { calibrate } from '../core/kdf';
import { type Credentials, digestKeyFile } from '../core/keys';
import { readHeader } from '../core/stream';
import type { CalibratedEvent, CredentialRefs, FileRef, FromWorker, JobRequest, PortLike, SerializedError, ToWorker, WireEvent } from './protocol';

const PROGRESS_INTERVAL_MS = 100;

export function serializeError(e: VaultError): SerializedError {
  return e.detail ? { code: e.code, message: e.message, detail: e.detail } : { code: e.code, message: e.message };
}

function toInputs(files: readonly FileRef[]): InputFile[] {
  return files.map((f) => ({
    path: f.path,
    size: f.blob.size,
    lastModified: f.lastModified,
    open: () => f.blob.stream() as ReadableStream<Uint8Array>,
  }));
}

async function toCredentials(c: CredentialRefs): Promise<Credentials> {
  return {
    passphrase: c.passphrase,
    rawKey: c.rawKey,
    keyFileDigest: c.keyFile ? await digestKeyFile(iterate(c.keyFile.stream() as ReadableStream<Uint8Array>)) : undefined,
  };
}

async function* inspect(files: readonly FileRef[]): AsyncGenerator<JobEvent> {
  for (let i = 0; i < files.length; i++) {
    const f = files[i]!;
    yield { t: 'unit-start', unit: i, label: f.path, bytes: f.blob.size };
    try {
      const opened = await readHeader(f.blob.slice(0, 65_536).stream() as ReadableStream<Uint8Array>);
      await opened.reader.close();
      yield { t: 'header', unit: i, summary: describeHeader(opened.header) };
      yield { t: 'unit-done', unit: i, files: 0, bytesOut: 0 };
    } catch (e) {
      yield { t: 'unit-failed', unit: i, error: toVaultError(e) };
    }
  }
}

async function* run(job: JobRequest, onProgress: (d: number, t: number) => void): AsyncGenerator<JobEvent | CalibratedEvent> {
  if (job.kind === 'inspect') {
    yield* inspect(job.files);
    return;
  }
  if (job.kind === 'calibrate') {
    const r = await calibrate(job.kdf, job.targetMs);
    yield { t: 'calibrated', params: r.params, estimatedMs: r.estimatedMs };
    return;
  }
  const credentials = await toCredentials(job.credentials);
  if (job.kind === 'encrypt') {
    yield* runEncrypt(toInputs(job.files), job.emptyDirs, job.options, credentials, { onProgress });
  } else {
    yield* runDecrypt(
      toInputs(job.files),
      credentials,
      { verify: job.kind === 'verify', ...(job.extractArchives === false ? { extractArchives: false } : {}) },
      { onProgress },
    );
  }
}

/** Serve exactly one job on `port`. */
export function serve(port: PortLike): void {
  let events: AsyncGenerator<JobEvent | CalibratedEvent> | null = null;
  let lastProgress = 0;
  let busy = false;
  const send = (m: FromWorker, transfer: Transferable[] = []) => port.postMessage(m, transfer);

  const onProgress = (done: number, total: number) => {
    const now = Date.now();
    if (now - lastProgress >= PROGRESS_INTERVAL_MS || done === total) {
      lastProgress = now;
      send({ type: 'progress', done, total });
    }
  };

  port.addEventListener('message', (ev: MessageEvent<ToWorker>) => {
    const msg = ev.data;
    if (msg.type === 'start') {
      if (events) return;
      events = run(msg.job, onProgress);
      return;
    }
    if (msg.type === 'pull' && events && !busy) {
      busy = true;
      events.next().then(
        (r) => {
          busy = false;
          if (r.done) {
            send({ type: 'end' });
            return;
          }
          const e = r.value;
          if (e.t === 'unit-failed') {
            send({ type: 'event', event: { t: 'unit-failed', unit: e.unit, error: serializeError(e.error) } });
          } else if (e.t === 'data') {
            send({ type: 'event', event: e as WireEvent }, [(e.bytes as Bytes).buffer]);
          } else {
            send({ type: 'event', event: e as WireEvent });
          }
        },
        (err: unknown) => {
          busy = false;
          send({ type: 'fatal', error: serializeError(toVaultError(err)) });
        },
      );
    }
  });
}
