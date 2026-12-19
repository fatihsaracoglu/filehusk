import { VaultError } from '../core/errors';
import type { FromWorker, JobRequest, PortLike, SerializedError, ToWorker, WireEvent } from './protocol';

export type ClientEvent =
  | Exclude<WireEvent, { t: 'unit-failed' }>
  | { readonly t: 'unit-failed'; readonly unit: number; readonly error: VaultError };

export interface JobHandle {
  readonly events: AsyncIterable<ClientEvent>;
  cancel(): void;
}

export interface Endpoint extends PortLike {
  terminate(): void;
}

function revive(e: SerializedError): VaultError {
  return new VaultError(e.code, e.text, e.detail);
}

/** Collect the transferable buffers in a request (secrets are moved, not copied). */
function transfers(job: JobRequest): Transferable[] {
  if (job.kind === 'inspect' || job.kind === 'calibrate') return [];
  const t: Transferable[] = [];
  if (job.credentials.passphrase) t.push(job.credentials.passphrase.buffer);
  if (job.credentials.rawKey) t.push(job.credentials.rawKey.buffer);
  return t;
}

export function startJob(job: JobRequest, endpoint: Endpoint, onProgress?: (done: number, total: number) => void): JobHandle {
  let waiting: ((m: FromWorker) => void) | null = null;
  let finished = false;
  let cancelled = false;
  let cancelWake: (() => void) | null = null;

  endpoint.addEventListener('message', (ev: MessageEvent<FromWorker>) => {
    const m = ev.data;
    if (m.type === 'progress') {
      onProgress?.(m.done, m.total);
      return;
    }
    const w = waiting;
    waiting = null;
    w?.(m);
  });
  endpoint.postMessage({ type: 'start', job } satisfies ToWorker, transfers(job));

  const finish = () => {
    if (!finished) {
      finished = true;
      endpoint.terminate();
    }
  };

  async function* events(): AsyncGenerator<ClientEvent> {
    try {
      for (;;) {
        if (cancelled) throw new VaultError('CANCELLED', ['cancelled']);
        const m = await new Promise<FromWorker | null>((resolve) => {
          waiting = resolve;
          cancelWake = () => resolve(null);
          endpoint.postMessage({ type: 'pull' } satisfies ToWorker, []);
        });
        cancelWake = null;
        if (m === null) throw new VaultError('CANCELLED', ['cancelled']);
        if (m.type === 'end') return;
        if (m.type === 'fatal') throw revive(m.error);
        if (m.type === 'event') {
          const e = m.event;
          yield e.t === 'unit-failed' ? { t: 'unit-failed', unit: e.unit, error: revive(e.error) } : e;
        }
      }
    } finally {
      finish();
    }
  }

  return {
    events: events(),
    cancel() {
      cancelled = true;
      finish();
      (cancelWake as (() => void) | null)?.();
    },
  };
}

export function startWorkerJob(job: JobRequest, onProgress?: (done: number, total: number) => void): JobHandle {
  const worker = new Worker(new URL('./crypto.worker.ts', import.meta.url), { type: 'module', name: 'filehusk-crypto' });
  return startJob(job, worker as unknown as Endpoint, onProgress);
}
