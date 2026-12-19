/**
 * Page side of streamed downloads (see src/sw/download-proxy.ts). Pull-based:
 * a chunk is only sent when the browser's download asks for one.
 */
import { systemRandom, toHex } from '../core/bytes';
import { VaultError } from '../core/errors';
import { DOWNLOAD_PATH, type PortToPage, type PortToSw, type RegisterMessage } from '../sw/download-proxy';
import type { FileWriter } from './sink';

export interface ServiceWorkerEndpoint {
  postMessage(message: unknown, transfer: Transferable[]): void;
  /** The registration scope, e.g. https://example.org/filehusk/ */
  readonly scope: string;
}

/** Starts the browser download for `url`; returns a cleanup function. */
export type DownloadTrigger = (url: string) => () => void;

export const iframeTrigger: DownloadTrigger = (url) => {
  const frame = document.createElement('iframe');
  frame.hidden = true;
  frame.src = url;
  document.body.append(frame);
  // Keep the frame a little after the stream ends; some engines tie the download to it.
  return () => setTimeout(() => frame.remove(), 10_000);
};

export interface StreamDownloadOptions {
  readonly size?: number | undefined;
  readonly trigger?: DownloadTrigger;
  /** How long to wait for the browser to start pulling before giving up. */
  readonly startTimeoutMs?: number;
}

const PING_MS = 10_000;

export async function currentServiceWorker(): Promise<ServiceWorkerEndpoint | null> {
  const sw = navigator.serviceWorker;
  if (!sw?.controller) return null;
  const reg = await sw.getRegistration();
  if (!reg) return null;
  const controller = sw.controller;
  return { postMessage: (m, t) => controller.postMessage(m, t), scope: reg.scope };
}

export async function openStreamDownload(
  sw: ServiceWorkerEndpoint,
  filename: string,
  opts: StreamDownloadOptions = {},
): Promise<FileWriter> {
  const id = toHex(systemRandom(16));
  const { port1, port2 } = new MessageChannel();
  let credits = 0;
  let started = false;
  let failure: VaultError | null = null;
  const waiters: (() => void)[] = [];
  let onReady: (() => void) | null = null;
  let onDone: (() => void) | null = null;
  const wakeAll = () => waiters.splice(0).forEach((w) => w());

  port1.onmessage = (ev: MessageEvent<PortToPage>) => {
    switch (ev.data.type) {
      case 'ready':
        onReady?.();
        break;
      case 'pull':
        started = true;
        credits++;
        waiters.shift()?.();
        break;
      case 'done':
        onDone?.();
        break;
      case 'cancelled':
        failure = new VaultError('CANCELLED', 'The download was cancelled in the browser.');
        wakeAll();
        onDone?.();
        break;
    }
  };

  const ready = new Promise<void>((resolve, reject) => {
    onReady = resolve;
    setTimeout(() => reject(new VaultError('INTERNAL', 'The download helper did not respond.')), 5000);
  });
  sw.postMessage({ type: 'filehusk-download', id, filename, size: opts.size } satisfies RegisterMessage, [port2]);
  await ready;

  const cleanup = (opts.trigger ?? iframeTrigger)(new URL(`${DOWNLOAD_PATH}${id}`, sw.scope).href);
  const ping = setInterval(() => sw.postMessage({ type: 'filehusk-ping' }, []), PING_MS);
  let closed = false;
  const end = () => {
    if (closed) return;
    closed = true;
    clearInterval(ping);
    cleanup();
  };

  const startTimeout = opts.startTimeoutMs ?? 15_000;
  const credit = async () => {
    while (credits === 0 && !failure) {
      await new Promise<void>((resolve, reject) => {
        waiters.push(resolve);
        if (!started) {
          setTimeout(() => {
            if (!started && !failure) {
              failure = new VaultError('INTERNAL', 'The browser did not start the download.');
              reject(failure);
            }
          }, startTimeout);
        }
      });
    }
    if (failure) throw failure;
    credits--;
  };

  const send = (m: PortToSw, transfer: Transferable[] = []) => port1.postMessage(m, transfer);

  return {
    async write(bytes) {
      await credit();
      // Transfer, but never a buffer that holds more than this chunk.
      const own =
        bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
          ? bytes
          : bytes.slice();
      send({ type: 'chunk', bytes: own }, [own.buffer as ArrayBuffer]);
    },
    async close() {
      const done = new Promise<void>((resolve) => (onDone = resolve));
      await credit();
      send({ type: 'end' });
      await done;
      end();
      if (failure) throw failure;
    },
    async abort() {
      if (closed) return;
      send({ type: 'abort' });
      end();
      port1.close();
    },
  };
}
