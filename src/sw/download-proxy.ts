/**
 * Service-worker side of streamed downloads. The page registers a download
 * (id, file name, MessagePort), then navigates a hidden iframe to
 * `<scope>__filehusk_dl__/<id>`. The fetch handler answers with a streamed
 * Response whose body pulls one chunk at a time from the page, so nothing
 * builds up in memory, and the browser saves it as a normal download.
 *
 * Nothing here touches the network: the Response is built locally.
 *
 * Messages, page → SW (ServiceWorker.postMessage):
 *   { type: 'filehusk-download', id, filename, size? } + [port]
 *   { type: 'filehusk-ping' }                     keeps the worker alive
 * On the port, SW → page: ready | pull | done | cancelled
 * On the port, page → SW: { type: 'chunk', bytes } | end | abort
 */

export const DOWNLOAD_PATH = '__filehusk_dl__/';
/** A registration that is never fetched is dropped after this long. */
export const REGISTRATION_TTL_MS = 60_000;

export type PortToPage =
  | { readonly type: 'ready' }
  | { readonly type: 'pull' }
  | { readonly type: 'done' }
  | { readonly type: 'cancelled' };

export type PortToSw =
  | { readonly type: 'chunk'; readonly bytes: Uint8Array }
  | { readonly type: 'end' }
  | { readonly type: 'abort' };

export interface RegisterMessage {
  readonly type: 'filehusk-download';
  readonly id: string;
  readonly filename: string;
  readonly size?: number | undefined;
}

interface Pending {
  readonly port: MessagePort;
  readonly filename: string;
  readonly size: number | undefined;
  readonly created: number;
}

/** RFC 6266 / 5987 Content-Disposition with an ASCII fallback. */
export function contentDisposition(filename: string): string {
  const safe = filename.replace(/[\u0000-\u001f\u007f"\\/]/g, '_') || 'download';
  const ascii = safe.replace(/[^\x20-\x7e]/g, '_');
  const encoded = encodeURIComponent(safe).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

const ID_RE = /^[0-9a-f]{32}$/;

export function createDownloadProxy(now: () => number = Date.now) {
  const pending = new Map<string, Pending>();

  const sweep = () => {
    const t = now();
    for (const [id, p] of pending) {
      if (t - p.created > REGISTRATION_TTL_MS) {
        p.port.close();
        pending.delete(id);
      }
    }
  };

  function handleMessage(data: unknown, ports: readonly MessagePort[]): 'registered' | 'ping' | null {
    if (typeof data !== 'object' || data === null) return null;
    const m = data as { type?: unknown; id?: unknown; filename?: unknown; size?: unknown };
    if (m.type === 'filehusk-ping') return 'ping';
    if (m.type !== 'filehusk-download') return null;
    const port = ports[0];
    if (!port || typeof m.id !== 'string' || !ID_RE.test(m.id) || typeof m.filename !== 'string') return null;
    sweep();
    const size = typeof m.size === 'number' && Number.isSafeInteger(m.size) && m.size >= 0 ? m.size : undefined;
    pending.set(m.id, { port, filename: m.filename, size, created: now() });
    port.postMessage({ type: 'ready' } satisfies PortToPage);
    return 'registered';
  }

  /** Returns a Response for our download URLs, or null to let the request through untouched. */
  function handleFetch(url: URL, scope: string): Response | null {
    const prefix = new URL(DOWNLOAD_PATH, scope).pathname;
    if (!url.pathname.startsWith(prefix)) return null;
    const id = url.pathname.slice(prefix.length);
    const entry = pending.get(id);
    if (!entry) return new Response('This download link has expired.', { status: 404 });
    pending.delete(id); // one shot
    const { port } = entry;

    let next: ((m: PortToSw) => void) | null = null;
    let early: PortToSw | null = null;
    let ctl: ReadableStreamDefaultController<Uint8Array> | null = null;
    let finished = false;
    const finish = () => {
      finished = true;
      port.close();
    };
    const apply = (m: PortToSw) => {
      if (!ctl || finished) return;
      if (m.type === 'chunk') ctl.enqueue(m.bytes);
      else if (m.type === 'end') {
        ctl.close();
        port.postMessage({ type: 'done' } satisfies PortToPage);
        finish();
      } else {
        ctl.error(new Error('The download was stopped because the data failed a check.'));
        finish();
      }
    };
    port.onmessage = (ev: MessageEvent<PortToSw>) => {
      const r = next;
      next = null;
      if (r) r(ev.data);
      else if (ev.data.type === 'abort') apply(ev.data); // abort can arrive while no pull is waiting
      else early = ev.data;
    };

    const body = new ReadableStream<Uint8Array>(
      {
        start(c) {
          ctl = c;
        },
        pull() {
          return new Promise<void>((resolve) => {
            if (finished) return resolve();
            if (early) {
              const m = early;
              early = null;
              apply(m);
              return resolve();
            }
            next = (m) => {
              apply(m);
              resolve();
            };
            port.postMessage({ type: 'pull' } satisfies PortToPage);
          });
        },
        cancel() {
          // The user cancelled the download in the browser.
          if (finished) return;
          port.postMessage({ type: 'cancelled' } satisfies PortToPage);
          finish();
        },
      },
      { highWaterMark: 1 },
    );

    const headers: Record<string, string> = {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': contentDisposition(entry.filename),
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cache-Control': 'no-store',
    };
    if (entry.size !== undefined) headers['Content-Length'] = String(entry.size);
    return new Response(body, { status: 200, headers });
  }

  return { handleMessage, handleFetch, pendingCount: () => pending.size };
}

export type DownloadProxy = ReturnType<typeof createDownloadProxy>;
