/**
 * Download sinks for browsers without File System Access (Firefox, Safari).
 * Downloads cannot hold folders, so files are saved by name only; the UI
 * steers folder jobs to the single-archive mode in these browsers.
 */
import { type FileWriter, type OutputSink, sanitizeName, type SinkReport, type WrittenFile } from './sink';
import { openStreamDownload, type ServiceWorkerEndpoint, type StreamDownloadOptions } from './stream-download';

const leaf = (path: string) => sanitizeName(path.split('/').pop() ?? path);

/** Streams each output file as its own download through the service worker. */
export class StreamDownloadSink implements OutputSink {
  readonly kind = 'stream-download' as const;
  readonly folders = false;
  readonly #sw: ServiceWorkerEndpoint;
  readonly #opts: StreamDownloadOptions;
  readonly #written: WrittenFile[] = [];
  readonly #closedInUnit = new Map<number, WrittenFile[]>();
  #flattened = false;

  constructor(sw: ServiceWorkerEndpoint, opts: StreamDownloadOptions = {}) {
    this.#sw = sw;
    this.#opts = opts;
  }

  async dir(): Promise<void> {
    this.#flattened = true;
  }

  async openFile(unit: number, path: string): Promise<FileWriter> {
    if (path.includes('/')) this.#flattened = true;
    const name = leaf(path);
    // The download starts with the first authenticated bytes (or at close,
    // for an empty file). A file that fails before any chunk passes never
    // shows up in the browser's downloads at all.
    let started: Promise<FileWriter> | null = null;
    const writer = () => (started ??= openStreamDownload(this.#sw, name, this.#opts));
    return {
      write: async (b) => (await writer()).write(b),
      close: async () => {
        await (await writer()).close();
        const list = this.#closedInUnit.get(unit) ?? [];
        list.push({ path, as: name });
        this.#closedInUnit.set(unit, list);
      },
      abort: async () => {
        const w = started && (await started.catch(() => null));
        if (w) await w.abort();
      },
    };
  }

  /** The open download was aborted (the browser marks it failed). Finished downloads cannot be recalled. */
  async discardUnit(unit: number): Promise<boolean> {
    const finished = this.#closedInUnit.get(unit)?.length ?? 0;
    this.#closedInUnit.delete(unit);
    return finished === 0;
  }

  async commitUnit(unit: number): Promise<void> {
    this.#written.push(...(this.#closedInUnit.get(unit) ?? []));
    this.#closedInUnit.delete(unit);
  }

  async finish(): Promise<SinkReport & { flattened: boolean }> {
    return { written: [...this.#written], flattened: this.#flattened };
  }

  async abort(): Promise<void> {}
}

export type Deliver = (name: string, blob: Blob) => void;

export const anchorDeliver: Deliver = (name, blob) => {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.hidden = true;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
};

/**
 * Last resort: collect each output as a Blob and download it only once the
 * whole job has finished. Nothing leaves before every unit has passed, so a
 * failed unit is simply dropped.
 */
export class BlobDownloadSink implements OutputSink {
  readonly kind = 'blob-download' as const;
  readonly folders = false;
  readonly #deliver: Deliver;
  readonly #ready: { name: string; blob: Blob; file: WrittenFile }[] = [];
  readonly #pending = new Map<number, { name: string; blob: Blob; file: WrittenFile }[]>();
  #flattened = false;

  constructor(deliver: Deliver = anchorDeliver) {
    this.#deliver = deliver;
  }

  async dir(): Promise<void> {
    this.#flattened = true;
  }

  async openFile(unit: number, path: string): Promise<FileWriter> {
    if (path.includes('/')) this.#flattened = true;
    const name = leaf(path);
    let parts: BlobPart[] | null = [];
    return {
      write: async (b) => {
        parts?.push(b as Uint8Array<ArrayBuffer>);
      },
      close: async () => {
        const list = this.#pending.get(unit) ?? [];
        list.push({ name, blob: new Blob(parts ?? []), file: { path, as: name } });
        this.#pending.set(unit, list);
        parts = null;
      },
      abort: async () => {
        parts = null;
      },
    };
  }

  async discardUnit(unit: number): Promise<boolean> {
    this.#pending.delete(unit);
    return true;
  }

  async commitUnit(unit: number): Promise<void> {
    this.#ready.push(...(this.#pending.get(unit) ?? []));
    this.#pending.delete(unit);
  }

  async finish(): Promise<SinkReport & { flattened: boolean }> {
    for (const r of this.#ready) this.#deliver(r.name, r.blob);
    return { written: this.#ready.map((r) => r.file), flattened: this.#flattened };
  }

  async abort(): Promise<void> {
    this.#pending.clear();
    this.#ready.length = 0;
  }
}
