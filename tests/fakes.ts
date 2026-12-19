/**
 * In-memory stand-ins for browser APIs used by the I/O layer, with the same
 * semantics that matter for safety: createWritable() only commits on close(),
 * abort() discards, removeEntry() refuses non-empty folders unless recursive,
 * and names can be made to fail the way Chromium does on Windows.
 */
import { concat } from '../src/core/bytes';
import { VaultError } from '../src/core/errors';
import type { ClientEvent, JobHandle } from '../src/worker/client';

export class FakeFile {
  data: Uint8Array = new Uint8Array(0);
  readonly name: string;
  constructor(name: string) {
    this.name = name;
  }
}

export class FakeFileHandle {
  readonly kind = 'file' as const;
  readonly name: string;
  readonly file: FakeFile;
  constructor(name: string, file: FakeFile) {
    this.name = name;
    this.file = file;
  }
  async createWritable() {
    const parts: Uint8Array[] = [];
    let state: 'open' | 'closed' | 'aborted' = 'open';
    return {
      write: async (b: Uint8Array) => {
        if (state !== 'open') throw new TypeError('stream closed');
        parts.push(b.slice());
      },
      close: async () => {
        state = 'closed';
        this.file.data = concat(...parts);
      },
      abort: async () => {
        state = 'aborted';
      },
    };
  }
  async getFile() {
    return new File([this.file.data as Uint8Array<ArrayBuffer>], this.name);
  }
}

const notFound = () => new DOMException('not found', 'NotFoundError');

export class FakeDir {
  readonly kind = 'directory' as const;
  readonly entries = new Map<string, FakeDir | FakeFile>();
  readonly name: string;
  readonly badName: RegExp | undefined;
  constructor(name: string, badName?: RegExp) {
    this.name = name;
    this.badName = badName;
  }
  #check(name: string) {
    if (this.badName?.test(name)) throw new TypeError('Name is not allowed.');
  }
  async getDirectoryHandle(name: string, opts?: { create?: boolean }) {
    this.#check(name);
    const e = this.entries.get(name);
    if (e instanceof FakeDir) return e;
    if (e) throw new DOMException('is a file', 'TypeMismatchError');
    if (!opts?.create) throw notFound();
    const d = new FakeDir(name, this.badName);
    this.entries.set(name, d);
    return d;
  }
  async getFileHandle(name: string, opts?: { create?: boolean }) {
    this.#check(name);
    let e = this.entries.get(name);
    if (e instanceof FakeDir) throw new DOMException('is a folder', 'TypeMismatchError');
    if (!e) {
      if (!opts?.create) throw notFound();
      e = new FakeFile(name);
      this.entries.set(name, e);
    }
    return new FakeFileHandle(name, e);
  }
  async removeEntry(name: string, opts?: { recursive?: boolean }) {
    const e = this.entries.get(name);
    if (!e) throw notFound();
    if (e instanceof FakeDir && e.entries.size > 0 && !opts?.recursive) {
      throw new DOMException('not empty', 'InvalidModificationError');
    }
    this.entries.delete(name);
  }
  async *values() {
    for (const [name, e] of this.entries) yield e instanceof FakeDir ? e : new FakeFileHandle(name, e);
  }
  /** Flatten to { 'a/b.txt': bytes, 'empty/': null }. */
  dump(prefix = ''): Map<string, Uint8Array | null> {
    const out = new Map<string, Uint8Array | null>();
    for (const [name, e] of this.entries) {
      const p = prefix ? `${prefix}/${name}` : name;
      if (e instanceof FakeDir) {
        if (e.entries.size === 0) out.set(`${p}/`, null);
        for (const [k, v] of e.dump(p)) out.set(k, v);
      } else out.set(p, e.data);
    }
    return out;
  }
  /** Add a file directly (to simulate what is already on disk). */
  put(path: string, data: Uint8Array) {
    const segs = path.split('/');
    let dir: FakeDir = this;
    for (const s of segs.slice(0, -1)) {
      let next = dir.entries.get(s);
      if (!(next instanceof FakeDir)) {
        next = new FakeDir(s, this.badName);
        dir.entries.set(s, next);
      }
      dir = next;
    }
    const f = new FakeFile(segs.at(-1)!);
    f.data = data;
    dir.entries.set(f.name, f);
  }
}

export const asDir = (d: FakeDir) => d as unknown as FileSystemDirectoryHandle;

/** A JobHandle that replays fixed events; records cancel(). */
export function fakeJob(events: ClientEvent[]): JobHandle & { cancelled: boolean } {
  const state = { cancelled: false };
  return {
    get cancelled() {
      return state.cancelled;
    },
    events: (async function* () {
      for (const e of events) {
        if (state.cancelled) throw new VaultError('CANCELLED', 'The job was cancelled.');
        yield e;
      }
    })(),
    cancel() {
      state.cancelled = true;
    },
  };
}

export const enc = (s: string) => new TextEncoder().encode(s);
