/**
 * File System Access sinks (Chromium): stream into a folder or a single file
 * the user picked. Writes go through createWritable(), whose swap file is only
 * committed on close() and discarded on abort().
 *
 * Never overwrites: every file gets a name that does not exist yet. Output of
 * more than one file goes into a new subfolder, so nothing mixes with what was
 * already there.
 */
import { VaultError } from '../core/errors';
import { type FileWriter, numbered, type OutputSink, sanitizeName, type SinkReport, type WrittenFile } from './sink';

function isNotFound(e: unknown): boolean {
  return e instanceof DOMException && (e.name === 'NotFoundError' || e.name === 'TypeMismatchError');
}

/** Chromium throws TypeError("Name is not allowed") for names the OS rejects. */
function isBadName(e: unknown): boolean {
  return e instanceof TypeError;
}

async function exists(dir: FileSystemDirectoryHandle, name: string): Promise<boolean> {
  try {
    await dir.getFileHandle(name);
    return true;
  } catch (e) {
    if (isBadName(e)) throw e;
    if (!isNotFound(e)) return true; // e.g. TypeMismatchError: something else has that name
  }
  try {
    await dir.getDirectoryHandle(name);
    return true;
  } catch (e) {
    if (isBadName(e)) throw e;
    return !isNotFound(e);
  }
}

/** First name in [name, name (2), name (3), …] that is free, sanitising if the OS rejects it. */
async function freeName(dir: FileSystemDirectoryHandle, name: string, isDir: boolean): Promise<string> {
  let base = name;
  try {
    await exists(dir, base);
  } catch (e) {
    if (!isBadName(e)) throw e;
    base = sanitizeName(name);
  }
  if (!(await exists(dir, base))) return base;
  for (let n = 2; n < 10_000; n++) {
    const candidate = numbered(base, n, isDir);
    if (!(await exists(dir, candidate))) return candidate;
  }
  throw new VaultError('INTERNAL', 'Could not find a free file name.');
}

interface Created {
  readonly parent: FileSystemDirectoryHandle;
  readonly name: string;
  readonly depth: number;
  /** For folders: the job path, to drop it from the handle cache on discard. */
  readonly jobPath?: string;
}

export interface DirectorySinkOptions {
  /** Put everything in a new subfolder with (a free variant of) this name. */
  readonly subfolder?: string | undefined;
}

export class DirectorySink implements OutputSink {
  readonly kind = 'directory' as const;
  readonly folders = true;
  readonly #root: FileSystemDirectoryHandle;
  readonly #subfolderName: string | undefined;
  #base: Promise<{ dir: FileSystemDirectoryHandle; name: string | undefined }> | null = null;
  /** Directory handles by job path, so each folder is resolved once. */
  readonly #dirs = new Map<string, { handle: FileSystemDirectoryHandle; as: string }>();
  readonly #createdFiles = new Map<number, Created[]>();
  readonly #createdDirs = new Map<number, Created[]>();
  readonly #written: WrittenFile[] = [];
  readonly #uncommitted = new Map<number, WrittenFile[]>();

  constructor(root: FileSystemDirectoryHandle, opts: DirectorySinkOptions = {}) {
    this.#root = root;
    this.#subfolderName = opts.subfolder;
  }

  #baseDir() {
    this.#base ??= (async () => {
      if (!this.#subfolderName) return { dir: this.#root, name: undefined };
      const name = await freeName(this.#root, this.#subfolderName, true);
      const dir = await this.#root.getDirectoryHandle(name, { create: true });
      return { dir, name };
    })();
    return this.#base;
  }

  #track(map: Map<number, Created[]>, unit: number, c: Created) {
    const list = map.get(unit) ?? [];
    list.push(c);
    map.set(unit, list);
  }

  async #ensureDir(unit: number, path: string): Promise<{ handle: FileSystemDirectoryHandle; as: string }> {
    const known = this.#dirs.get(path);
    if (known) return known;
    const base = await this.#baseDir();
    let handle = base.dir;
    let as = '';
    const segs = path.split('/');
    for (let i = 0; i < segs.length; i++) {
      const jobPath = segs.slice(0, i + 1).join('/');
      const cached = this.#dirs.get(jobPath);
      if (cached) {
        handle = cached.handle;
        as = cached.as;
        continue;
      }
      // A folder that already exists (only possible without a fresh subfolder)
      // is entered, never replaced; files inside still get free names.
      let name = segs[i]!;
      let created = false;
      let child: FileSystemDirectoryHandle;
      try {
        child = await handle.getDirectoryHandle(name);
      } catch (e) {
        if (isBadName(e)) name = sanitizeName(name);
        try {
          child = await handle.getDirectoryHandle(name);
        } catch {
          name = await freeName(handle, name, true);
          child = await handle.getDirectoryHandle(name, { create: true });
          created = true;
        }
      }
      if (created) this.#track(this.#createdDirs, unit, { parent: handle, name, depth: i, jobPath });
      as = as ? `${as}/${name}` : name;
      this.#dirs.set(jobPath, { handle: child, as });
      handle = child;
    }
    return { handle, as };
  }

  async dir(unit: number, path: string): Promise<void> {
    await this.#ensureDir(unit, path);
  }

  async openFile(unit: number, path: string): Promise<FileWriter> {
    const slash = path.lastIndexOf('/');
    const parent = slash === -1 ? { handle: (await this.#baseDir()).dir, as: '' } : await this.#ensureDir(unit, path.slice(0, slash));
    const name = await freeName(parent.handle, path.slice(slash + 1), false);
    const fh = await parent.handle.getFileHandle(name, { create: true });
    // Track at once: an empty file now exists and must go if the unit fails.
    this.#track(this.#createdFiles, unit, { parent: parent.handle, name, depth: 0 });
    const ws = await fh.createWritable({ keepExistingData: false });
    const entry = { path, as: parent.as ? `${parent.as}/${name}` : name };
    const pending = this.#uncommitted.get(unit) ?? [];
    pending.push(entry);
    this.#uncommitted.set(unit, pending);
    let open = true;
    return {
      async write(bytes) {
        await ws.write(bytes as Uint8Array<ArrayBuffer>);
      },
      async close() {
        open = false;
        await ws.close();
      },
      async abort() {
        if (!open) return;
        open = false;
        await ws.abort().catch(() => {});
      },
    };
  }

  async discardUnit(unit: number): Promise<boolean> {
    for (const f of this.#createdFiles.get(unit) ?? []) await f.parent.removeEntry(f.name).catch(() => {});
    const dirs = [...(this.#createdDirs.get(unit) ?? [])].sort((a, b) => b.depth - a.depth);
    for (const d of dirs) {
      // Non-recursive: a folder another unit also wrote into stays.
      await d.parent.removeEntry(d.name).catch(() => {});
    }
    for (const d of dirs) {
      for (const p of [...this.#dirs.keys()]) if (p === d.jobPath || p.startsWith(`${d.jobPath}/`)) this.#dirs.delete(p);
    }
    this.#createdFiles.delete(unit);
    this.#createdDirs.delete(unit);
    this.#uncommitted.delete(unit);
    return true;
  }

  async commitUnit(unit: number): Promise<void> {
    this.#written.push(...(this.#uncommitted.get(unit) ?? []));
    this.#uncommitted.delete(unit);
    this.#createdFiles.delete(unit);
    this.#createdDirs.delete(unit);
  }

  async finish(): Promise<SinkReport> {
    const base = this.#base ? await this.#base : null;
    return { written: [...this.#written], folder: base?.name };
  }

  async abort(): Promise<void> {
    for (const unit of [...this.#createdFiles.keys(), ...this.#createdDirs.keys()]) await this.discardUnit(unit);
    // Remove the fresh subfolder too, if nothing committed ended up in it.
    if (this.#base && this.#written.length === 0) {
      const base = await this.#base.catch(() => null);
      if (base?.name) await this.#root.removeEntry(base.name).catch(() => {});
    }
  }
}

/** A single file chosen with showSaveFilePicker. Accepts exactly one output file. */
export class SaveFileSink implements OutputSink {
  readonly kind = 'save-file' as const;
  readonly folders = false;
  readonly #handle: FileSystemFileHandle;
  #used = false;
  #written: WrittenFile | null = null;
  #pending: WrittenFile | null = null;

  constructor(handle: FileSystemFileHandle) {
    this.#handle = handle;
  }

  async dir(): Promise<void> {
    throw new VaultError('INVALID_OPTIONS', 'A single save target cannot hold folders. Choose a folder instead.');
  }

  async openFile(_unit: number, path: string): Promise<FileWriter> {
    if (this.#used) throw new VaultError('INVALID_OPTIONS', 'This job writes more than one file. Choose a folder instead.');
    this.#used = true;
    const ws = await this.#handle.createWritable({ keepExistingData: false });
    this.#pending = { path, as: this.#handle.name };
    let open = true;
    return {
      async write(bytes) {
        await ws.write(bytes as Uint8Array<ArrayBuffer>);
      },
      async close() {
        open = false;
        await ws.close();
      },
      async abort() {
        if (!open) return;
        open = false;
        await ws.abort().catch(() => {});
      },
    };
  }

  async discardUnit(): Promise<boolean> {
    // The writable was aborted before close, so the target was never replaced.
    // If the picker created an empty file, remove it where the browser allows.
    const h = this.#handle as FileSystemFileHandle & { remove?: () => Promise<void> };
    if (this.#pending && typeof h.remove === 'function') await h.remove().catch(() => {});
    this.#pending = null;
    return true;
  }

  async commitUnit(): Promise<void> {
    this.#written = this.#pending;
    this.#pending = null;
  }

  async finish(): Promise<SinkReport> {
    return { written: this.#written ? [this.#written] : [] };
  }

  async abort(): Promise<void> {
    await this.discardUnit();
  }
}
