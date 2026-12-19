/**
 * Getting files in: drag and drop, native pickers where they exist, and
 * <input type="file"> fallbacks everywhere else. Every path produced here is
 * relative and '/'-separated; validation happens in the selection model.
 */
import { hasMagic } from '../core/header';

export interface PickedFile {
  readonly path: string;
  readonly file: File;
}

export interface Picked {
  readonly files: readonly PickedFile[];
  /** Folders that contain nothing at all (only some sources can report these). */
  readonly emptyDirs: readonly string[];
}

const EMPTY: Picked = { files: [], emptyDirs: [] };

function isAbort(e: unknown): boolean {
  return e instanceof DOMException && e.name === 'AbortError';
}

// ---------- drag and drop ----------

/**
 * Must be called synchronously inside the `drop` handler: DataTransferItems
 * become unusable once the event handler returns.
 */
export function captureDrop(dt: DataTransfer): () => Promise<Picked> {
  const entries: FileSystemEntry[] = [];
  const looseFiles: File[] = [];
  for (const item of Array.from(dt.items)) {
    if (item.kind !== 'file') continue;
    const entry = typeof item.webkitGetAsEntry === 'function' ? item.webkitGetAsEntry() : null;
    if (entry) entries.push(entry);
    else {
      const f = item.getAsFile();
      if (f) looseFiles.push(f);
    }
  }
  if (entries.length === 0 && looseFiles.length === 0) looseFiles.push(...Array.from(dt.files));
  return async () => {
    const out: PickedFile[] = looseFiles.map((file) => ({ path: file.name, file }));
    const emptyDirs: string[] = [];
    for (const e of entries) await walkEntry(e, out, emptyDirs);
    return { files: out, emptyDirs };
  };
}

function entryPath(e: FileSystemEntry): string {
  return e.fullPath.replace(/^\/+/, '');
}

function fileOf(e: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => e.file(resolve, reject));
}

/** readEntries returns batches (100 in Chromium); call until it returns none. */
async function readAll(dir: FileSystemDirectoryEntry): Promise<FileSystemEntry[]> {
  const reader = dir.createReader();
  const all: FileSystemEntry[] = [];
  for (;;) {
    const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
    if (batch.length === 0) return all;
    all.push(...batch);
  }
}

async function walkEntry(e: FileSystemEntry, out: PickedFile[], emptyDirs: string[]): Promise<void> {
  if (e.isFile) {
    out.push({ path: entryPath(e), file: await fileOf(e as FileSystemFileEntry) });
    return;
  }
  if (e.isDirectory) {
    const children = await readAll(e as FileSystemDirectoryEntry);
    if (children.length === 0) emptyDirs.push(entryPath(e));
    for (const c of children) await walkEntry(c, out, emptyDirs);
  }
}

// ---------- native pickers (Chromium) ----------

interface OpenFilePickerWindow {
  showOpenFilePicker(opts?: { multiple?: boolean; id?: string }): Promise<FileSystemFileHandle[]>;
  showDirectoryPicker(opts?: { mode?: 'read' | 'readwrite'; id?: string }): Promise<FileSystemDirectoryHandle>;
}

const w = () => window as unknown as Partial<OpenFilePickerWindow>;

async function walkHandle(dir: FileSystemDirectoryHandle, prefix: string, out: PickedFile[], emptyDirs: string[]) {
  let any = false;
  for await (const handle of dir.values()) {
    any = true;
    const path = `${prefix}/${handle.name}`;
    if (handle.kind === 'file') out.push({ path, file: await (handle as FileSystemFileHandle).getFile() });
    else await walkHandle(handle as FileSystemDirectoryHandle, path, out, emptyDirs);
  }
  if (!any) emptyDirs.push(prefix);
}

// ---------- <input type=file> fallback ----------

function viaInput(directory: boolean, multiple: boolean): Promise<File[] | null> {
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.multiple = multiple;
    if (directory) input.webkitdirectory = true;
    input.hidden = true;
    const done = (files: File[] | null) => {
      input.remove();
      resolve(files);
    };
    input.addEventListener('change', () => done(input.files ? Array.from(input.files) : []), { once: true });
    input.addEventListener('cancel', () => done(null), { once: true });
    document.body.append(input);
    input.click();
  });
}

// ---------- public API: call these directly from a click handler ----------

/** Choose one or more files. Resolves null if the user cancels. */
export async function pickFiles(multiple = true): Promise<Picked | null> {
  const win = w();
  if (typeof win.showOpenFilePicker === 'function') {
    try {
      const handles = await win.showOpenFilePicker({ multiple, id: 'filehusk-files' });
      const files = await Promise.all(handles.map((h) => h.getFile()));
      return { files: files.map((file) => ({ path: file.name, file })), emptyDirs: [] };
    } catch (e) {
      if (isAbort(e)) return null;
      throw e;
    }
  }
  const files = await viaInput(false, multiple);
  return files ? { files: files.map((file) => ({ path: file.name, file })), emptyDirs: [] } : null;
}

/** Choose a folder. Resolves null if the user cancels. */
export async function pickFolder(): Promise<Picked | null> {
  const win = w();
  if (typeof win.showDirectoryPicker === 'function') {
    try {
      const root = await win.showDirectoryPicker({ mode: 'read', id: 'filehusk-folder' });
      const out: PickedFile[] = [];
      const emptyDirs: string[] = [];
      await walkHandle(root, root.name, out, emptyDirs);
      // The chosen folder itself being empty is still worth keeping.
      return { files: out, emptyDirs };
    } catch (e) {
      if (isAbort(e)) return null;
      throw e;
    }
  }
  const files = await viaInput(true, true);
  if (!files) return null;
  // webkitdirectory cannot see empty folders; the UI says so in this case.
  return { files: files.map((file) => ({ path: file.webkitRelativePath || file.name, file })), emptyDirs: [] };
}

/** Choose a key file (any file). */
export async function pickKeyFile(): Promise<File | null> {
  const picked = await pickFiles(false);
  return picked?.files[0]?.file ?? null;
}

/** True if the file starts with the Filehusk magic bytes. Reads 8 bytes. */
export async function isVault(file: Blob): Promise<boolean> {
  if (file.size < 14) return false;
  return hasMagic(new Uint8Array(await file.slice(0, 8).arrayBuffer()));
}

export const NOTHING_PICKED = EMPTY;
