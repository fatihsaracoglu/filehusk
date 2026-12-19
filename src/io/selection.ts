import { toVaultError, VaultError } from '../core/errors';
import { validatePath } from '../core/paths';
import type { Picked } from './input';

export interface SelectedFile {
  readonly path: string;
  readonly file: Blob;
  readonly size: number;
  readonly lastModified: number;
}

export interface Selection {
  readonly files: ReadonlyMap<string, SelectedFile>;
  readonly emptyDirs: ReadonlySet<string>;
}

export const emptySelection: Selection = { files: new Map(), emptyDirs: new Set() };

export interface AddResult {
  readonly selection: Selection;
  readonly added: number;
  readonly duplicates: number;
  readonly rejected: readonly { readonly path: string; readonly reason: VaultError }[];
}

function parents(path: string): string[] {
  const segs = path.split('/');
  return segs.slice(1).map((_, i) => segs.slice(0, i + 1).join('/'));
}

export function addPicked(sel: Selection, picked: Picked): AddResult {
  const files = new Map(sel.files);
  const emptyDirs = new Set(sel.emptyDirs);
  const rejected: { path: string; reason: VaultError }[] = [];
  let added = 0;
  let duplicates = 0;
  const dirsInUse = new Set<string>();
  for (const p of files.keys()) for (const d of parents(p)) dirsInUse.add(d);

  for (const { path, file } of picked.files) {
    let clean: string;
    try {
      clean = validatePath(path);
    } catch (e) {
      rejected.push({ path, reason: toVaultError(e) });
      continue;
    }
    if (files.has(clean)) {
      duplicates++;
      continue;
    }
    if (dirsInUse.has(clean) || parents(clean).some((d) => files.has(d))) {
      rejected.push({ path, reason: new VaultError('INVALID_OPTIONS', ['fileAndFolder']) });
      continue;
    }
    files.set(clean, { path: clean, file, size: file.size, lastModified: file.lastModified });
    for (const d of parents(clean)) {
      dirsInUse.add(d);
      emptyDirs.delete(d);
    }
    added++;
  }
  for (const d of picked.emptyDirs) {
    try {
      const clean = validatePath(d, true);
      if (!dirsInUse.has(clean) && !files.has(clean)) emptyDirs.add(clean);
    } catch (e) {
      rejected.push({ path: d, reason: toVaultError(e) });
    }
  }
  return { selection: { files, emptyDirs }, added, duplicates, rejected };
}

export function removePath(sel: Selection, path: string): Selection {
  const prefix = `${path}/`;
  const files = new Map([...sel.files].filter(([p]) => p !== path && !p.startsWith(prefix)));
  const emptyDirs = new Set([...sel.emptyDirs].filter((d) => d !== path && !d.startsWith(prefix)));
  // A folder whose last file was removed disappears from the tree; it does not become "empty".
  return { files, emptyDirs };
}

export function subtract(sel: Selection, other: Selection): Selection {
  return {
    files: new Map([...sel.files].filter(([p]) => !other.files.has(p))),
    emptyDirs: new Set([...sel.emptyDirs].filter((d) => !other.emptyDirs.has(d))),
  };
}

export interface TreeNode {
  readonly name: string;
  readonly path: string;
  readonly kind: 'dir' | 'file';
  readonly size: number;
  readonly fileCount: number;
  readonly children: readonly TreeNode[];
}

interface MutableNode {
  name: string;
  path: string;
  kind: 'dir' | 'file';
  size: number;
  fileCount: number;
  children: Map<string, MutableNode>;
}

export function buildTree(sel: Selection): TreeNode {
  const root: MutableNode = { name: '', path: '', kind: 'dir', size: 0, fileCount: 0, children: new Map() };
  const dirNode = (path: string): MutableNode => {
    let node = root;
    for (const seg of path.split('/')) {
      let next = node.children.get(seg);
      if (!next) {
        next = {
          name: seg,
          path: node.path ? `${node.path}/${seg}` : seg,
          kind: 'dir',
          size: 0,
          fileCount: 0,
          children: new Map(),
        };
        node.children.set(seg, next);
      }
      node = next;
    }
    return node;
  };
  for (const d of sel.emptyDirs) dirNode(d);
  for (const f of sel.files.values()) {
    const segs = f.path.split('/');
    const name = segs.pop()!;
    const parent = segs.length ? dirNode(segs.join('/')) : root;
    parent.children.set(name, { name, path: f.path, kind: 'file', size: f.size, fileCount: 1, children: new Map() });
    let node = root;
    root.size += f.size;
    root.fileCount++;
    for (const seg of segs) {
      node = node.children.get(seg)!;
      node.size += f.size;
      node.fileCount++;
    }
  }
  const freeze = (n: MutableNode): TreeNode => ({
    name: n.name,
    path: n.path,
    kind: n.kind,
    size: n.size,
    fileCount: n.fileCount,
    children: [...n.children.values()]
      .sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === 'dir' ? -1 : 1))
      .map(freeze),
  });
  return freeze(root);
}

export function totals(sel: Selection): { files: number; bytes: number; emptyDirs: number } {
  let bytes = 0;
  for (const f of sel.files.values()) bytes += f.size;
  return { files: sel.files.size, bytes, emptyDirs: sel.emptyDirs.size };
}

export function defaultArchiveName(sel: Selection): string | null {
  const tops = new Set<string>();
  for (const p of sel.files.keys()) tops.add(p.split('/')[0]!);
  for (const d of sel.emptyDirs) tops.add(d.split('/')[0]!);
  if (tops.size !== 1) return null;
  const only = [...tops][0]!;
  if (sel.files.has(only)) {
    const dot = only.lastIndexOf('.');
    return dot > 0 ? only.slice(0, dot) : only;
  }
  return only;
}
