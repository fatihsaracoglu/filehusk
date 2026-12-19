import { useState } from 'react';
import { Kdf, type KdfParams } from '../core/constants';
import type { HeaderSummary } from '../core/header';
import { buildTree, type Selection, totals, type TreeNode } from '../io/selection';
import { errorText, msg } from '../i18n';
import type { Credential } from '../i18n/en';
import { formatBinary, formatBytes } from './format';
import { AlertIcon, ChevronIcon, CloseIcon, FileIcon, FolderIcon, InfoIcon, PlusIcon, TrayIcon } from './icons';
import type { VaultInfo } from './plan';
import { StepHead } from './Step';

export interface Notice {
  /** A function, so that switching the language changes it too. */
  readonly text: () => string;
  readonly tone: 'info' | 'warn';
  readonly action?: { readonly label: () => string; readonly run: () => void } | undefined;
}

interface Props {
  readonly mode: 'encrypt' | 'decrypt';
  readonly selection: Selection;
  readonly info: ReadonlyMap<Blob, VaultInfo>;
  readonly dragActive: boolean;
  readonly notices: readonly Notice[];
  readonly problem: string | null;
  readonly onDismissNotices: () => void;
  readonly onAddFiles: () => void;
  readonly onAddFolder: () => void;
  readonly onRemove: (path: string) => void;
  readonly onRemoveUnreadable: () => void;
  readonly onClear: () => void;
  readonly done: boolean;
}

const PAGE = 500;

function kdfShort(k: KdfParams): string {
  switch (k.kdf) {
    case Kdf.Argon2id:
      return `Argon2id ${formatBinary(k.p1 * 1024)}`;
    case Kdf.Scrypt:
      return `scrypt N=2^${k.p1}`;
    case Kdf.Pbkdf2Sha256:
      return msg.kdf.pbkdf2(k.p1);
    default:
      return '';
  }
}

function describe(s: HeaderSummary): string {
  const needs: Credential[] = [];
  if (s.needsPassphrase) needs.push('passphrase');
  if (s.needsKeyFile) needs.push('keyFile');
  if (s.needsRawKey) needs.push('rawKey');
  const t = msg.files;
  return [t.kinds[s.mode], s.cipher, kdfShort(s.kdf), t.chunks(formatBinary(s.chunkSize)), s.compressed && t.compressed, t.needs(needs)].filter(Boolean).join(' · ');
}

export function FilePanel(p: Props) {
  const [open, setOpen] = useState<ReadonlyMap<string, boolean>>(new Map());
  const [more, setMore] = useState<ReadonlySet<string>>(new Set());
  const t = totals(p.selection);
  const empty = t.files === 0 && t.emptyDirs === 0;
  const tree = buildTree(p.selection);
  const fileOf = (path: string) => p.selection.files.get(path)?.file;
  const unreadable = p.mode === 'decrypt' ? [...p.selection.files.values()].filter((f) => p.info.get(f.file)?.state === 'error').length : 0;

  const isOpen = (n: TreeNode, depth: number) => open.get(n.path) ?? depth === 0;
  const toggle = (n: TreeNode, depth: number) => setOpen((m) => new Map(m).set(n.path, !isOpen(n, depth)));

  const rows = (node: TreeNode, depth: number) => {
    const all = node.children;
    const shown = more.has(node.path) ? all : all.slice(0, PAGE);
    return (
      <ul className="tree" role="list">
        {shown.map((c, i) => {
          const style = { '--depth': depth, '--i': Math.min(i, 12) } as React.CSSProperties;
          if (c.kind === 'dir') {
            const expanded = isOpen(c, depth);
            return (
              <li key={c.path}>
                <div className="row" style={style}>
                  <button type="button" className="disclosure" aria-expanded={expanded} onClick={() => toggle(c, depth)}>
                    <ChevronIcon className={expanded ? 'chev open' : 'chev'} />
                    <FolderIcon />
                    <span className="name">{c.name}</span>
                  </button>
                  <span className="meta num">
                    {c.fileCount ? `${msg.files.count(c.fileCount)} · ${formatBytes(c.size)}` : msg.files.empty}
                  </span>
                  <button type="button" className="remove" aria-label={msg.files.removeFolder(c.name)} onClick={() => p.onRemove(c.path)}>
                    <CloseIcon />
                  </button>
                </div>
                {expanded && c.children.length > 0 && rows(c, depth + 1)}
              </li>
            );
          }
          const blob = fileOf(c.path);
          const vi = p.mode === 'decrypt' && blob ? p.info.get(blob) : undefined;
          return (
            <li key={c.path}>
              <div className={`row file${vi?.state === 'error' ? ' bad' : ''}`} style={style}>
                <span className="leaf">
                  <span className="chev-space" />
                  <FileIcon />
                  <span className="name-wrap">
                    <span className="name">{c.name}</span>
                    {p.mode === 'decrypt' && (
                      <span className={`sub${vi?.state === 'error' ? ' sub-bad' : ''}`}>
                        {!vi ? msg.files.readingHeader : vi.state === 'ok' ? describe(vi.summary) : errorText(vi.error)}
                      </span>
                    )}
                  </span>
                </span>
                <span className="meta num">{formatBytes(c.size)}</span>
                <button type="button" className="remove" aria-label={msg.files.remove(c.name)} onClick={() => p.onRemove(c.path)}>
                  <CloseIcon />
                </button>
              </div>
            </li>
          );
        })}
        {shown.length < all.length && (
          <li>
            <div className="row" style={{ '--depth': depth } as React.CSSProperties}>
              <button type="button" className="link more" onClick={() => setMore((s) => new Set(s).add(node.path))}>
                {msg.files.showMore(all.length - shown.length)}
              </button>
            </div>
          </li>
        )}
      </ul>
    );
  };

  const addButtons = (primary: boolean) => (
    <>
      <button type="button" id="add-files" className={primary ? 'btn btn-primary' : 'btn'} onClick={p.onAddFiles} aria-keyshortcuts="Control+O Meta+O">
        <PlusIcon />
        {msg.files.add}
      </button>
      <button type="button" className="btn" onClick={p.onAddFolder}>
        <FolderIcon />
        {msg.files.addFolder}
      </button>
    </>
  );

  return (
    <section className={`step files${p.dragActive ? ' drop-active' : ''}${empty ? ' is-empty' : ''}`} aria-labelledby="files-h">
      <StepHead
        n={1}
        id="files-h"
        title={p.mode === 'encrypt' ? msg.files.encryptTitle : msg.files.decryptTitle}
        done={p.done}
        meta={!empty && `${msg.files.count(t.files)} · ${formatBytes(t.bytes)}`}
      />

      <div className="step-body">
        {p.notices.length > 0 && (
          <div className="notices" role="status">
            <div className="notices-list">
              {p.notices.map((n, i) => (
                <p key={i} className={`notice notice-${n.tone}`}>
                  {n.tone === 'warn' ? <AlertIcon /> : <InfoIcon />}
                  <span>
                    {n.text()}
                    {n.action && (
                      <>
                        {' '}
                        <button type="button" className="link" onClick={n.action.run}>
                          {n.action.label()}
                        </button>
                      </>
                    )}
                  </span>
                </p>
              ))}
            </div>
            <button type="button" className="icon-btn notices-close" aria-label={msg.files.dismissAll} title={msg.files.dismiss} onClick={p.onDismissNotices}>
              <CloseIcon />
            </button>
          </div>
        )}

        {empty ? (
          <div className="dropzone">
            <span className="drop-icon" aria-hidden="true">
              <TrayIcon />
            </span>
            <p className="drop-title">{msg.files.dropHere}</p>
            <p className="drop-sub">
              {p.mode === 'encrypt' ? msg.files.dropEncrypt : msg.files.dropDecrypt}
            </p>
            <div className="drop-actions">{addButtons(true)}</div>
            <p className="drop-kbd">
              {msg.files.orPress} <kbd>Ctrl</kbd> / <kbd>⌘</kbd> <kbd>O</kbd>
            </p>
            {p.problem && <p className="field-error">{p.problem}</p>}
          </div>
        ) : (
          <>
            <div className="tree-wrap">{rows(tree, 0)}</div>
            <div className="files-actions">
              {addButtons(false)}
              <span className="spacer" />
              {unreadable > 0 && (
                <button type="button" className="btn btn-danger-quiet" onClick={p.onRemoveUnreadable}>
                  {msg.files.removeUnreadable(unreadable)}
                </button>
              )}
              <button type="button" className="btn btn-quiet" onClick={p.onClear}>
                {msg.clear}
              </button>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
