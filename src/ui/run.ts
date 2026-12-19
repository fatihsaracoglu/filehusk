/**
 * Turning the workbench state into a job: where the output goes (pickers must
 * be opened straight from a user gesture) and the request sent to the worker.
 */
import { Kdf, type KdfParams } from '../core/constants';
import { passphraseBytes } from '../core/keys';
import type { OutputTier } from '../io/capabilities';
import type { Selection } from '../io/selection';
import { NullSink, type OutputSink } from '../io/sink';
import { BlobDownloadSink, StreamDownloadSink } from '../io/sink-download';
import { DirectorySink, SaveFileSink } from '../io/sink-fs';
import { currentServiceWorker } from '../io/stream-download';
import type { CredentialRefs, FileRef, JobRequest } from '../worker/protocol';
import { type EncryptSettings, type Plan, type Secrets, usesKeyFile, usesPassphrase } from './plan';
import { parseKey } from './rawkey';

export type RunKind = 'encrypt' | 'decrypt' | 'verify';

interface PickerWindow {
  showSaveFilePicker?: (o: object) => Promise<FileSystemFileHandle>;
  showDirectoryPicker?: (o: object) => Promise<FileSystemDirectoryHandle>;
}

const NO_KDF: KdfParams = { kdf: Kdf.None, p1: 0, p2: 0, p3: 0 };

/**
 * Where the results go. Call this first thing after the click (or after the
 * click that closed a confirmation dialog). Returns null if the user cancels
 * a picker.
 */
export async function openSink(kind: RunKind, plan: Plan, tier: OutputTier): Promise<OutputSink | null> {
  if (kind === 'verify') return new NullSink();
  const win = window as unknown as PickerWindow;
  try {
    if (tier === 'filesystem') {
      if (kind === 'encrypt' && plan.singleName && win.showSaveFilePicker) {
        const handle = await win.showSaveFilePicker({
          suggestedName: plan.singleName,
          id: 'filehusk-out',
          types: [{ description: 'Filehusk file', accept: { 'application/octet-stream': ['.filehusk'] } }],
        });
        return new SaveFileSink(handle);
      }
      if (win.showDirectoryPicker) {
        const root = await win.showDirectoryPicker({ mode: 'readwrite', id: 'filehusk-out' });
        return new DirectorySink(root, plan.subfolder ? { subfolder: plan.subfolder } : {});
      }
    }
    const sw = await currentServiceWorker();
    return sw ? new StreamDownloadSink(sw) : new BlobDownloadSink();
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') return null;
    throw e;
  }
}

function refs(sel: Selection): FileRef[] {
  return [...sel.files.values()].map((f) => ({ path: f.path, blob: f.file, lastModified: f.lastModified }));
}

export function buildEncrypt(sel: Selection, s: EncryptSettings, secrets: Secrets, archiveName: string, rawKey?: Uint8Array<ArrayBuffer>): JobRequest {
  const pass = usesPassphrase(s.keyMode);
  const credentials: CredentialRefs = {
    passphrase: pass ? passphraseBytes(secrets.passphrase) : undefined,
    keyFile: usesKeyFile(s.keyMode) ? (secrets.keyFile ?? undefined) : undefined,
    rawKey: s.keyMode === 'random' ? rawKey : undefined,
  };
  return {
    kind: 'encrypt',
    files: refs(sel),
    emptyDirs: [...sel.emptyDirs],
    options: {
      layout: s.layout,
      cipher: s.cipher,
      kdf: pass ? s.kdf : NO_KDF,
      compression: s.compression ? 1 : 0,
      chunkLog2: s.chunkLog2,
      encryptNames: s.layout === 'per-file' && s.encryptNames,
      keepTimestamps: s.layout === 'archive' && s.keepTimestamps,
      archiveName,
    },
    credentials,
  };
}

export function buildDecrypt(kind: 'decrypt' | 'verify', sel: Selection, secrets: Secrets, sink: OutputSink): JobRequest {
  const raw = secrets.rawKey.trim() ? parseKey(secrets.rawKey) : null;
  return {
    kind,
    files: refs(sel),
    ...(sink.folders ? {} : { extractArchives: false }),
    credentials: {
      passphrase: secrets.passphrase ? passphraseBytes(secrets.passphrase) : undefined,
      keyFile: secrets.keyFile ?? undefined,
      rawKey: raw ?? undefined,
    },
  };
}
