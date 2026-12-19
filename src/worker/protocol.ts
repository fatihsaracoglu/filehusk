/**
 * Messages between the UI thread and a crypto worker. One worker runs one job
 * and is then terminated; cancelling is `worker.terminate()`, which also drops
 * every key the worker held.
 *
 * Flow control is pull-based: the UI sends `pull`, the worker answers with
 * exactly one `event` (or `end` / `fatal`). So at most one chunk is in flight
 * and memory stays flat however fast the producer is.
 */
import type { Cipher, Compression, Kdf, KdfParams } from '../core/constants';
import type { ChunkErrorDetail, ErrorCode, ErrorText } from '../core/errors';
import type { JobEvent, Layout } from '../core/jobs';

export interface FileRef {
  readonly path: string;
  readonly blob: Blob;
  readonly lastModified: number;
}

/** Secrets as transferable bytes; the sender's buffers are detached on send. */
export interface CredentialRefs {
  readonly passphrase?: Uint8Array<ArrayBuffer> | undefined;
  readonly keyFile?: Blob | undefined;
  readonly rawKey?: Uint8Array<ArrayBuffer> | undefined;
}

export interface EncryptRequest {
  readonly kind: 'encrypt';
  readonly files: readonly FileRef[];
  readonly emptyDirs: readonly string[];
  readonly options: {
    readonly layout: Layout;
    readonly cipher: Cipher;
    readonly kdf: KdfParams;
    readonly compression: Compression;
    readonly chunkLog2: number;
    readonly encryptNames: boolean;
    readonly keepTimestamps: boolean;
    readonly archiveName: string;
  };
  readonly credentials: CredentialRefs;
}

export interface DecryptRequest {
  readonly kind: 'decrypt' | 'verify';
  readonly files: readonly FileRef[];
  readonly extractArchives?: boolean;
  readonly credentials: CredentialRefs;
}

export interface InspectRequest {
  readonly kind: 'inspect';
  readonly files: readonly FileRef[];
}

export interface CalibrateRequest {
  readonly kind: 'calibrate';
  readonly kdf: Exclude<Kdf, 0>;
  readonly targetMs: number;
}

export type JobRequest = EncryptRequest | DecryptRequest | InspectRequest | CalibrateRequest;

export interface CalibratedEvent {
  readonly t: 'calibrated';
  readonly params: KdfParams;
  readonly estimatedMs: number;
}

export interface SerializedError {
  readonly code: ErrorCode;
  readonly text: ErrorText;
  readonly detail?: ChunkErrorDetail | undefined;
}

export type WireEvent =
  | Exclude<JobEvent, { t: 'unit-failed' }>
  | { readonly t: 'unit-failed'; readonly unit: number; readonly error: SerializedError }
  | CalibratedEvent;

export type ToWorker = { readonly type: 'start'; readonly job: JobRequest } | { readonly type: 'pull' };

export type FromWorker =
  | { readonly type: 'event'; readonly event: WireEvent }
  | { readonly type: 'progress'; readonly done: number; readonly total: number }
  | { readonly type: 'end' }
  | { readonly type: 'fatal'; readonly error: SerializedError };

export interface PortLike {
  postMessage(message: unknown, transfer: Transferable[]): void;
  addEventListener(type: 'message', listener: (ev: MessageEvent) => void): void;
}
