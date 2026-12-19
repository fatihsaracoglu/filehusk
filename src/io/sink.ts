/**
 * Output sinks and the driver that feeds job events into them.
 *
 * The fail-closed rule (FORMAT.md §8) lives here: when a unit fails, its open
 * file is aborted and everything already written for that unit is removed. A
 * sink that cannot take written data back (a finished download) says so, and
 * the driver then stops the whole job rather than leave untrusted output.
 */
import { toVaultError, VaultError } from '../core/errors';
import type { ClientEvent, JobHandle } from '../worker/client';

export interface FileWriter {
  write(bytes: Uint8Array): Promise<void>;
  close(): Promise<void>;
  /** Discard this file's data. Never throws. */
  abort(): Promise<void>;
}

export interface WrittenFile {
  /** Path the job asked for. */
  readonly path: string;
  /** Where it actually went (after collision renames or name fixes), relative to the output. */
  readonly as: string;
}

export interface SinkReport {
  readonly written: readonly WrittenFile[];
  /** Folder the output went into, if the sink created one. */
  readonly folder?: string | undefined;
}

export interface OutputSink {
  readonly kind: 'directory' | 'save-file' | 'stream-download' | 'blob-download';
  /** Can recreate folder trees. Download sinks cannot. */
  readonly folders: boolean;
  dir(unit: number, path: string): Promise<void>;
  openFile(unit: number, path: string): Promise<FileWriter>;
  /** Remove what a failed unit wrote. false = impossible; the job must stop. */
  discardUnit(unit: number): Promise<boolean>;
  commitUnit(unit: number): Promise<void>;
  finish(): Promise<SinkReport>;
  /** Job stopped: discard anything not yet committed. Never throws. */
  abort(): Promise<void>;
}

export interface UnitFailure {
  readonly unit: number;
  readonly label: string;
  readonly error: VaultError;
}

export interface PipeResult {
  readonly succeeded: readonly number[];
  readonly failed: readonly UnitFailure[];
  readonly notices: readonly Extract<ClientEvent, { t: 'notice' }>[];
  /** Set when the job as a whole stopped (cancel, fatal error, or a sink that could not discard). */
  readonly stopped: VaultError | null;
  readonly report: SinkReport | null;
}

/**
 * Run a job into a sink. Returns a summary; never throws for unit or job
 * failures (those are in the result).
 */
export async function pipeJob(
  job: JobHandle,
  sink: OutputSink,
  onEvent?: (e: ClientEvent) => void,
): Promise<PipeResult> {
  const labels = new Map<number, string>();
  const succeeded: number[] = [];
  const failed: UnitFailure[] = [];
  const notices: Extract<ClientEvent, { t: 'notice' }>[] = [];
  let writer: FileWriter | null = null;
  let currentUnit = -1;
  let stopped: VaultError | null = null;

  const closeWriterBadly = async () => {
    const w = writer;
    writer = null;
    await w?.abort();
  };

  try {
    for await (const e of job.events) {
      onEvent?.(e);
      switch (e.t) {
        case 'unit-start':
          labels.set(e.unit, e.label);
          currentUnit = e.unit;
          break;
        case 'notice':
          notices.push(e);
          break;
        case 'dir':
          await sink.dir(e.unit, e.path);
          break;
        case 'file-start':
          if (writer) throw new VaultError('INTERNAL', 'A file started before the previous one ended.');
          writer = await sink.openFile(e.unit, e.path);
          break;
        case 'data':
          if (!writer) throw new VaultError('INTERNAL', 'Data arrived outside a file.');
          await writer.write(e.bytes);
          break;
        case 'file-end': {
          const w = writer;
          writer = null;
          await w?.close();
          break;
        }
        case 'unit-done':
          await sink.commitUnit(e.unit);
          succeeded.push(e.unit);
          break;
        case 'unit-failed': {
          await closeWriterBadly();
          failed.push({ unit: e.unit, label: labels.get(e.unit) ?? '', error: e.error });
          if (!(await sink.discardUnit(e.unit))) {
            stopped = new VaultError(
              'INTERNAL',
              'Stopped: part of a failed file had already been saved and could not be taken back, so nothing more was written.',
            );
            job.cancel();
          }
          break;
        }
        default:
          break;
      }
      if (stopped) break;
    }
  } catch (err) {
    // Job-level failure (cancel, fatal) or the sink itself failed (disk full, download cancelled).
    stopped = toVaultError(err);
    job.cancel();
    await closeWriterBadly();
    if (currentUnit >= 0 && !succeeded.includes(currentUnit) && !failed.some((f) => f.unit === currentUnit)) {
      await sink.discardUnit(currentUnit).catch(() => false);
    }
  }

  if (stopped) {
    await closeWriterBadly();
    await sink.abort();
    return { succeeded, failed, notices, stopped, report: null };
  }
  return { succeeded, failed, notices, stopped: null, report: await sink.finish() };
}

/** For "Verify only": the job produces no files, so nothing is written. */
export class NullSink implements OutputSink {
  readonly kind = 'directory' as const;
  readonly folders = true;
  async dir(): Promise<void> {}
  async openFile(): Promise<FileWriter> {
    throw new VaultError('INTERNAL', 'Verification produced output, which it never should.');
  }
  async discardUnit(): Promise<boolean> {
    return true;
  }
  async commitUnit(): Promise<void> {}
  async finish(): Promise<SinkReport> {
    return { written: [] };
  }
  async abort(): Promise<void> {}
}

// ---------- file names ----------

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

/** Make one path segment acceptable to every mainstream file system. */
export function sanitizeName(name: string): string {
  let n = name.replace(/[<>:"|?*\\/\u0000-\u001f]/g, '_').replace(/[. ]+$/, (m) => '_'.repeat(m.length));
  if (WINDOWS_RESERVED.test(n)) n = `_${n}`;
  return n || '_';
}

/** "a.txt" → "a (2).txt"; "a.pdf.filehusk" → "a.pdf (2).filehusk"; "folder" → "folder (2)". */
export function numbered(name: string, n: number, isDir = false): string {
  const dot = isDir ? -1 : name.lastIndexOf('.');
  return dot > 0 ? `${name.slice(0, dot)} (${n})${name.slice(dot)}` : `${name} (${n})`;
}
