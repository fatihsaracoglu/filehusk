import type { PipeResult } from '../io/sink';
import { errorText, msg } from '../i18n';
import { formatBytes, formatDuration, formatTime } from './format';
import type { RunKind } from './run';

export type RowStatus = 'done' | 'verified' | 'failed' | 'stopped' | 'note';

export interface ResultRow {
  readonly status: RowStatus;
  readonly name: string;
  readonly detail: string;
}

export interface JobRecord {
  readonly id: number;
  readonly title: string;
  readonly time: string;
  readonly rows: readonly ResultRow[];
}

/** What a job left behind. Kept as data and put into words when shown, in the current language. */
export interface FinishedJob {
  readonly id: number;
  readonly at: Date;
  readonly kind: RunKind;
  readonly result: PipeResult;
  readonly labels: ReadonlyMap<number, string>;
  readonly done: ReadonlyMap<number, { readonly files: number; readonly bytesOut: number }>;
  readonly seconds: number;
  readonly inputFiles: number;
}

export const succeeded = (j: FinishedJob): boolean => !j.result.stopped && j.result.failed.length === 0;

export function describeJob(j: FinishedJob): JobRecord {
  const { kind, result: r } = j;
  const t = msg.results;
  const ok = r.succeeded.length;
  const rows: ResultRow[] = [];
  const archived = kind === 'encrypt' && ok === 1 && j.inputFiles > 1;
  for (const u of r.succeeded) {
    const name = j.labels.get(u) ?? '';
    if (kind === 'verify') {
      rows.push({ status: 'verified', name, detail: t.verified });
      continue;
    }
    const d = j.done.get(u);
    const files = archived ? j.inputFiles : (d?.files ?? 1);
    const size = d ? formatBytes(d.bytesOut) : '';
    rows.push({ status: 'done', name, detail: d && files > 1 ? `${msg.files.count(files)} · ${size}` : size });
  }
  for (const f of r.failed) rows.push({ status: 'failed', name: f.label, detail: errorText(f.error) });
  for (const n of r.notices) rows.push({ status: 'note', name: t.emptyFolders, detail: t.emptyFoldersLost(n.count) });
  if (r.stopped) {
    rows.push({ status: 'stopped', name: t.jobs[kind], detail: r.stopped.code === 'CANCELLED' ? t.cancelled(ok > 0) : errorText(r.stopped) });
  }
  if (r.report?.folder) rows.push({ status: 'note', name: r.report.folder, detail: t.newFolder });
  const renamed = r.report?.written.filter((w) => w.as.split('/').pop() !== w.path.split('/').pop()).length ?? 0;
  if (renamed && kind === 'decrypt') rows.push({ status: 'note', name: t.names, detail: t.renamed(renamed) });
  if ((r.report as { flattened?: boolean } | null)?.flattened) rows.push({ status: 'note', name: t.folders, detail: t.flattened });

  const time = j.seconds < 1 ? null : formatDuration(j.seconds);
  const title = r.stopped
    ? t.stoppedAfter(kind, ok)
    : r.failed.length
      ? t.someFailed(kind, ok, ok + r.failed.length, r.failed.length)
      : archived
        ? t.archived(j.inputFiles, time)
        : t.finished(kind, ok, time);
  return { id: j.id, title, time: formatTime(j.at), rows };
}
