import type { CSSProperties } from 'react';
import { AlertIcon, CheckIcon, InfoIcon } from './icons';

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

const WORD: Record<RowStatus, string> = { done: 'Done', verified: 'Intact', failed: 'Failed', stopped: 'Stopped', note: 'Note' };

function StatusIcon({ s }: { s: RowStatus }) {
  if (s === 'done' || s === 'verified') return <CheckIcon />;
  if (s === 'note') return <InfoIcon />;
  return <AlertIcon />;
}

export function Results({ history, onClear }: { history: readonly JobRecord[]; onClear: () => void }) {
  if (history.length === 0) return null;
  return (
    <section className="results" aria-labelledby="results-h">
      <div className="results-head">
        <h2 id="results-h">Recent activity</h2>
        <button type="button" className="btn btn-small btn-quiet" onClick={onClear}>
          Clear
        </button>
      </div>
      {history.map((rec) => (
        <div key={rec.id} className="record">
          <h3 className="record-title">
            {rec.title} <span className="meta num">{rec.time}</span>
          </h3>
          <ul className="result-rows" role="list">
            {rec.rows.map((r, i) => (
              <li key={i} className={`result result-${r.status}`} style={{ '--i': i } as CSSProperties}>
                <span className="result-status">
                  <span className="badge">
                    <StatusIcon s={r.status} />
                    {WORD[r.status]}
                  </span>
                </span>
                <span className="result-name">{r.name}</span>
                <span className="result-detail">{r.detail}</span>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}
