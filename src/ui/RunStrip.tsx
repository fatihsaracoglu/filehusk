import { formatBytes, formatDuration, formatPercent, formatRate } from './format';
import { msg } from '../i18n';
import { AlertIcon, CheckIcon, JobMark } from './icons';
import type { Plan } from './plan';
import type { RunKind } from './run';

export interface JobView {
  readonly kind: RunKind;
  readonly phase: 'starting' | 'deriving-key' | 'processing';
  readonly done: number;
  readonly total: number;
  readonly startedAt: number;
  readonly rate: number;
  readonly unitLabel: string;
  readonly cancelling: boolean;
}

function phaseText(j: JobView): string {
  if (j.cancelling) return msg.run.cancelling;
  if (j.phase === 'starting') return msg.run.starting;
  if (j.phase === 'deriving-key') return msg.run.derivingKey;
  return j.unitLabel ? msg.run.workingOn(j.kind, j.unitLabel) : msg.run.working[j.kind];
}

function Progress({ job }: { job: JobView }) {
  const frac = job.total ? job.done / job.total : 0;
  const pct = formatPercent(frac);
  const elapsed = (performance.now() - job.startedAt) / 1000;
  const eta = job.rate > 0 && elapsed > 1.5 && job.phase === 'processing' ? (job.total - job.done) / job.rate : null;
  const figures = [
    pct,
    job.total ? msg.run.doneOf(formatBytes(job.done), formatBytes(job.total)) : null,
    job.rate > 0 && job.phase === 'processing' ? formatRate(job.rate) : null,
    eta !== null ? msg.run.timeLeft(formatDuration(eta)) : null,
  ]
    .filter(Boolean)
    .join(' · ');
  return (
    <div className="progress">
      <JobMark kind={job.kind} />
      <div className="progress-text">
        <span className="progress-phase">{phaseText(job)}</span>
        <span className="num">{figures}</span>
      </div>
      <div
        className={`bar${job.phase === 'deriving-key' ? ' bar-busy' : ''}`}
        role="progressbar"
        aria-label={msg.run.progress}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.floor(frac * 100)}
        aria-valuetext={`${pct}, ${phaseText(job)}`}
      >
        <div className="bar-fill" style={{ transform: `translateX(${(frac - 1) * 100}%)` }} />
      </div>
    </div>
  );
}

export interface Outcome {
  readonly ok: boolean;
  readonly title: string;
}

interface Props {
  readonly mode: 'encrypt' | 'decrypt';
  readonly plan: Plan;
  readonly attempted: boolean;
  readonly job: JobView | null;
  readonly outcome: Outcome | null;
  readonly onRun: (k: RunKind) => void;
  readonly onCancel: () => void;
}

export function RunStrip({ mode, plan, attempted, job, outcome, onRun, onCancel }: Props) {
  const first = plan.problems[0];
  const ready = plan.problems.length === 0 ? ' ready' : '';
  return (
    <section className={`run${job ? ' running' : ''}`} aria-label={mode === 'encrypt' ? msg.encrypt : msg.decrypt}>
      {job ? (
        <Progress job={job} />
      ) : (
        <div className="run-text">
          {outcome && (
            <p className={outcome.ok ? 'outcome' : 'outcome outcome-bad'}>
              <span className="outcome-icon">{outcome.ok ? <CheckIcon /> : <AlertIcon />}</span>
              {outcome.title}
            </p>
          )}
          <p className="summary" id="run-summary">
            {plan.sentence}
          </p>
          {first && plan.sentence !== first.message && (
            <p className={attempted ? 'run-problem field-error' : 'run-problem'}>{msg.run.toContinue(first.message)}</p>
          )}
        </div>
      )}
      <div className="run-actions">
        {job ? (
          <button type="button" className="btn btn-lg" onClick={onCancel} disabled={job.cancelling} aria-keyshortcuts="Escape" title="Esc">
            {msg.cancel}
          </button>
        ) : mode === 'encrypt' ? (
          <button
            type="button"
            className={`btn btn-primary btn-lg${ready}`}
            onClick={() => onRun('encrypt')}
            aria-describedby="run-summary"
            aria-keyshortcuts="Control+Enter Meta+Enter"
            title={msg.run.shortcut}
          >
            {msg.encrypt}
          </button>
        ) : (
          <>
            <button type="button" className="btn btn-lg" onClick={() => onRun('verify')}>
              {msg.verifyOnly}
            </button>
            <button
              type="button"
              className={`btn btn-primary btn-lg${ready}`}
              onClick={() => onRun('decrypt')}
              aria-describedby="run-summary"
              aria-keyshortcuts="Control+Enter Meta+Enter"
              title={msg.run.shortcut}
            >
              {msg.decrypt}
            </button>
          </>
        )}
      </div>
    </section>
  );
}
