import type { CSSProperties, ReactNode } from 'react';
import { CheckIcon } from './icons';

/** Tells a segmented control how many segments it has and which is on, so its chip can slide there. */
export const segStyle = (count: number, index: number) => ({ '--n': count, '--on': index }) as CSSProperties;

/** A numbered step header. The number turns into a check once the step is complete. */
export function StepHead({ n, id, title, done, meta }: { n: number; id: string; title: string; done: boolean; meta?: ReactNode }) {
  return (
    <div className="step-head">
      <span className={done ? 'step-num done' : 'step-num'} aria-hidden="true">
        {done ? <CheckIcon /> : n}
      </span>
      <h2 id={id}>{title}</h2>
      <span className="sr-only">{done ? `Step ${n}, complete` : `Step ${n}`}</span>
      {meta && <span className="step-meta meta num">{meta}</span>}
    </div>
  );
}
