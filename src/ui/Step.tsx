import type { CSSProperties, ReactNode } from 'react';
import { msg } from '../i18n';
import { CheckIcon } from './icons';

export const segStyle = (count: number, index: number) => ({ '--n': count, '--on': index }) as CSSProperties;

export function StepHead({ n, id, title, done, meta }: { n: number; id: string; title: string; done: boolean; meta?: ReactNode }) {
  return (
    <div className="step-head">
      <span className={done ? 'step-num done' : 'step-num'} aria-hidden="true">
        {done ? <CheckIcon /> : n}
      </span>
      <h2 id={id}>{title}</h2>
      <span className="sr-only">{done ? msg.step.complete(n) : msg.step.number(n)}</span>
      {meta && <span className="step-meta meta num">{meta}</span>}
    </div>
  );
}
