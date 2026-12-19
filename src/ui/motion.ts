import { flushSync } from 'react-dom';

/** How long the sheet takes to slide out. Keep in step with `.sheet.closing` in styles.css. */
export const SHEET_OUT_MS = 160;

export const reducedMotion = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

export function crossFade(change: () => void): void {
  if (reducedMotion() || !document.startViewTransition) change();
  else document.startViewTransition(() => flushSync(change));
}

export function ring(el: HTMLElement | null): void {
  if (!el?.animate || reducedMotion()) return;
  const color = getComputedStyle(el).getPropertyValue('--accent-ring');
  el.animate([{ boxShadow: `0 0 0 0 ${color}` }, { boxShadow: `0 0 0 5px ${color}`, offset: 0.35 }, { boxShadow: '0 0 0 9px transparent' }], {
    duration: 520,
    easing: 'ease-out',
  });
}
