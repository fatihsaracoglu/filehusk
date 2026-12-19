import { type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { AlertIcon, CloseIcon } from './icons';
import { reducedMotion, SHEET_OUT_MS } from './motion';

interface Props {
  readonly title: string;
  readonly children: ReactNode;
  /** The buttons. A function gets `close`, which lets a sheet slide out before it is dismissed. */
  readonly actions: ReactNode | ((close: () => void) => ReactNode);
  /** Called on Esc or when the dialog is closed any other way. */
  readonly onDismiss: () => void;
  readonly tone?: 'default' | 'warn';
  readonly wide?: boolean;
  /** A sheet is docked to the right edge, with a scrolling body. */
  readonly sheet?: boolean;
}

/** A native modal <dialog>: the browser traps focus and handles Esc. */
export function Dialog({ title, children, actions, onDismiss, tone = 'default', wide = false, sheet = false }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const dismiss = useRef(onDismiss);
  dismiss.current = onDismiss;
  const [closing, setClosing] = useState(false);
  const close = () => {
    if (sheet && !reducedMotion()) setClosing(true);
    else dismiss.current();
  };
  useEffect(() => {
    if (!closing) return;
    const t = setTimeout(() => dismiss.current(), SHEET_OUT_MS);
    return () => clearTimeout(t);
  }, [closing]);

  // A layout effect, so close() runs while the dialog is still in the page: that is
  // when the browser gives focus back to whatever opened it.
  useLayoutEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    return () => d?.close();
  }, []);

  return (
    <dialog
      ref={ref}
      className={`dialog${tone === 'warn' ? ' dialog-warn' : ''}${wide ? ' dialog-wide' : ''}${sheet ? ' sheet' : ''}${closing ? ' closing' : ''}`}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <div className="dialog-head">
        <h2 id={titleId} className="dialog-title">
          {tone === 'warn' && <AlertIcon />}
          {title}
        </h2>
        {sheet && (
          <button type="button" className="icon-btn" aria-label="Close" title="Close (Esc)" onClick={close}>
            <CloseIcon />
          </button>
        )}
      </div>
      <div className="dialog-body">{children}</div>
      <div className="dialog-actions">{typeof actions === 'function' ? actions(close) : actions}</div>
    </dialog>
  );
}
