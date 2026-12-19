import { useEffect, useId, useRef, useState } from 'react';
import type { GeneratedPassphrase } from './diceware';
import { msg } from '../i18n';
import { formatBytes, formatDecimal } from './format';
import { EyeIcon, EyeOffIcon, FileIcon } from './icons';
import { ring } from './motion';
import { type Field, type KeyMode, type Needs, type Problem, type Secrets, usesKeyFile, usesPassphrase } from './plan';
import { segStyle, StepHead } from './Step';
import type { Strength } from './strength';

type ErrorFor = (f: Field) => string | null;

export function errorLookup(problems: readonly Problem[], show: boolean): ErrorFor {
  return (f) => (show ? (problems.find((p) => p.field === f)?.message ?? null) : null);
}

interface SecretFieldProps {
  readonly id: string;
  readonly label: string;
  readonly value: string;
  readonly onChange: (v: string) => void;
  readonly error: string | null;
  readonly hint?: string | undefined;
  readonly reveal: boolean;
  readonly onReveal?: (() => void) | undefined;
  readonly mono?: boolean;
  readonly filledBy?: object | null;
}

function SecretField({ id, label, value, onChange, error, hint, reveal, onReveal, mono = false, filledBy = null }: SecretFieldProps) {
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (filledBy) ring(input.current);
  }, [filledBy]);
  const hintId = `${id}-hint`;
  const errId = `${id}-err`;
  const describedBy = [error && errId, hint && hintId].filter(Boolean).join(' ') || undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="input-row">
        <input
          ref={input}
          id={id}
          className={mono ? 'input mono' : 'input'}
          type={reveal ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
        />
        {onReveal && (
          <button type="button" className="icon-btn" aria-label={reveal ? msg.key.hide : msg.key.show} aria-pressed={reveal} aria-controls={id} onClick={onReveal}>
            {reveal ? <EyeOffIcon /> : <EyeIcon />}
          </button>
        )}
      </div>
      {error && (
        <p id={errId} className="field-error">
          {error}
        </p>
      )}
      {hint && (
        <p id={hintId} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
}

function Meter({ strength, generated, passphrase }: { strength: Strength | null; generated: GeneratedPassphrase | null; passphrase: string }) {
  if (!passphrase) return null;
  const isGenerated = generated?.phrase === passphrase;
  const score = isGenerated ? 4 : (strength?.score ?? 0);
  const filled = Math.max(1, score);
  const tone = score >= 3 ? 'good' : score === 2 ? 'fair' : 'weak';
  const t = msg.strength;
  const label = isGenerated || strength ? t.labels[score] : t.checking;
  const detail = isGenerated
    ? t.generated(generated.words, formatDecimal(generated.bits))
    : strength?.warning
      ? t.warnings[strength.warning]
      : strength?.suggestion
        ? t.suggestions[strength.suggestion]
        : score >= 3
          ? t.good
          : null;
  return (
    <div className="meter" aria-live="polite">
      <div className={`meter-bar meter-${tone}`} aria-hidden="true">
        {[1, 2, 3, 4].map((i) => (
          <span key={i} className={i <= filled && (isGenerated || strength) ? 'on' : ''} />
        ))}
      </div>
      <p className="meter-text">
        <strong>{label}</strong>
        {detail && <span> · {detail}</span>}
      </p>
    </div>
  );
}

function KeyFileField({
  file,
  onChoose,
  onClear,
  error,
  hint,
}: {
  file: File | null;
  onChoose: () => void;
  onClear: () => void;
  error: string | null;
  hint: string;
}) {
  const id = useId();
  return (
    <div className="field" role="group" aria-labelledby={`${id}-l`}>
      <span className="label" id={`${id}-l`}>
        {msg.keyFile}
      </span>
      {file ? (
        <div className="keyfile">
          <FileIcon />
          <span className="name">{file.name}</span>
          <span className="meta num">{formatBytes(file.size)}</span>
          <span className="spacer" />
          <button type="button" className="btn btn-small" id="keyfile-btn" onClick={onChoose}>
            {msg.key.change}
          </button>
          <button type="button" className="btn btn-small btn-quiet" onClick={onClear}>
            {msg.key.remove}
          </button>
        </div>
      ) : (
        <div>
          <button type="button" className="btn" id="keyfile-btn" onClick={onChoose} aria-describedby={`${id}-h`}>
            {msg.key.choose}
          </button>
        </div>
      )}
      {error && <p className="field-error">{error}</p>}
      <p className="hint" id={`${id}-h`}>
        {hint}
      </p>
    </div>
  );
}

const KEY_MODES: readonly KeyMode[] = ['passphrase', 'keyfile', 'both', 'random'];

interface KeyPanelProps {
  readonly keyMode: KeyMode;
  readonly onKeyMode: (m: KeyMode) => void;
  readonly secrets: Secrets;
  readonly onSecrets: (s: Partial<Secrets>) => void;
  readonly strength: Strength | null;
  readonly generated: GeneratedPassphrase | null;
  readonly onGenerate: () => void;
  readonly onChooseKeyFile: () => void;
  readonly errorFor: ErrorFor;
  readonly cleared: boolean;
  readonly done: boolean;
}

export function KeyPanel(p: KeyPanelProps) {
  const [reveal, setReveal] = useState(false);
  const showPass = usesPassphrase(p.keyMode);
  const isGenerated = p.generated !== null && p.generated.phrase === p.secrets.passphrase;
  return (
    <section className="step" aria-labelledby="key-h">
      <StepHead n={2} id="key-h" title={msg.key.title} done={p.done} />
      <div className="step-body">
      <fieldset className="segmented" style={segStyle(KEY_MODES.length, KEY_MODES.indexOf(p.keyMode))}>
        <legend className="sr-only">{msg.key.source}</legend>
        {KEY_MODES.map((m) => (
          <label key={m} className={p.keyMode === m ? 'seg on' : 'seg'}>
            <input type="radio" name="key-mode" value={m} checked={p.keyMode === m} onChange={() => p.onKeyMode(m)} />
            {msg.key.modes[m]}
          </label>
        ))}
      </fieldset>

      {p.cleared && <p className="hint">{msg.key.cleared}</p>}

      {showPass && (
        <>
          <SecretField
            id="pass"
            label={msg.passphrase}
            value={p.secrets.passphrase}
            onChange={(v) => p.onSecrets({ passphrase: v })}
            error={p.errorFor('passphrase')}
            reveal={reveal || isGenerated}
            onReveal={isGenerated ? undefined : () => setReveal((r) => !r)}
            filledBy={p.generated}
          />
          <div className="gen-row">
            <button type="button" className="btn btn-small" onClick={p.onGenerate}>
              {msg.key.generate}
            </button>
            <span className="hint">{msg.key.generateHint}</span>
          </div>
          <SecretField
            id="confirm"
            label={msg.key.confirm}
            value={p.secrets.confirm}
            onChange={(v) => p.onSecrets({ confirm: v })}
            error={p.errorFor('confirm')}
            reveal={reveal || isGenerated}
            filledBy={p.generated}
          />
          <Meter strength={p.strength} generated={p.generated} passphrase={p.secrets.passphrase} />
        </>
      )}

      {usesKeyFile(p.keyMode) && (
        <KeyFileField
          file={p.secrets.keyFile}
          onChoose={p.onChooseKeyFile}
          onClear={() => p.onSecrets({ keyFile: null })}
          error={p.errorFor('keyFile')}
          hint={msg.key.keyFileHint}
        />
      )}

      {p.keyMode === 'random' && (
        <p className="hint">{msg.key.randomHint}</p>
      )}
      </div>
    </section>
  );
}

interface UnlockPanelProps {
  readonly needs: Needs;
  readonly vaults: number;
  readonly secrets: Secrets;
  readonly onSecrets: (s: Partial<Secrets>) => void;
  readonly onChooseKeyFile: () => void;
  readonly errorFor: ErrorFor;
  readonly cleared: boolean;
  readonly done: boolean;
}

export function UnlockPanel(p: UnlockPanelProps) {
  const [reveal, setReveal] = useState(false);
  const [revealKey, setRevealKey] = useState(false);
  const share = (n: number) => (n && n < p.needs.known ? msg.unlock.neededBy(n, p.needs.known) : undefined);
  const nothingKnown = p.needs.known === 0;
  return (
    <section className="step" aria-labelledby="unlock-h">
      <StepHead n={2} id="unlock-h" title={msg.unlock.title} done={p.done} />
      <div className="step-body">
      {p.cleared && <p className="hint">{msg.key.cleared}</p>}
      {nothingKnown && (
        <p className="hint">{p.vaults ? msg.unlock.reading : msg.unlock.addFirst}</p>
      )}
      {p.needs.passphrase > 0 && (
        <SecretField
          id="pass"
          label={msg.passphrase}
          value={p.secrets.passphrase}
          onChange={(v) => p.onSecrets({ passphrase: v })}
          error={p.errorFor('passphrase')}
          hint={share(p.needs.passphrase)}
          reveal={reveal}
          onReveal={() => setReveal((r) => !r)}
        />
      )}
      {p.needs.keyFile > 0 && (
        <KeyFileField
          file={p.secrets.keyFile}
          onChoose={p.onChooseKeyFile}
          onClear={() => p.onSecrets({ keyFile: null })}
          error={p.errorFor('keyFile')}
          hint={share(p.needs.keyFile) ?? msg.unlock.keyFileHint}
        />
      )}
      {p.needs.rawKey > 0 && (
        <SecretField
          id="rawkey"
          label={msg.generatedKey}
          value={p.secrets.rawKey}
          onChange={(v) => p.onSecrets({ rawKey: v })}
          error={p.errorFor('rawKey')}
          hint={share(p.needs.rawKey) ?? msg.unlock.rawKeyHint}
          reveal={revealKey}
          onReveal={() => setRevealKey((r) => !r)}
          mono
        />
      )}
      </div>
    </section>
  );
}
