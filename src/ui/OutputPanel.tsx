import { useEffect, useState } from 'react';
import { ARGON2_LIMITS, CHUNK_LOG2_MAX, CHUNK_LOG2_MIN, Cipher, FILE_EXTENSION, KDF_DEFAULTS, Kdf, type KdfParams, PBKDF2_LIMITS, SCRYPT_LIMITS } from '../core/constants';
import { formatBinary } from './format';
import { AlertIcon, ChevronIcon, SlidersIcon } from './icons';
import { kdfName } from './plan';
import type { EncryptSettings, Field } from './plan';
import { segStyle, StepHead } from './Step';

// ---------- output ----------

interface OutputProps {
  readonly settings: EncryptSettings;
  readonly onSettings: (s: Partial<EncryptSettings>) => void;
  readonly suggestedName: string;
  readonly warnings: readonly string[];
  readonly where: string;
  readonly tierHint: string | null;
  readonly errorFor: (f: Field) => string | null;
  readonly done: boolean;
}

export function OutputPanel({ settings: s, onSettings, suggestedName, warnings, where, tierHint, errorFor, done }: OutputProps) {
  const nameErr = errorFor('archiveName');
  return (
    <section className="step" aria-labelledby="out-h">
      <StepHead n={3} id="out-h" title="Save" done={done} />
      <div className="step-body">
      <fieldset className="segmented" style={segStyle(2, s.layout === 'archive' ? 0 : 1)}>
        <legend className="sr-only">How to package the files</legend>
        <label className={s.layout === 'archive' ? 'seg on' : 'seg'}>
          <input type="radio" name="layout" checked={s.layout === 'archive'} onChange={() => onSettings({ layout: 'archive' })} />
          One archive
        </label>
        <label className={s.layout === 'per-file' ? 'seg on' : 'seg'}>
          <input type="radio" name="layout" checked={s.layout === 'per-file'} onChange={() => onSettings({ layout: 'per-file' })} />
          One per file
        </label>
      </fieldset>

      {s.layout === 'archive' ? (
        <div className="field">
          <label htmlFor="archive-name">Archive name</label>
          <div className="input-row suffix">
            <input
              id="archive-name"
              className="input"
              value={s.archiveName}
              placeholder={suggestedName}
              onChange={(e) => onSettings({ archiveName: e.target.value })}
              spellCheck={false}
              aria-invalid={nameErr ? true : undefined}
            />
            <span className="suffix-text mono">{FILE_EXTENSION}</span>
          </div>
          {nameErr && <p className="field-error">{nameErr}</p>}
          <p className="hint">The folder structure, names and sizes inside stay hidden. Only the total size shows.</p>
        </div>
      ) : (
        <label className="check">
          <input type="checkbox" checked={s.encryptNames} onChange={(e) => onSettings({ encryptNames: e.target.checked })} />
          <span>
            Hide file names
            <span className="hint block">Each file gets a random name; the real name is stored encrypted inside it.</span>
          </span>
        </label>
      )}

      {warnings.map((w) => (
        <p key={w} className="warning">
          <AlertIcon />
          <span>{w}</span>
        </p>
      ))}

      <Where where={where} tierHint={tierHint} />
      </div>
    </section>
  );
}

function Where({ where, tierHint }: { where: string; tierHint: string | null }) {
  return (
    <div className="where">
      <p>
        <span className="label-inline">Where</span> {where}
      </p>
      {tierHint && <p className="hint">{tierHint}</p>}
    </div>
  );
}

export function DecryptOutputPanel({ warnings, where, tierHint, done }: { warnings: readonly string[]; where: string; tierHint: string | null; done: boolean }) {
  return (
    <section className="step" aria-labelledby="dout-h">
      <StepHead n={3} id="dout-h" title="Save" done={done} />
      <div className="step-body">
      {warnings.map((w) => (
        <p key={w} className="warning">
          <AlertIcon />
          <span>{w}</span>
        </p>
      ))}
      <Where where={where} tierHint={tierHint} />
      <p className="hint">Every chunk is authenticated before it is saved. If a file fails, nothing from it is kept and Filehusk says which chunk failed.</p>
      </div>
    </section>
  );
}

// ---------- advanced ----------

function NumberField(props: {
  id: string;
  label: string;
  value: number;
  min: number;
  max: number;
  unit?: string;
  disabled: boolean;
  invalid: boolean;
  onChange: (n: number) => void;
}) {
  const [text, setText] = useState(String(props.value));
  useEffect(() => setText(String(props.value)), [props.value]);
  return (
    <div className="num-field">
      <label htmlFor={props.id}>{props.label}</label>
      <div className="input-row">
        <input
          id={props.id}
          className="input num"
          inputMode="numeric"
          value={text}
          disabled={props.disabled}
          onChange={(e) => {
            setText(e.target.value);
            if (/^\d{1,9}$/.test(e.target.value)) props.onChange(Number(e.target.value));
          }}
          onBlur={() => setText(String(props.value))}
          aria-invalid={props.invalid ? true : undefined}
          aria-describedby={props.invalid ? 'kdf-err' : undefined}
        />
        {props.unit && <span className="unit">{props.unit}</span>}
      </div>
    </div>
  );
}

interface AdvancedProps {
  readonly settings: EncryptSettings;
  readonly onSettings: (s: Partial<EncryptSettings>) => void;
  readonly kdfActive: boolean;
  readonly kdfError: string | null;
  readonly calibrating: boolean;
  readonly calibration: string | null;
  readonly onCalibrate: () => void;
}

const KDFS: readonly { value: Exclude<Kdf, 0>; label: string; note: string }[] = [
  { value: Kdf.Argon2id, label: 'Argon2id', note: 'Recommended. Memory-hard, so guessing on GPUs is expensive.' },
  { value: Kdf.Scrypt, label: 'scrypt', note: 'Memory-hard. A good choice where Argon2id isn’t accepted.' },
  { value: Kdf.Pbkdf2Sha256, label: 'PBKDF2-SHA-256', note: 'For compatibility or FIPS environments only. Much cheaper to attack with GPUs.' },
];

export function AdvancedPanel(p: AdvancedProps) {
  const s = p.settings;
  const k = s.kdf;
  const setKdf = (part: Partial<KdfParams>) => p.onSettings({ kdf: { ...k, ...part } });
  const off = !p.kdfActive;
  return (
    <div className="advanced">
      <fieldset className="group">
        <legend>Cipher</legend>
        <label className="radio">
          <input type="radio" name="cipher" checked={s.cipher === Cipher.Aes256Gcm} onChange={() => p.onSettings({ cipher: Cipher.Aes256Gcm })} />
          <span>
            AES-256-GCM <span className="hint block">Default. Hardware-accelerated on almost every device.</span>
          </span>
        </label>
        <label className="radio">
          <input
            type="radio"
            name="cipher"
            checked={s.cipher === Cipher.XChaCha20Poly1305}
            onChange={() => p.onSettings({ cipher: Cipher.XChaCha20Poly1305 })}
          />
          <span>
            XChaCha20-Poly1305 <span className="hint block">Fast in software, with long random nonces.</span>
          </span>
        </label>
      </fieldset>

      <fieldset className="group" disabled={off}>
        <legend>Key derivation</legend>
        {off && <p className="hint">Only used with a passphrase.</p>}
        {KDFS.map((d) => (
          <label key={d.value} className="radio">
            <input type="radio" name="kdf" checked={k.kdf === d.value} onChange={() => p.onSettings({ kdf: KDF_DEFAULTS[d.value] })} />
            <span>
              {d.label} <span className="hint block">{d.note}</span>
            </span>
          </label>
        ))}
        <div className="num-grid">
          {k.kdf === Kdf.Argon2id && (
            <>
              <NumberField
                id="kdf-first"
                label="Memory"
                unit="MiB"
                value={Math.round(k.p1 / 1024)}
                min={Math.ceil(ARGON2_LIMITS.mMin / 1024)}
                max={ARGON2_LIMITS.mMax / 1024}
                disabled={off}
                invalid={!!p.kdfError}
                onChange={(n) => setKdf({ p1: n * 1024 })}
              />
              <NumberField id="kdf-t" label="Passes" value={k.p2} min={ARGON2_LIMITS.tMin} max={ARGON2_LIMITS.tMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p2: n })} />
              <NumberField id="kdf-p" label="Lanes" value={k.p3} min={ARGON2_LIMITS.pMin} max={ARGON2_LIMITS.pMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p3: n })} />
            </>
          )}
          {k.kdf === Kdf.Scrypt && (
            <>
              <NumberField id="kdf-first" label="Cost (log₂ N)" value={k.p1} min={SCRYPT_LIMITS.logNMin} max={SCRYPT_LIMITS.logNMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p1: n })} />
              <NumberField id="kdf-r" label="Block size r" value={k.p2} min={SCRYPT_LIMITS.rMin} max={SCRYPT_LIMITS.rMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p2: n })} />
              <NumberField id="kdf-p" label="Parallelism p" value={k.p3} min={SCRYPT_LIMITS.pMin} max={SCRYPT_LIMITS.pMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p3: n })} />
            </>
          )}
          {k.kdf === Kdf.Pbkdf2Sha256 && (
            <NumberField
              id="kdf-first"
              label="Iterations"
              value={k.p1}
              min={PBKDF2_LIMITS.cMin}
              max={PBKDF2_LIMITS.cMax}
              disabled={off}
              invalid={!!p.kdfError}
              onChange={(n) => setKdf({ p1: n })}
            />
          )}
        </div>
        {k.kdf === Kdf.Scrypt && <p className="hint num">Uses {formatBinary(128 * k.p2 * 2 ** k.p1)} of memory.</p>}
        {p.kdfError && (
          <p id="kdf-err" className="field-error">
            {p.kdfError}
          </p>
        )}
        <div className="row-actions">
          <button type="button" className="btn btn-small" onClick={p.onCalibrate} disabled={off || p.calibrating}>
            {p.calibrating ? 'Measuring…' : 'Calibrate to 1 second'}
          </button>
          <button
            type="button"
            className="btn btn-small btn-quiet"
            onClick={() => p.onSettings({ kdf: KDF_DEFAULTS[k.kdf === Kdf.None ? Kdf.Argon2id : k.kdf] })}
          >
            Reset
          </button>
          {p.calibration && <span className="hint num">{p.calibration}</span>}
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>Data</legend>
        <div className="field inline">
          <label htmlFor="chunk">Chunk size</label>
          <select id="chunk" className="input select" value={s.chunkLog2} onChange={(e) => p.onSettings({ chunkLog2: Number(e.target.value) })}>
            {Array.from({ length: CHUNK_LOG2_MAX - CHUNK_LOG2_MIN + 1 }, (_, i) => CHUNK_LOG2_MIN + i).map((l) => (
              <option key={l} value={l}>
                {formatBinary(2 ** l)}
                {l === 20 ? ' (default)' : ''}
              </option>
            ))}
          </select>
        </div>
        <label className="check">
          <input type="checkbox" checked={s.compression} onChange={(e) => p.onSettings({ compression: e.target.checked })} />
          <span>
            Compress before encrypting
            <span className="hint block">Off by default: the size of compressed output can reveal something about the content.</span>
          </span>
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={s.layout === 'archive' && s.keepTimestamps}
            disabled={s.layout !== 'archive'}
            onChange={(e) => p.onSettings({ keepTimestamps: e.target.checked })}
          />
          <span>
            Keep modification times
            <span className="hint block">
              {s.layout === 'archive' ? 'Stored inside the archive.' : 'Only possible with one archive.'}
            </span>
          </span>
        </label>
      </fieldset>
    </div>
  );
}

/** The quiet row under the steps that summarises the advanced settings and opens the sheet. */
export function AdvancedRow({ settings: s, kdfActive, kdfError, onOpen }: { settings: EncryptSettings; kdfActive: boolean; kdfError: string | null; onOpen: () => void }) {
  const cipher = s.cipher === Cipher.Aes256Gcm ? 'AES-256-GCM' : 'XChaCha20-Poly1305';
  const parts = [cipher, kdfActive ? kdfName(s.kdf) : null, `${formatBinary(2 ** s.chunkLog2)} chunks`, s.compression ? 'compressed' : null].filter(Boolean);
  const summary = kdfError ?? parts.join(' · ');
  return (
    <button
      type="button"
      className={kdfError ? 'advanced-row bad' : 'advanced-row'}
      onClick={onOpen}
      aria-haspopup="dialog"
      aria-label={`Advanced settings: ${summary}`}
    >
      <SlidersIcon />
      <span className="advanced-summary">{summary}</span>
      <span className="advanced-link" aria-hidden="true">
        Advanced settings
      </span>
      <ChevronIcon />
    </button>
  );
}
