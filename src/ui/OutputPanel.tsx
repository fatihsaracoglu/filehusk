import { useEffect, useState } from 'react';
import { ARGON2_LIMITS, CHUNK_LOG2_MAX, CHUNK_LOG2_MIN, Cipher, FILE_EXTENSION, KDF_DEFAULTS, Kdf, type KdfParams, PBKDF2_LIMITS, SCRYPT_LIMITS } from '../core/constants';
import { msg } from '../i18n';
import { formatBinary } from './format';
import { AlertIcon, ChevronIcon, SlidersIcon } from './icons';
import { kdfName } from './plan';
import type { EncryptSettings, Field } from './plan';
import { segStyle, StepHead } from './Step';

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
      <StepHead n={3} id="out-h" title={msg.save.title} done={done} />
      <div className="step-body">
      <fieldset className="segmented" style={segStyle(2, s.layout === 'archive' ? 0 : 1)}>
        <legend className="sr-only">{msg.save.packaging}</legend>
        <label className={s.layout === 'archive' ? 'seg on' : 'seg'}>
          <input type="radio" name="layout" checked={s.layout === 'archive'} onChange={() => onSettings({ layout: 'archive' })} />
          {msg.save.archive}
        </label>
        <label className={s.layout === 'per-file' ? 'seg on' : 'seg'}>
          <input type="radio" name="layout" checked={s.layout === 'per-file'} onChange={() => onSettings({ layout: 'per-file' })} />
          {msg.save.perFile}
        </label>
      </fieldset>

      {s.layout === 'archive' ? (
        <div className="field">
          <label htmlFor="archive-name">{msg.save.archiveName}</label>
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
          <p className="hint">{msg.save.archiveHint}</p>
        </div>
      ) : (
        <label className="check">
          <input type="checkbox" checked={s.encryptNames} onChange={(e) => onSettings({ encryptNames: e.target.checked })} />
          <span>
            {msg.save.hideNames}
            <span className="hint block">{msg.save.hideNamesHint}</span>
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
        <span className="label-inline">{msg.save.where}</span> {where}
      </p>
      {tierHint && <p className="hint">{tierHint}</p>}
    </div>
  );
}

export function DecryptOutputPanel({ warnings, where, tierHint, done }: { warnings: readonly string[]; where: string; tierHint: string | null; done: boolean }) {
  return (
    <section className="step" aria-labelledby="dout-h">
      <StepHead n={3} id="dout-h" title={msg.save.title} done={done} />
      <div className="step-body">
      {warnings.map((w) => (
        <p key={w} className="warning">
          <AlertIcon />
          <span>{w}</span>
        </p>
      ))}
      <Where where={where} tierHint={tierHint} />
      <p className="hint">{msg.save.decryptHint}</p>
      </div>
    </section>
  );
}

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

const KDFS = [
  { value: Kdf.Argon2id, label: 'Argon2id', note: 'argon2Note' },
  { value: Kdf.Scrypt, label: 'scrypt', note: 'scryptNote' },
  { value: Kdf.Pbkdf2Sha256, label: 'PBKDF2-SHA-256', note: 'pbkdf2Note' },
] as const;

export function AdvancedPanel(p: AdvancedProps) {
  const s = p.settings;
  const k = s.kdf;
  const setKdf = (part: Partial<KdfParams>) => p.onSettings({ kdf: { ...k, ...part } });
  const off = !p.kdfActive;
  const t = msg.advanced;
  return (
    <div className="advanced">
      <fieldset className="group">
        <legend>{t.cipher}</legend>
        <label className="radio">
          <input type="radio" name="cipher" checked={s.cipher === Cipher.Aes256Gcm} onChange={() => p.onSettings({ cipher: Cipher.Aes256Gcm })} />
          <span>
            AES-256-GCM <span className="hint block">{t.aesNote}</span>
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
            XChaCha20-Poly1305 <span className="hint block">{t.xchachaNote}</span>
          </span>
        </label>
      </fieldset>

      <fieldset className="group" disabled={off}>
        <legend>{t.kdf}</legend>
        {off && <p className="hint">{t.kdfOff}</p>}
        {KDFS.map((d) => (
          <label key={d.value} className="radio">
            <input type="radio" name="kdf" checked={k.kdf === d.value} onChange={() => p.onSettings({ kdf: KDF_DEFAULTS[d.value] })} />
            <span>
              {d.label} <span className="hint block">{t[d.note]}</span>
            </span>
          </label>
        ))}
        <div className="num-grid">
          {k.kdf === Kdf.Argon2id && (
            <>
              <NumberField
                id="kdf-first"
                label={t.memory}
                unit="MiB"
                value={Math.round(k.p1 / 1024)}
                min={Math.ceil(ARGON2_LIMITS.mMin / 1024)}
                max={ARGON2_LIMITS.mMax / 1024}
                disabled={off}
                invalid={!!p.kdfError}
                onChange={(n) => setKdf({ p1: n * 1024 })}
              />
              <NumberField id="kdf-t" label={t.passes} value={k.p2} min={ARGON2_LIMITS.tMin} max={ARGON2_LIMITS.tMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p2: n })} />
              <NumberField id="kdf-p" label={t.lanes} value={k.p3} min={ARGON2_LIMITS.pMin} max={ARGON2_LIMITS.pMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p3: n })} />
            </>
          )}
          {k.kdf === Kdf.Scrypt && (
            <>
              <NumberField id="kdf-first" label={t.cost} value={k.p1} min={SCRYPT_LIMITS.logNMin} max={SCRYPT_LIMITS.logNMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p1: n })} />
              <NumberField id="kdf-r" label={t.blockSize} value={k.p2} min={SCRYPT_LIMITS.rMin} max={SCRYPT_LIMITS.rMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p2: n })} />
              <NumberField id="kdf-p" label={t.parallelism} value={k.p3} min={SCRYPT_LIMITS.pMin} max={SCRYPT_LIMITS.pMax} disabled={off} invalid={!!p.kdfError} onChange={(n) => setKdf({ p3: n })} />
            </>
          )}
          {k.kdf === Kdf.Pbkdf2Sha256 && (
            <NumberField
              id="kdf-first"
              label={t.iterations}
              value={k.p1}
              min={PBKDF2_LIMITS.cMin}
              max={PBKDF2_LIMITS.cMax}
              disabled={off}
              invalid={!!p.kdfError}
              onChange={(n) => setKdf({ p1: n })}
            />
          )}
        </div>
        {k.kdf === Kdf.Scrypt && <p className="hint num">{t.usesMemory(formatBinary(128 * k.p2 * 2 ** k.p1))}</p>}
        {p.kdfError && (
          <p id="kdf-err" className="field-error">
            {p.kdfError}
          </p>
        )}
        <div className="row-actions">
          <button type="button" className="btn btn-small" onClick={p.onCalibrate} disabled={off || p.calibrating}>
            {p.calibrating ? t.measuring : t.calibrate}
          </button>
          <button
            type="button"
            className="btn btn-small btn-quiet"
            onClick={() => p.onSettings({ kdf: KDF_DEFAULTS[k.kdf === Kdf.None ? Kdf.Argon2id : k.kdf] })}
          >
            {t.reset}
          </button>
          {p.calibration && <span className="hint num">{p.calibration}</span>}
        </div>
      </fieldset>

      <fieldset className="group">
        <legend>{t.data}</legend>
        <div className="field inline">
          <label htmlFor="chunk">{t.chunkSize}</label>
          <select id="chunk" className="input select" value={s.chunkLog2} onChange={(e) => p.onSettings({ chunkLog2: Number(e.target.value) })}>
            {Array.from({ length: CHUNK_LOG2_MAX - CHUNK_LOG2_MIN + 1 }, (_, i) => CHUNK_LOG2_MIN + i).map((l) => (
              <option key={l} value={l}>
                {formatBinary(2 ** l)}
                {l === 20 ? ` (${t.default})` : ''}
              </option>
            ))}
          </select>
        </div>
        <label className="check">
          <input type="checkbox" checked={s.compression} onChange={(e) => p.onSettings({ compression: e.target.checked })} />
          <span>
            {t.compress}
            <span className="hint block">{t.compressHint}</span>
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
            {t.times}
            <span className="hint block">
              {s.layout === 'archive' ? t.timesArchive : t.timesPerFile}
            </span>
          </span>
        </label>
      </fieldset>
    </div>
  );
}

export function AdvancedRow({ settings: s, kdfActive, kdfError, onOpen }: { settings: EncryptSettings; kdfActive: boolean; kdfError: string | null; onOpen: () => void }) {
  const cipher = s.cipher === Cipher.Aes256Gcm ? 'AES-256-GCM' : 'XChaCha20-Poly1305';
  const parts = [cipher, kdfActive ? kdfName(s.kdf) : null, msg.files.chunks(formatBinary(2 ** s.chunkLog2)), s.compression ? msg.files.compressed : null].filter(Boolean);
  const summary = kdfError ?? parts.join(' · ');
  return (
    <button
      type="button"
      className={kdfError ? 'advanced-row bad' : 'advanced-row'}
      onClick={onOpen}
      aria-haspopup="dialog"
      aria-label={`${msg.advancedSettings}: ${summary}`}
    >
      <SlidersIcon />
      <span className="advanced-summary">{summary}</span>
      <span className="advanced-link" aria-hidden="true">
        {msg.advancedSettings}
      </span>
      <ChevronIcon />
    </button>
  );
}
