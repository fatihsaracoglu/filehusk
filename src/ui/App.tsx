import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Kdf } from '../core/constants';
import { VaultError } from '../core/errors';
import { type Capabilities, detectCapabilities } from '../io/capabilities';
import { captureDrop, isVault, type Picked, pickFiles, pickFolder, pickKeyFile } from '../io/input';
import { addPicked, emptySelection, removePath, type Selection, totals } from '../io/selection';
import { pipeJob, type PipeResult } from '../io/sink';
import { watchForUpdate } from '../io/sw-register';
import { type ClientEvent, startWorkerJob } from '../worker/client';
import { generatePassphrase, type GeneratedPassphrase, loadWordlist } from './diceware';
import { Dialog } from './Dialog';
import { FilePanel, type Notice } from './FilePanel';
import { CheckIcon, HelpIcon, Mark, MonitorIcon, MoonIcon, SunIcon } from './icons';
import { formatBytes, formatDuration, int, plural } from './format';
import { errorLookup, KeyPanel, UnlockPanel } from './KeyPanel';
import { crossFade } from './motion';
import { AdvancedPanel, AdvancedRow, DecryptOutputPanel, OutputPanel } from './OutputPanel';
import {
  DEFAULT_ENCRYPT,
  effectiveArchiveName,
  EMPTY_SECRETS,
  type EncryptSettings,
  type Field,
  kdfProblem,
  needsOf,
  planDecrypt,
  planEncrypt,
  type Secrets,
  usesPassphrase,
  type VaultInfo,
} from './plan';
import { encodeKey } from './rawkey';
import { type JobRecord, type ResultRow, Results } from './Results';
import { buildDecrypt, buildEncrypt, openSink, type RunKind } from './run';
import { type JobView, type Outcome, RunStrip } from './RunStrip';
import { ACCEPTABLE_SCORE, rate, type Strength } from './strength';
import { segStyle } from './Step';
import { applyTheme, nextTheme, readTheme, type ThemePref, themeLabel } from './theme';

type Mode = 'encrypt' | 'decrypt';

/** Secrets are dropped after this long without any keyboard or pointer input. */
const IDLE_CLEAR_MS = 5 * 60_000;

type DialogState =
  | { kind: 'help' }
  | { kind: 'confirm'; title: string; body: string; confirmLabel: string; resolve: (ok: boolean) => void }
  | { kind: 'key'; key: string; resolve: (ok: boolean) => void };

const FIELD_TARGET: Record<Field, string> = {
  files: 'add-files',
  passphrase: 'pass',
  confirm: 'confirm',
  keyFile: 'keyfile-btn',
  rawKey: 'rawkey',
  archiveName: 'archive-name',
  kdf: 'kdf-first',
};

const isTyping = (t: EventTarget | null) =>
  t instanceof HTMLElement && (t.isContentEditable || t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT');

const clock = () => new Date().toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

export function App({ initialCaps, swReady }: { initialCaps: Capabilities; swReady: Promise<boolean> }) {
  const [caps, setCaps] = useState(initialCaps);
  const [theme, setTheme] = useState<ThemePref>(readTheme);
  const [mode, setMode] = useState<Mode>('encrypt');
  const [selection, setSelection] = useState<Selection>(emptySelection);
  const [info, setInfo] = useState<ReadonlyMap<Blob, VaultInfo>>(new Map());
  const infoRef = useRef(info);
  infoRef.current = info;
  const [notices, setNotices] = useState<readonly Notice[]>([]);
  const [settings, setSettings] = useState<EncryptSettings>(DEFAULT_ENCRYPT);
  const [secrets, setSecrets] = useState<Secrets>(EMPTY_SECRETS);
  const [generated, setGenerated] = useState<GeneratedPassphrase | null>(null);
  const [strength, setStrength] = useState<Strength | null>(null);
  const [cleared, setCleared] = useState<string | null>(null);
  const [attempted, setAttempted] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [calibrating, setCalibrating] = useState(false);
  const [calibration, setCalibration] = useState<string | null>(null);
  const [job, setJob] = useState<JobView | null>(null);
  const cancelRef = useRef<(() => void) | null>(null);
  const [history, setHistory] = useState<readonly JobRecord[]>([]);
  const [dialog, setDialog] = useState<DialogState | null>(null);
  const [announce, setAnnounce] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const busy = job !== null;

  const [updateReady, setUpdateReady] = useState(false);
  useEffect(() => {
    void swReady.then(() => {
      setCaps(detectCapabilities());
      // In development the service worker is rebuilt on every load, so every load would look like an update.
      if (import.meta.env.PROD) void watchForUpdate(() => setUpdateReady(true));
    });
  }, [swReady]);

  useEffect(() => applyTheme(theme), [theme]);

  // The last result stays in the action card until the files or the mode change, or a new job starts.
  useEffect(() => setOutcome(null), [selection, mode]);

  // ---------- plan ----------

  const plan = useMemo(
    () => (mode === 'encrypt' ? planEncrypt(selection, settings, secrets, caps.tier) : planDecrypt(selection, secrets, info, caps.tier)),
    [mode, selection, settings, secrets, info, caps.tier],
  );
  const errorFor = errorLookup(plan.problems, attempted);
  const needs = useMemo(() => needsOf(selection, info), [selection, info]);
  const has = (...fs: Field[]) => plan.problems.some((p) => fs.includes(p.field));
  const filesDone = !has('files');
  const keyDone = filesDone && !has('passphrase', 'confirm', 'keyFile', 'rawKey');
  const saveDone = keyDone && !has('archiveName', 'kdf');

  // ---------- passphrase strength (debounced; dictionaries load on first use) ----------

  useEffect(() => {
    const pw = secrets.passphrase;
    if (mode !== 'encrypt' || !pw || generated?.phrase === pw) {
      setStrength(null);
      return;
    }
    let live = true;
    const t = setTimeout(() => {
      void rate(pw).then((s) => live && setStrength(s), () => live && setStrength(null));
    }, 120);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [secrets.passphrase, mode, generated]);

  // ---------- header inspection in Decrypt mode ----------

  useEffect(() => {
    if (mode !== 'decrypt') return;
    const todo = [...selection.files.values()].filter((f) => !infoRef.current.has(f.file));
    if (todo.length === 0) return;
    const handle = startWorkerJob({ kind: 'inspect', files: todo.map((f) => ({ path: f.path, blob: f.file, lastModified: f.lastModified })) });
    let live = true;
    void (async () => {
      try {
        let unit = -1;
        for await (const e of handle.events) {
          if (!live) break;
          if (e.t === 'unit-start') unit = e.unit;
          const f = todo[unit];
          if (!f) continue;
          if (e.t === 'header') setInfo((m) => new Map(m).set(f.file, { state: 'ok', summary: e.summary }));
          if (e.t === 'unit-failed') setInfo((m) => new Map(m).set(f.file, { state: 'error', code: e.error.code, message: e.error.message }));
        }
      } catch {
        /* cancelled because the selection changed */
      }
    })();
    return () => {
      live = false;
      handle.cancel();
    };
  }, [mode, selection]);

  // ---------- secrets hygiene ----------

  const clearSecrets = useCallback((why: string | null) => {
    setSecrets(EMPTY_SECRETS);
    setGenerated(null);
    setStrength(null);
    setCleared(why);
  }, []);

  const hasSecrets = secrets.passphrase !== '' || secrets.confirm !== '' || secrets.keyFile !== null || secrets.rawKey !== '';
  useEffect(() => {
    if (!hasSecrets || busy) return;
    let timer = setTimeout(fire, IDLE_CLEAR_MS);
    function fire() {
      clearSecrets('Your passphrase and keys were cleared after 5 minutes without activity.');
    }
    const bump = () => {
      clearTimeout(timer);
      timer = setTimeout(fire, IDLE_CLEAR_MS);
    };
    window.addEventListener('keydown', bump);
    window.addEventListener('pointerdown', bump);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('keydown', bump);
      window.removeEventListener('pointerdown', bump);
    };
  }, [hasSecrets, busy, clearSecrets]);

  const updateSecrets = (s: Partial<Secrets>) => {
    setCleared(null);
    setSecrets((cur) => ({ ...cur, ...s }));
  };

  // ---------- adding files ----------

  // Refs so that several quick adds in a row build on each other before React re-renders.
  const selRef = useRef(selection);
  selRef.current = selection;
  const modeRef = useRef(mode);
  modeRef.current = mode;

  const add = useCallback(async (picked: Picked | null, viaFolderInput = false) => {
    if (!picked || (picked.files.length === 0 && picked.emptyDirs.length === 0)) return;
    const cur = selRef.current;
    const wasEmpty = cur.files.size === 0 && cur.emptyDirs.size === 0;
    const r = addPicked(cur, picked);
    selRef.current = r.selection;
    setSelection(r.selection);

    const out: Notice[] = [];
    if (r.rejected.length) {
      const first = r.rejected[0]!;
      out.push({
        tone: 'warn',
        text:
          r.rejected.length === 1
            ? `Skipped ${first.path}: ${first.reason}`
            : `Skipped ${plural(r.rejected.length, 'item')}; for example ${first.path}: ${first.reason}`,
      });
    }
    if (r.duplicates) out.push({ tone: 'info', text: `${plural(r.duplicates, 'file was', 'files were')} already in the list.` });
    if (viaFolderInput) out.push({ tone: 'info', text: 'This browser can’t see empty folders, so any are left out.' });

    const flags = await Promise.all(picked.files.map((f) => isVault(f.file).catch(() => false)));
    const vaults = flags.filter(Boolean).length;
    const n = picked.files.length;
    const m = modeRef.current;
    if (m === 'encrypt' && n > 0 && vaults === n && wasEmpty) {
      setMode('decrypt');
      out.push({
        tone: 'info',
        text: n === 1 ? 'This is a Filehusk file, so Filehusk switched to Decrypt.' : 'These are Filehusk files, so Filehusk switched to Decrypt.',
        action: {
          label: n === 1 ? 'Encrypt it again instead' : 'Encrypt them again instead',
          run: () => {
            setMode('encrypt');
            setNotices([]);
          },
        },
      });
    } else if (m === 'decrypt' && n > 0 && vaults === 0 && wasEmpty) {
      setMode('encrypt');
      out.push({ tone: 'info', text: n === 1 ? 'This isn’t a Filehusk file, so Filehusk switched to Encrypt.' : 'These aren’t Filehusk files, so Filehusk switched to Encrypt.' });
    } else if (m === 'encrypt' && vaults > 0) {
      out.push({ tone: 'warn', text: `${plural(vaults, 'file is', 'files are')} already encrypted with Filehusk. Encrypting again works, but is rarely what you want.` });
    }
    setNotices(out);
  }, []);

  const reportPickError = (e: unknown) =>
    setNotices([{ tone: 'warn', text: e instanceof Error && e.message ? `The browser refused to open the picker: ${e.message}` : 'The browser refused to open the picker.' }]);

  const addFiles = useCallback(() => {
    pickFiles().then((p) => add(p), reportPickError);
  }, [add]);
  const addFolder = useCallback(() => {
    pickFolder().then((p) => add(p, !caps.directoryPicker), reportPickError);
  }, [add, caps.directoryPicker]);
  const chooseKeyFile = () => {
    pickKeyFile().then((f) => f && updateSecrets({ keyFile: f }), reportPickError);
  };

  // Drag and drop anywhere on the window.
  useEffect(() => {
    let depth = 0;
    const hasFiles = (e: DragEvent) => e.dataTransfer?.types.includes('Files') ?? false;
    const enter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth++;
      setDragActive(true);
    };
    const over = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = busy ? 'none' : 'copy';
    };
    const leave = () => {
      depth = Math.max(0, depth - 1);
      if (depth === 0) setDragActive(false);
    };
    const drop = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0;
      setDragActive(false);
      if (busy || !e.dataTransfer) return;
      void captureDrop(e.dataTransfer)().then((p) => add(p));
    };
    window.addEventListener('dragenter', enter);
    window.addEventListener('dragover', over);
    window.addEventListener('dragleave', leave);
    window.addEventListener('drop', drop);
    return () => {
      window.removeEventListener('dragenter', enter);
      window.removeEventListener('dragover', over);
      window.removeEventListener('dragleave', leave);
      window.removeEventListener('drop', drop);
    };
  }, [add, busy]);

  // ---------- dialogs ----------

  const ask = (d: Omit<Extract<DialogState, { kind: 'confirm' }>, 'resolve' | 'kind'>) =>
    new Promise<boolean>((resolve) => setDialog({ kind: 'confirm', ...d, resolve }));
  const showKey = (key: string) => new Promise<boolean>((resolve) => setDialog({ kind: 'key', key, resolve }));
  const closeDialog = (ok: boolean) => {
    const d = dialog;
    setDialog(null);
    if (d && d.kind !== 'help') d.resolve(ok);
  };

  // ---------- generate ----------

  const generate = () => {
    loadWordlist().then(
      (list) => {
        const g = generatePassphrase(list);
        setGenerated(g);
        updateSecrets({ passphrase: g.phrase, confirm: g.phrase });
      },
      () => setNotices([{ tone: 'warn', text: 'The word list could not be loaded, so no passphrase was generated.' }]),
    );
  };

  // ---------- calibrate ----------

  const calibrate = () => {
    const k = settings.kdf.kdf;
    if (k === Kdf.None) return;
    setCalibrating(true);
    setCalibration(null);
    const h = startWorkerJob({ kind: 'calibrate', kdf: k, targetMs: 1000 });
    void (async () => {
      try {
        for await (const e of h.events) {
          if (e.t === 'calibrated') {
            setSettings((s) => ({ ...s, kdf: e.params }));
            setCalibration(`About ${(e.estimatedMs / 1000).toFixed(1)} s on this device.`);
          }
        }
      } catch (e) {
        setCalibration(e instanceof VaultError ? e.message : 'Calibration failed.');
      } finally {
        setCalibrating(false);
      }
    })();
  };

  // ---------- run ----------

  const run = async (kind: RunKind) => {
    if (busy || dialog) return;
    setAttempted(true);
    if (plan.problems.length) {
      const f = plan.problems[0]!.field;
      if (f === 'kdf') setAdvancedOpen(true);
      requestAnimationFrame(() => document.getElementById(FIELD_TARGET[f])?.focus());
      return;
    }

    if (kind === 'encrypt' && usesPassphrase(settings.keyMode) && generated?.phrase !== secrets.passphrase) {
      const s = strength ?? (await rate(secrets.passphrase).catch(() => null));
      if (s && s.score < ACCEPTABLE_SCORE) {
        const ok = await ask({
          title: 'This passphrase is easy to guess',
          body: `It is rated “${s.label}”${s.warning ? `: ${s.warning}` : ''}. Anyone who gets the encrypted files could try guesses offline, as fast as their hardware allows. A longer passphrase, or Generate, is much safer.`,
          confirmLabel: 'Encrypt anyway',
        });
        if (!ok) return;
      }
    }
    if (caps.tier === 'blob-download' && kind !== 'verify' && plan.warnings.some((w) => w.includes('in memory'))) {
      const ok = await ask({
        title: 'This may be too large for this browser',
        body: `${formatBytes(totals(selection).bytes)} has to be held in memory here before it downloads, and the tab may run out of memory. Chrome or Edge can stream any size straight to disk.`,
        confirmLabel: 'Try anyway',
      });
      if (!ok) return;
    }

    let rawKey: Uint8Array<ArrayBuffer> | undefined;
    if (kind === 'encrypt' && settings.keyMode === 'random') {
      rawKey = crypto.getRandomValues(new Uint8Array(32));
      const ok = await showKey(encodeKey(rawKey));
      if (!ok) {
        rawKey.fill(0);
        return;
      }
    }

    // Straight after the click (or the dialog's click): pickers need user activation.
    let sink;
    try {
      sink = await openSink(kind, plan, caps.tier);
    } catch (e) {
      rawKey?.fill(0);
      setNotices([{ tone: 'warn', text: `Couldn’t open the destination: ${e instanceof Error ? e.message : String(e)}` }]);
      return;
    }
    if (!sink) {
      rawKey?.fill(0);
      return;
    }

    const request =
      kind === 'encrypt'
        ? buildEncrypt(selection, settings, secrets, effectiveArchiveName(selection, settings), rawKey)
        : buildDecrypt(kind, selection, secrets, sink);
    // The worker now holds the only copy of the secret bytes; the UI forgets the text.
    clearSecrets(null);
    setAttempted(false);

    const startedAt = performance.now();
    let last = { t: startedAt, done: 0 };
    let smoothed = 0;
    const handle = startWorkerJob(request, (done, total) => {
      const now = performance.now();
      const dt = (now - last.t) / 1000;
      if (dt > 0.05) {
        const inst = (done - last.done) / dt;
        smoothed = smoothed ? smoothed * 0.8 + inst * 0.2 : inst;
        last = { t: now, done };
      }
      setJob((j) => (j ? { ...j, done, total, rate: smoothed } : j));
    });
    cancelRef.current = () => {
      setJob((j) => (j ? { ...j, cancelling: true } : j));
      handle.cancel();
    };
    const verb = kind === 'encrypt' ? 'Encrypting' : kind === 'decrypt' ? 'Decrypting' : 'Verifying';
    setAnnounce(`${verb} started.`);
    setOutcome(null);
    setJob({ kind, phase: 'starting', done: 0, total: totals(selection).bytes, startedAt, rate: 0, unitLabel: '', cancelling: false });

    const labels = new Map<number, string>();
    const done = new Map<number, { files: number; bytesOut: number }>();
    const onEvent = (e: ClientEvent) => {
      if (e.t === 'phase') {
        setJob((j) => (j ? { ...j, phase: e.phase } : j));
        if (e.phase === 'deriving-key') setAnnounce('Deriving the key from your passphrase.');
      } else if (e.t === 'unit-start') {
        labels.set(e.unit, e.label);
        setJob((j) => (j ? { ...j, unitLabel: e.label.split('/').pop() ?? e.label } : j));
      } else if (e.t === 'unit-done') done.set(e.unit, { files: e.files, bytesOut: e.bytesOut });
    };

    let result: PipeResult;
    try {
      result = await pipeJob(handle, sink, onEvent);
    } finally {
      cancelRef.current = null;
      rawKey = undefined;
    }
    const seconds = (performance.now() - startedAt) / 1000;
    const record = toRecord(kind, result, labels, done, seconds, totals(selection).files);
    setHistory((h) => [record, ...h].slice(0, 20));
    setJob(null);
    setOutcome({ ok: !result.stopped && result.failed.length === 0, title: record.title });
    setAnnounce(record.rows.length ? `${record.title}. ${record.rows[0]!.detail}` : record.title);
  };

  const cancel = () => cancelRef.current?.();

  // ---------- keyboard ----------

  const runRef = useRef(run);
  runRef.current = run;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'o') {
        e.preventDefault();
        if (!busy && !dialog) addFiles();
      } else if (mod && e.key === 'Enter') {
        e.preventDefault();
        void runRef.current(mode === 'encrypt' ? 'encrypt' : 'decrypt');
      } else if (e.key === 'Escape' && !dialog && busy) {
        e.preventDefault();
        cancel();
      } else if (e.key === '?' && !mod && !isTyping(e.target) && !dialog) {
        e.preventDefault();
        setDialog({ kind: 'help' });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, dialog, mode, addFiles]);

  useEffect(() => {
    if (!busy) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [busy]);

  // ---------- render ----------

  const switchMode = (m: Mode) => {
    setMode(m);
    setAttempted(false);
    setNotices([]);
  };

  return (
    <div className="app">
      <header className="top">
        <div className="top-inner">
          <span className="brand">
            <Mark />
            <span className="wordmark">Filehusk</span>
          </span>
          <div className="segmented-bar mode-switch" role="group" aria-label="Mode" style={segStyle(2, mode === 'encrypt' ? 0 : 1)}>
            {(['encrypt', 'decrypt'] as const).map((m) => (
              <button key={m} type="button" aria-pressed={mode === m} className={mode === m ? 'on' : ''} onClick={() => switchMode(m)} disabled={busy}>
                {m === 'encrypt' ? 'Encrypt' : 'Decrypt'}
              </button>
            ))}
          </div>
          <span className="top-actions">
            <button
              type="button"
              className="icon-btn top-btn"
              onClick={() =>
                crossFade(() => {
                  const t = nextTheme(theme);
                  applyTheme(t);
                  setTheme(t);
                })
              }
              aria-label={`Theme: ${themeLabel(theme)}. Change theme`}
              title={`Theme: ${themeLabel(theme)}`}
            >
              {theme === 'light' ? <SunIcon /> : theme === 'dark' ? <MoonIcon /> : <MonitorIcon />}
            </button>
            <button
              type="button"
              className="icon-btn top-btn"
              onClick={() => setDialog({ kind: 'help' })}
              aria-label="Help"
              aria-keyshortcuts="?"
              title="Keyboard shortcuts (?)"
            >
              <HelpIcon />
            </button>
          </span>
        </div>
      </header>

      <main className="flow">
        {updateReady && (
          <p className="update-note" role="status">
            A new version of Filehusk is ready. It is used the next time you open Filehusk with no other Filehusk tabs open.
          </p>
        )}
        <div className="intro" key={mode}>
          <h1>{mode === 'encrypt' ? 'Encrypt files' : 'Decrypt files'}</h1>
          <p>
            {mode === 'encrypt'
              ? 'Files are read and encrypted on this device. Nothing is uploaded.'
              : 'Filehusk checks every chunk before anything is saved. Nothing is uploaded.'}
          </p>
        </div>

        <fieldset className="plain" disabled={busy}>
          <div className={`steps${dragActive ? ' drop-active' : ''}`}>
            <FilePanel
              mode={mode}
              selection={selection}
              info={info}
              dragActive={dragActive}
              notices={notices}
              problem={errorFor('files')}
              done={filesDone}
              onDismissNotices={() => setNotices([])}
              onAddFiles={addFiles}
              onAddFolder={addFolder}
              onRemove={(p) => setSelection((s) => removePath(s, p))}
              onRemoveUnreadable={() =>
                setSelection((s) => {
                  let next = s;
                  for (const f of s.files.values()) if (info.get(f.file)?.state === 'error') next = removePath(next, f.path);
                  return next;
                })
              }
              onClear={() => {
                setSelection(emptySelection);
                setNotices([]);
              }}
            />
            {mode === 'encrypt' ? (
              <>
                <KeyPanel
                  keyMode={settings.keyMode}
                  onKeyMode={(keyMode) => setSettings((s) => ({ ...s, keyMode }))}
                  secrets={secrets}
                  onSecrets={updateSecrets}
                  strength={strength}
                  generated={generated}
                  onGenerate={generate}
                  onChooseKeyFile={chooseKeyFile}
                  errorFor={errorFor}
                  cleared={cleared}
                  done={keyDone}
                />
                <OutputPanel
                  settings={settings}
                  onSettings={(p) => setSettings((s) => ({ ...s, ...p }))}
                  suggestedName={effectiveArchiveName(selection, { ...settings, archiveName: '' })}
                  warnings={plan.warnings}
                  where={plan.where}
                  tierHint={tierHint(caps)}
                  errorFor={errorFor}
                  done={saveDone}
                />
              </>
            ) : (
              <>
                <UnlockPanel
                  needs={needs}
                  vaults={selection.files.size}
                  secrets={secrets}
                  onSecrets={updateSecrets}
                  onChooseKeyFile={chooseKeyFile}
                  errorFor={errorFor}
                  cleared={cleared}
                  done={keyDone}
                />
                <DecryptOutputPanel warnings={plan.warnings} where={plan.where} tierHint={tierHint(caps)} done={saveDone} />
              </>
            )}
          </div>
          {mode === 'encrypt' && (
            <AdvancedRow
              settings={settings}
              kdfActive={usesPassphrase(settings.keyMode)}
              kdfError={usesPassphrase(settings.keyMode) ? kdfProblem(settings.kdf) : null}
              onOpen={() => setAdvancedOpen(true)}
            />
          )}
        </fieldset>

        <RunStrip mode={mode} plan={plan} attempted={attempted} job={job} outcome={outcome} onRun={(k) => void run(k)} onCancel={cancel} />
        <Results history={history} onClear={() => setHistory([])} />
      </main>

      <div className="sr-only" aria-live="polite">
        {announce}
      </div>

      {advancedOpen && mode === 'encrypt' && (
        <Dialog
          title="Advanced settings"
          sheet
          onDismiss={() => setAdvancedOpen(false)}
          actions={(close) => (
            <button type="button" className="btn btn-primary" onClick={close}>
              Done
            </button>
          )}
        >
          <AdvancedPanel
            settings={settings}
            onSettings={(p) => setSettings((s) => ({ ...s, ...p }))}
            kdfActive={usesPassphrase(settings.keyMode)}
            kdfError={usesPassphrase(settings.keyMode) ? kdfProblem(settings.kdf) : null}
            calibrating={calibrating}
            calibration={calibration}
            onCalibrate={calibrate}
          />
        </Dialog>
      )}
      {dialog?.kind === 'help' && <HelpDialog onClose={() => setDialog(null)} />}
      {dialog?.kind === 'confirm' && (
        <Dialog
          title={dialog.title}
          tone="warn"
          onDismiss={() => closeDialog(false)}
          actions={
            <>
              <button type="button" className="btn" onClick={() => closeDialog(false)} autoFocus>
                Go back
              </button>
              <button type="button" className="btn btn-primary" onClick={() => closeDialog(true)}>
                {dialog.confirmLabel}
              </button>
            </>
          }
        >
          <p>{dialog.body}</p>
        </Dialog>
      )}
      {dialog?.kind === 'key' && <KeyDialog keyText={dialog.key} onDone={closeDialog} />}
    </div>
  );
}

/** One honest line about what this browser can't do, or null when it can do everything. */
function tierHint(c: Capabilities): string | null {
  if (c.tier === 'filesystem') return null;
  if (c.tier === 'stream-download') return 'This browser can’t save into a folder, so results arrive as downloads. Chrome or Edge can save straight to a folder.';
  return 'This browser holds each result in memory until it downloads, so keep jobs under 1 GB. Chrome or Edge can stream any size.';
}

// ---------- results ----------

function toRecord(
  kind: RunKind,
  r: PipeResult,
  labels: ReadonlyMap<number, string>,
  done: ReadonlyMap<number, { files: number; bytesOut: number }>,
  seconds: number,
  inputFiles: number,
): JobRecord {
  const rows: ResultRow[] = [];
  const archiveOut = kind === 'encrypt' && r.succeeded.length === 1 && inputFiles > 1;
  for (const u of r.succeeded) {
    const d = done.get(u);
    const name = labels.get(u) ?? '';
    const files = archiveOut ? inputFiles : (d?.files ?? 1);
    const detail =
      kind === 'verify'
        ? 'Every chunk authenticated. Nothing was saved.'
        : d
          ? files > 1
            ? `${plural(files, 'file')} · ${formatBytes(d.bytesOut)}`
            : formatBytes(d.bytesOut)
          : '';
    rows.push({ status: kind === 'verify' ? 'verified' : 'done', name, detail });
  }
  for (const f of r.failed) rows.push({ status: 'failed', name: f.label, detail: f.error.message });
  for (const n of r.notices) {
    if (n.notice === 'empty-dirs-not-kept') {
      rows.push({ status: 'note', name: 'Empty folders', detail: `${plural(n.count, 'empty folder was', 'empty folders were')} not kept: hidden-name files can’t record them.` });
    }
  }
  if (r.stopped) {
    rows.push({
      status: 'stopped',
      name: kind === 'encrypt' ? 'Encryption' : kind === 'decrypt' ? 'Decryption' : 'Verification',
      detail:
        r.stopped.code === 'CANCELLED'
          ? `Cancelled. ${r.succeeded.length ? 'Files finished before that were kept; ' : ''}nothing from the unfinished file was kept.`
          : r.stopped.message,
    });
  }
  if (r.report?.folder) rows.push({ status: 'note', name: r.report.folder, detail: 'The new folder the results were saved in.' });
  const renamed = r.report?.written.filter((w) => w.as.split('/').pop() !== w.path.split('/').pop()).length ?? 0;
  if (renamed && kind === 'decrypt') {
    rows.push({ status: 'note', name: 'Names', detail: `${plural(renamed, 'file was', 'files were')} saved under a different name, because the name was taken or not allowed there.` });
  }
  if ((r.report as { flattened?: boolean } | null)?.flattened) {
    rows.push({ status: 'note', name: 'Folders', detail: 'This browser can’t save folders, so files were saved by name only.' });
  }

  const units = r.succeeded.length + r.failed.length;
  const verb = kind === 'encrypt' ? 'encrypted' : kind === 'decrypt' ? 'decrypted' : 'verified';
  const took = seconds < 1 ? 'in under a second' : `in ${formatDuration(seconds)}`;
  let title: string;
  if (r.stopped) title = `Stopped after ${plural(r.succeeded.length, 'file')} ${verb}`;
  else if (r.failed.length) title = `${int.format(r.succeeded.length)} of ${plural(units, 'file')} ${verb}, ${int.format(r.failed.length)} failed`;
  else if (archiveOut) title = `${plural(inputFiles, 'file')} encrypted into one archive ${took}`;
  else title = `${plural(r.succeeded.length, 'file')} ${verb} ${took}`;
  title = title[0]!.toUpperCase() + title.slice(1);
  return { id: Date.now() + Math.random(), title, time: clock(), rows };
}

// ---------- dialogs ----------

function KeyDialog({ keyText, onDone }: { keyText: string; onDone: (ok: boolean) => void }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(keyText).then(
      () => {
        setOk(true);
        setCopied('Copied. Clear your clipboard afterwards if others use this device.');
      },
      () => setCopied('Copying was blocked. Select the key and copy it yourself.'),
    );
  };
  return (
    <Dialog
      title="Save this key now"
      tone="warn"
      wide
      onDismiss={() => onDone(false)}
      actions={
        <>
          <button type="button" className="btn" onClick={() => onDone(false)}>
            Cancel
          </button>
          <button type="button" className="btn btn-primary" disabled={!saved} onClick={() => onDone(true)}>
            Encrypt with this key
          </button>
        </>
      }
    >
      <p>This is the only key that can decrypt these files. Filehusk shows it once and does not keep it.</p>
      <div className="keybox">
        <code className="mono" aria-label="Generated key">
          {keyText}
        </code>
        <button type="button" className="btn btn-small" onClick={copy}>
          {ok && <CheckIcon />}
          Copy
        </button>
      </div>
      {copied && (
        <p className="hint" role="status">
          {copied}
        </p>
      )}
      <label className="check">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <span>I have saved this key somewhere safe. Without it, the files can’t be decrypted by anyone.</span>
      </label>
    </Dialog>
  );
}

function HelpDialog({ onClose }: { onClose: () => void }) {
  return (
    <Dialog
      title="Keyboard shortcuts"
      onDismiss={onClose}
      actions={
        <button type="button" className="btn" onClick={onClose} autoFocus>
          Close
        </button>
      }
    >
      <table className="shortcuts">
        <tbody>
          <tr>
            <td>
              <kbd>Ctrl</kbd> or <kbd>⌘</kbd> + <kbd>O</kbd>
            </td>
            <td>Add files</td>
          </tr>
          <tr>
            <td>
              <kbd>Ctrl</kbd> or <kbd>⌘</kbd> + <kbd>Enter</kbd>
            </td>
            <td>Encrypt or decrypt</td>
          </tr>
          <tr>
            <td>
              <kbd>Esc</kbd>
            </td>
            <td>Cancel the running job, or close a dialog</td>
          </tr>
          <tr>
            <td>
              <kbd>?</kbd>
            </td>
            <td>Show this list</td>
          </tr>
        </tbody>
      </table>
      <p className="hint">
        Everything happens in this tab. Files, passphrases and keys never leave this device: the page is not allowed to make network requests.
      </p>
    </Dialog>
  );
}
