import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Kdf } from '../core/constants';
import { VaultError } from '../core/errors';
import { errorText, type Language, language as currentLanguage, LANGUAGES, msg, rememberLanguage, setLanguage } from '../i18n';
import { type Capabilities, detectCapabilities } from '../io/capabilities';
import { captureDrop, isVault, type Picked, pickFiles, pickFolder, pickKeyFile } from '../io/input';
import { addPicked, emptySelection, removePath, type Selection, subtract, totals } from '../io/selection';
import { pipeJob, type PipeResult } from '../io/sink';
import { watchForUpdate } from '../io/sw-register';
import { type ClientEvent, startWorkerJob } from '../worker/client';
import { generatePassphrase, type GeneratedPassphrase, loadWordlist } from './diceware';
import { Dialog } from './Dialog';
import { FilePanel, type Notice } from './FilePanel';
import { CheckIcon, GlobeIcon, HelpIcon, Mark, MonitorIcon, MoonIcon, SunIcon } from './icons';
import { formatBytes, formatDecimal } from './format';
import { errorLookup, KeyPanel, UnlockPanel } from './KeyPanel';
import { crossFade } from './motion';
import { AdvancedPanel, AdvancedRow, DecryptOutputPanel, OutputPanel } from './OutputPanel';
import {
  DEFAULT_ENCRYPT,
  effectiveArchiveName,
  EMPTY_SECRETS,
  type EncryptSettings,
  type Field,
  hasSecrets,
  kdfProblem,
  needsOf,
  planDecrypt,
  planEncrypt,
  type Secrets,
  usesPassphrase,
  type VaultInfo,
} from './plan';
import { encodeKey } from './rawkey';
import { describeJob, type FinishedJob, succeeded } from './record';
import { Results } from './Results';
import { buildDecrypt, buildEncrypt, openSink, type RunKind } from './run';
import { type JobView, RunStrip } from './RunStrip';
import { ACCEPTABLE_SCORE, rate, type Strength } from './strength';
import { segStyle } from './Step';
import { applyTheme, nextTheme, readTheme, type ThemePref } from './theme';

type Mode = 'encrypt' | 'decrypt';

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

export function App({ initialCaps, swReady }: { initialCaps: Capabilities; swReady: Promise<boolean> }) {
  const [caps, setCaps] = useState(initialCaps);
  const [theme, setTheme] = useState<ThemePref>(readTheme);
  const [language, setLanguageState] = useState<Language>(currentLanguage);
  const [mode, setMode] = useState<Mode>('encrypt');
  const [selections, setSelections] = useState<Readonly<Record<Mode, Selection>>>({ encrypt: emptySelection, decrypt: emptySelection });
  const selection = selections[mode];
  const [info, setInfo] = useState<ReadonlyMap<Blob, VaultInfo>>(new Map());
  const infoRef = useRef(info);
  infoRef.current = info;
  const [notices, setNotices] = useState<readonly Notice[]>([]);
  const [settings, setSettings] = useState<EncryptSettings>(DEFAULT_ENCRYPT);
  const [allSecrets, setAllSecrets] = useState<Readonly<Record<Mode, Secrets>>>({ encrypt: EMPTY_SECRETS, decrypt: EMPTY_SECRETS });
  const secrets = allSecrets[mode];
  const [generated, setGenerated] = useState<GeneratedPassphrase | null>(null);
  const [strength, setStrength] = useState<Strength | null>(null);
  const [cleared, setCleared] = useState<readonly Mode[]>([]);
  const [attempted, setAttempted] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [calibrating, setCalibrating] = useState(false);
  const [calibration, setCalibration] = useState<{ ms: number } | { error: unknown } | null>(null);
  const [job, setJob] = useState<JobView | null>(null);
  const cancelRef = useRef<(() => void) | null>(null);
  const [history, setHistory] = useState<readonly FinishedJob[]>([]);
  const [dialog, setDialog] = useState<DialogState | null>(null);
  const [announce, setAnnounce] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [outcome, setOutcome] = useState<FinishedJob | null>(null);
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

  useEffect(() => setOutcome(null), [selection, mode]);

  const plan = useMemo(
    () => (mode === 'encrypt' ? planEncrypt(selection, settings, secrets, caps.tier) : planDecrypt(selection, secrets, info, caps.tier)),
    [mode, selection, settings, secrets, info, caps.tier, language],
  );
  const errorFor = errorLookup(plan.problems, attempted);
  const needs = useMemo(() => needsOf(selection, info), [selection, info]);
  const has = (...fs: Field[]) => plan.problems.some((p) => fs.includes(p.field));
  const filesDone = !has('files');
  const keyDone = filesDone && !has('passphrase', 'confirm', 'keyFile', 'rawKey');
  const saveDone = keyDone && !has('archiveName', 'kdf');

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
          if (e.t === 'unit-failed') setInfo((m) => new Map(m).set(f.file, { state: 'error', error: e.error }));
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

  const clearSecrets = useCallback((modes: readonly Mode[]) => {
    setAllSecrets((cur) => ({ ...cur, ...Object.fromEntries(modes.map((m) => [m, EMPTY_SECRETS])) }));
    if (modes.includes('encrypt')) {
      setGenerated(null);
      setStrength(null);
    }
  }, []);

  const encryptHasSecrets = hasSecrets(allSecrets.encrypt);
  const decryptHasSecrets = hasSecrets(allSecrets.decrypt);
  useEffect(() => {
    const filled: Mode[] = [...(encryptHasSecrets ? ['encrypt' as const] : []), ...(decryptHasSecrets ? ['decrypt' as const] : [])];
    if (!filled.length || busy) return;
    let timer = setTimeout(fire, IDLE_CLEAR_MS);
    function fire() {
      clearSecrets(filled);
      setCleared(filled);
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
  }, [encryptHasSecrets, decryptHasSecrets, busy, clearSecrets]);

  const updateSecrets = (s: Partial<Secrets>) => {
    setCleared((c) => c.filter((m) => m !== mode));
    setAllSecrets((cur) => ({ ...cur, [mode]: { ...cur[mode], ...s } }));
  };

  // Refs so that several quick adds in a row build on each other before React re-renders.
  const selRef = useRef(selections);
  selRef.current = selections;
  const modeRef = useRef(mode);
  modeRef.current = mode;

  const select = useCallback((m: Mode, s: Selection) => {
    selRef.current = { ...selRef.current, [m]: s };
    setSelections(selRef.current);
  }, []);

  const add = useCallback(async (picked: Picked | null, viaFolderInput = false) => {
    if (!picked || (picked.files.length === 0 && picked.emptyDirs.length === 0)) return;
    const from = modeRef.current;
    const cur = selRef.current[from];
    const wasEmpty = cur.files.size === 0 && cur.emptyDirs.size === 0;
    let r = addPicked(cur, picked);
    select(from, r.selection);

    const flags = await Promise.all(picked.files.map((f) => isVault(f.file).catch(() => false)));
    if (modeRef.current !== from) return;
    const vaults = flags.filter(Boolean).length;
    const n = picked.files.length;
    const moved = r.selection;
    const to: Mode = from === 'encrypt' ? 'decrypt' : 'encrypt';
    const switching = wasEmpty && n > 0 && vaults === (from === 'encrypt' ? n : 0);
    if (switching) {
      select(from, subtract(selRef.current[from], moved));
      r = addPicked(selRef.current[to], picked);
      select(to, r.selection);
      setMode(to);
    }

    const out: Notice[] = [];
    if (r.rejected.length) {
      const { path, reason } = r.rejected[0]!;
      const count = r.rejected.length;
      out.push({
        tone: 'warn',
        text: () => (count === 1 ? msg.notices.skippedOne(path, errorText(reason)) : msg.notices.skippedMany(count, path, errorText(reason))),
      });
    }
    if (r.duplicates) out.push({ tone: 'info', text: () => msg.notices.duplicates(r.duplicates) });
    if (viaFolderInput) out.push({ tone: 'info', text: () => msg.notices.emptyFolders });

    if (switching && to === 'decrypt') {
      out.push({
        tone: 'info',
        text: () => msg.notices.switchedToDecrypt(n),
        action: {
          label: () => msg.notices.encryptInstead(n),
          run: () => {
            select('decrypt', subtract(selRef.current.decrypt, moved));
            select('encrypt', addPicked(selRef.current.encrypt, picked).selection);
            setMode('encrypt');
            setNotices([]);
          },
        },
      });
    } else if (switching) {
      out.push({ tone: 'info', text: () => msg.notices.switchedToEncrypt(n) });
    } else if (from === 'encrypt' && vaults > 0) {
      out.push({ tone: 'warn', text: () => msg.notices.alreadyEncrypted(vaults) });
    }
    setNotices(out);
  }, [select]);

  const reportPickError = (e: unknown) =>
    setNotices([{ tone: 'warn', text: () => msg.notices.pickerRefused(e instanceof Error ? e.message : null) }]);

  const addFiles = useCallback(() => {
    pickFiles().then((p) => add(p), reportPickError);
  }, [add]);
  const addFolder = useCallback(() => {
    pickFolder().then((p) => add(p, !caps.directoryPicker), reportPickError);
  }, [add, caps.directoryPicker]);
  const chooseKeyFile = () => {
    pickKeyFile().then((f) => f && updateSecrets({ keyFile: f }), reportPickError);
  };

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

  const ask = (d: Omit<Extract<DialogState, { kind: 'confirm' }>, 'resolve' | 'kind'>) =>
    new Promise<boolean>((resolve) => setDialog({ kind: 'confirm', ...d, resolve }));
  const showKey = (key: string) => new Promise<boolean>((resolve) => setDialog({ kind: 'key', key, resolve }));
  const closeDialog = (ok: boolean) => {
    const d = dialog;
    setDialog(null);
    if (d && d.kind !== 'help') d.resolve(ok);
  };

  const generate = () => {
    loadWordlist().then(
      (list) => {
        const g = generatePassphrase(list);
        setGenerated(g);
        updateSecrets({ passphrase: g.phrase, confirm: g.phrase });
      },
      () => setNotices([{ tone: 'warn', text: () => msg.notices.noWordList }]),
    );
  };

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
            setCalibration({ ms: e.estimatedMs });
          }
        }
      } catch (e) {
        setCalibration({ error: e });
      } finally {
        setCalibrating(false);
      }
    })();
  };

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
          title: msg.dialogs.weakTitle,
          body: msg.dialogs.weakBody(msg.strength.labels[s.score]!, s.warning && msg.strength.warnings[s.warning]),
          confirmLabel: msg.dialogs.weakConfirm,
        });
        if (!ok) return;
      }
    }
    if (plan.tooBig && kind !== 'verify') {
      const ok = await ask({
        title: msg.dialogs.largeTitle,
        body: msg.dialogs.largeBody(formatBytes(totals(selection).bytes)),
        confirmLabel: msg.dialogs.largeConfirm,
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
      setNotices([{ tone: 'warn', text: () => msg.notices.noDestination(e instanceof VaultError ? errorText(e) : e instanceof Error ? e.message : String(e)) }]);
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
    clearSecrets([mode]);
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
    setAnnounce(msg.run.started[kind]);
    setOutcome(null);
    setJob({ kind, phase: 'starting', done: 0, total: totals(selection).bytes, startedAt, rate: 0, unitLabel: '', cancelling: false });

    const labels = new Map<number, string>();
    const done = new Map<number, { files: number; bytesOut: number }>();
    const onEvent = (e: ClientEvent) => {
      if (e.t === 'phase') {
        setJob((j) => (j ? { ...j, phase: e.phase } : j));
        if (e.phase === 'deriving-key') setAnnounce(msg.run.derivingKey);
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
    const finished: FinishedJob = { id: Date.now() + Math.random(), at: new Date(), kind, result, labels, done, seconds, inputFiles: totals(selection).files };
    setHistory((h) => [finished, ...h].slice(0, 20));
    setJob(null);
    setOutcome(finished);
    const record = describeJob(finished);
    setAnnounce(record.rows.length ? `${record.title}. ${record.rows[0]!.detail}` : record.title);
  };

  const cancel = () => cancelRef.current?.();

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

  const chooseLanguage = (l: Language) => {
    setLanguage(l);
    rememberLanguage(l);
    setLanguageState(l);
  };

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
          <div className="segmented-bar mode-switch" role="group" aria-label={msg.header.mode} style={segStyle(2, mode === 'encrypt' ? 0 : 1)}>
            {(['encrypt', 'decrypt'] as const).map((m) => (
              <button key={m} type="button" aria-pressed={mode === m} className={mode === m ? 'on' : ''} onClick={() => switchMode(m)} disabled={busy}>
                {m === 'encrypt' ? msg.encrypt : msg.decrypt}
              </button>
            ))}
          </div>
          <span className="top-actions">
            <label className="icon-btn top-btn language" title={msg.header.language}>
              <GlobeIcon />
              <select aria-label={msg.header.language} value={language} onChange={(e) => chooseLanguage(e.target.value as Language)}>
                {Object.entries(LANGUAGES).map(([code, l]) => (
                  <option key={code} value={code} lang={code}>
                    {l.name}
                  </option>
                ))}
              </select>
            </label>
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
              aria-label={msg.header.changeTheme(msg.header.themes[theme])}
              title={msg.header.theme(msg.header.themes[theme])}
            >
              {theme === 'light' ? <SunIcon /> : theme === 'dark' ? <MoonIcon /> : <MonitorIcon />}
            </button>
            <button
              type="button"
              className="icon-btn top-btn"
              onClick={() => setDialog({ kind: 'help' })}
              aria-label={msg.header.help}
              aria-keyshortcuts="?"
              title={msg.header.shortcuts}
            >
              <HelpIcon />
            </button>
          </span>
        </div>
      </header>

      <main className="flow">
        {updateReady && (
          <p className="update-note" role="status">
            {msg.intro.update}
          </p>
        )}
        <div className="intro" key={mode}>
          <h1>{mode === 'encrypt' ? msg.intro.encryptTitle : msg.intro.decryptTitle}</h1>
          <p>
            {mode === 'encrypt' ? msg.intro.encrypt : msg.intro.decrypt}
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
              onRemove={(p) => select(mode, removePath(selection, p))}
              onRemoveUnreadable={() => {
                let next = selection;
                for (const f of selection.files.values()) if (info.get(f.file)?.state === 'error') next = removePath(next, f.path);
                select(mode, next);
              }}
              onClear={() => {
                select(mode, emptySelection);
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
                  cleared={cleared.includes(mode)}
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
                  cleared={cleared.includes(mode)}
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

        <RunStrip mode={mode} plan={plan} attempted={attempted} job={job} outcome={outcome && { ok: succeeded(outcome), title: describeJob(outcome).title }} onRun={(k) => void run(k)} onCancel={cancel} />
        <Results history={history} onClear={() => setHistory([])} />
      </main>

      <div className="sr-only" aria-live="polite">
        {announce}
      </div>

      {advancedOpen && mode === 'encrypt' && (
        <Dialog
          title={msg.advancedSettings}
          sheet
          onDismiss={() => setAdvancedOpen(false)}
          actions={(close) => (
            <button type="button" className="btn btn-primary" onClick={close}>
              {msg.done}
            </button>
          )}
        >
          <AdvancedPanel
            settings={settings}
            onSettings={(p) => setSettings((s) => ({ ...s, ...p }))}
            kdfActive={usesPassphrase(settings.keyMode)}
            kdfError={usesPassphrase(settings.keyMode) ? kdfProblem(settings.kdf) : null}
            calibrating={calibrating}
            calibration={calibrationText(calibration)}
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
                {msg.dialogs.goBack}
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

function tierHint(c: Capabilities): string | null {
  if (c.tier === 'filesystem') return null;
  return c.tier === 'stream-download' ? msg.save.streamTier : msg.save.memoryTier;
}

function calibrationText(c: { ms: number } | { error: unknown } | null): string | null {
  if (!c) return null;
  if ('ms' in c) return msg.advanced.calibrated(formatDecimal(c.ms / 1000));
  return c.error instanceof VaultError ? errorText(c.error) : msg.advanced.calibrationFailed;
}

function KeyDialog({ keyText, onDone }: { keyText: string; onDone: (ok: boolean) => void }) {
  const [saved, setSaved] = useState(false);
  const [copied, setCopied] = useState<'copied' | 'copyBlocked' | null>(null);
  const copy = () => {
    navigator.clipboard.writeText(keyText).then(
      () => setCopied('copied'),
      () => setCopied('copyBlocked'),
    );
  };
  return (
    <Dialog
      title={msg.dialogs.keyTitle}
      tone="warn"
      wide
      onDismiss={() => onDone(false)}
      actions={
        <>
          <button type="button" className="btn" onClick={() => onDone(false)}>
            {msg.cancel}
          </button>
          <button type="button" className="btn btn-primary" disabled={!saved} onClick={() => onDone(true)}>
            {msg.dialogs.keyConfirm}
          </button>
        </>
      }
    >
      <p>{msg.dialogs.keyBody}</p>
      <div className="keybox">
        <code className="mono" aria-label={msg.generatedKey}>
          {keyText}
        </code>
        <button type="button" className="btn btn-small" onClick={copy}>
          {copied === 'copied' && <CheckIcon />}
          {msg.dialogs.copy}
        </button>
      </div>
      {copied && (
        <p className="hint" role="status">
          {msg.dialogs[copied]}
        </p>
      )}
      <label className="check">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <span>{msg.dialogs.keySaved}</span>
      </label>
    </Dialog>
  );
}

function HelpDialog({ onClose }: { onClose: () => void }) {
  return (
    <Dialog
      title={msg.help.title}
      onDismiss={onClose}
      actions={
        <button type="button" className="btn" onClick={onClose} autoFocus>
          {msg.close}
        </button>
      }
    >
      <table className="shortcuts">
        <tbody>
          <tr>
            <td>
              <kbd>Ctrl</kbd> {msg.help.or} <kbd>⌘</kbd> + <kbd>O</kbd>
            </td>
            <td>{msg.help.addFiles}</td>
          </tr>
          <tr>
            <td>
              <kbd>Ctrl</kbd> {msg.help.or} <kbd>⌘</kbd> + <kbd>Enter</kbd>
            </td>
            <td>{msg.help.run}</td>
          </tr>
          <tr>
            <td>
              <kbd>Esc</kbd>
            </td>
            <td>{msg.help.cancel}</td>
          </tr>
          <tr>
            <td>
              <kbd>?</kbd>
            </td>
            <td>{msg.help.show}</td>
          </tr>
        </tbody>
      </table>
      <p className="hint">{msg.help.privacy}</p>
    </Dialog>
  );
}
