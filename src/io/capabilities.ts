/** Feature detection only, never user-agent sniffing. */

export const BLOB_WARN_BYTES = 1024 ** 3;

export type OutputTier =
  | 'filesystem'
  | 'stream-download'
  | 'blob-download';

export type Blocker = 'framed' | 'insecure' | 'noWebCrypto' | 'noModuleWorker';

export interface Capabilities {
  readonly secureContext: boolean;
  readonly webCrypto: boolean;
  readonly moduleWorker: boolean;
  readonly openFilePicker: boolean;
  readonly directoryPicker: boolean;
  readonly saveFilePicker: boolean;
  readonly directoryInput: boolean;
  readonly streamDownload: boolean;
  readonly tier: OutputTier;
  readonly blocker: Blocker | null;
}

type Win = Window & typeof globalThis & {
  showOpenFilePicker?: unknown;
  showDirectoryPicker?: unknown;
  showSaveFilePicker?: unknown;
};

function supportsModuleWorker(WorkerCtor: typeof Worker): boolean {
  let supported = false;
  const probe = {
    get type() {
      supported = true;
      return 'module' as const;
    },
  };
  try {
    // WebIDL converts the options before the URL is parsed; the invalid URL then
    // throws a SyntaxError, so nothing is fetched and no CSP rule fires.
    new WorkerCtor('http://[', probe).terminate();
  } catch {
    /* expected */
  }
  return supported;
}

export function detectCapabilities(win: Win = window as Win): Capabilities {
  const secureContext = win.isSecureContext === true;
  // Clickjacking: frame-ancestors only works as a header, and some hosts (GitHub Pages) can't send one.
  const framed = win.top !== win.self;
  const webCrypto = typeof win.crypto?.subtle?.importKey === 'function';
  const moduleWorker = typeof win.Worker === 'function' && supportsModuleWorker(win.Worker);
  const openFilePicker = typeof win.showOpenFilePicker === 'function';
  const directoryPicker = typeof win.showDirectoryPicker === 'function';
  const saveFilePicker = typeof win.showSaveFilePicker === 'function';
  const directoryInput = 'webkitdirectory' in win.HTMLInputElement.prototype;
  const streamDownload =
    !!win.navigator.serviceWorker?.controller && typeof win.ReadableStream === 'function' && typeof win.MessageChannel === 'function';

  const blocker: Blocker | null = framed ? 'framed' : !secureContext ? 'insecure' : !webCrypto ? 'noWebCrypto' : !moduleWorker ? 'noModuleWorker' : null;

  const tier: OutputTier = directoryPicker ? 'filesystem' : streamDownload ? 'stream-download' : 'blob-download';
  return {
    secureContext,
    webCrypto,
    moduleWorker,
    openFilePicker,
    directoryPicker,
    saveFilePicker,
    directoryInput,
    streamDownload,
    tier,
    blocker,
  };
}
