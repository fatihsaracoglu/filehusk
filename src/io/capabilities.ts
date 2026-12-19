/**
 * Feature detection only — never user-agent sniffing. The result decides how
 * files come in and how results go out, and drives the small "capability
 * tier" notice in the UI.
 */

/** Above this total, the Blob fallback warns: everything sits in memory (or the browser's blob store) until the end. */
export const BLOB_WARN_BYTES = 1024 ** 3;

export type OutputTier =
  /** Stream straight to a folder or file the user picks (File System Access API). */
  | 'filesystem'
  /** Stream to a download through our service worker. */
  | 'stream-download'
  /** Collect the result as a Blob, then download it. Size-limited. */
  | 'blob-download';

export interface Capabilities {
  /** HTTPS or localhost. Web Crypto requires it. */
  readonly secureContext: boolean;
  readonly webCrypto: boolean;
  readonly moduleWorker: boolean;
  readonly openFilePicker: boolean;
  readonly directoryPicker: boolean;
  readonly saveFilePicker: boolean;
  /** `<input webkitdirectory>` folder selection. */
  readonly directoryInput: boolean;
  /** A service worker controls this page and can proxy streamed downloads. */
  readonly streamDownload: boolean;
  readonly tier: OutputTier;
  /** Why the app cannot run at all, or null. */
  readonly blocker: string | null;
}

type Win = Window & typeof globalThis & {
  showOpenFilePicker?: unknown;
  showDirectoryPicker?: unknown;
  showSaveFilePicker?: unknown;
};

function supportsModuleWorker(WorkerCtor: typeof Worker): boolean {
  // Accessing `type` on the options object only happens in engines that support module workers.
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

  const blocker = framed
    ? 'This page was opened inside another page. Open Filehusk in its own tab, so no other site can cover or imitate its buttons.'
    : !secureContext
    ? 'This page must be opened over HTTPS (or from localhost). Browsers only allow encryption in a secure context.'
    : !webCrypto
      ? 'This browser does not provide the Web Crypto API.'
      : !moduleWorker
        ? 'This browser cannot run module workers, which keep encryption off the page.'
        : null;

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

/** One honest line for the tier notice. */
export function tierNotice(c: Capabilities): string {
  switch (c.tier) {
    case 'filesystem':
      return 'Results stream straight to the folder you choose. Any file size works.';
    case 'stream-download':
      return 'Results stream to your Downloads folder. Large files and saving to a folder work best in Chrome or Edge.';
    case 'blob-download':
      return 'Results are held in memory until they download, so keep jobs under 1 GB here. Large files work best in Chrome or Edge.';
  }
}
