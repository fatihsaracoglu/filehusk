/**
 * Register the service worker and wait (briefly) until it controls the page,
 * so streamed downloads can be offered on the very first visit.
 */
export async function registerServiceWorker(timeoutMs = 3000): Promise<boolean> {
  const sw = navigator.serviceWorker;
  if (!sw) return false; // e.g. Firefox private windows
  try {
    await sw.register(new URL('sw.js', document.baseURI), { scope: './' });
  } catch {
    return false;
  }
  if (sw.controller) return true;
  return new Promise<boolean>((resolve) => {
    const t = setTimeout(() => resolve(!!sw.controller), timeoutMs);
    sw.addEventListener(
      'controllerchange',
      () => {
        clearTimeout(t);
        resolve(true);
      },
      { once: true },
    );
  });
}

/**
 * Calls `onReady` when a new version has been installed and is waiting.
 * It takes over once no tab uses the old version (a running job is never
 * interrupted by an update).
 */
export async function watchForUpdate(onReady: () => void): Promise<void> {
  const sw = navigator.serviceWorker;
  const reg = await sw?.getRegistration();
  if (!sw || !reg) return;
  const track = (w: ServiceWorker | null) => {
    if (!w) return;
    const done = () => w.state === 'installed' && sw.controller && onReady();
    done();
    w.addEventListener('statechange', done);
  };
  if (reg.waiting && sw.controller) onReady();
  track(reg.installing);
  reg.addEventListener('updatefound', () => track(reg.installing));
}
