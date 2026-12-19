/**
 * Offline support: which requests the service worker answers from its cache.
 * Only the app's own build output is ever cached (the list is fixed at build
 * time), and the worker never requests anything that is not on that list.
 */

export type Route =
  | 'app-shell'
  | 'cached'
  | 'pass';

export function route(method: string, mode: RequestMode, path: string | null, precached: ReadonlySet<string>): Route {
  if (method !== 'GET' || path === null || precached.size === 0) return 'pass';
  if (mode === 'navigate') return path === '' || path === 'index.html' ? 'app-shell' : 'pass';
  return precached.has(path) ? 'cached' : 'pass';
}

export function scopePath(url: URL, scope: string): string | null {
  const s = new URL(scope);
  if (url.origin !== s.origin || !url.pathname.startsWith(s.pathname)) return null;
  return decodeURIComponent(url.pathname.slice(s.pathname.length));
}
