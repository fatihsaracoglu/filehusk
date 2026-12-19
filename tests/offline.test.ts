import { describe, expect, it } from 'vitest';
import { route, scopePath } from '../src/sw/offline';

const SCOPE = 'https://example.org/filehusk/';
const pre = new Set(['index.html', 'assets/index-abc.js', 'icons/icon.svg']);
const p = (u: string) => scopePath(new URL(u), SCOPE);

describe('service worker offline routing', () => {
  it('maps URLs to scope-relative paths, and nothing outside the scope', () => {
    expect(p('https://example.org/filehusk/')).toBe('');
    expect(p('https://example.org/filehusk/assets/index-abc.js')).toBe('assets/index-abc.js');
    expect(p('https://example.org/other/x.js')).toBeNull();
    expect(p('https://evil.example/filehusk/index.html')).toBeNull();
  });
  it('serves the app shell for navigations to the app only', () => {
    expect(route('GET', 'navigate', '', pre)).toBe('app-shell');
    expect(route('GET', 'navigate', 'index.html', pre)).toBe('app-shell');
    expect(route('GET', 'navigate', 'other.html', pre)).toBe('pass');
  });
  it('serves only precached files from the cache', () => {
    expect(route('GET', 'cors', 'assets/index-abc.js', pre)).toBe('cached');
    expect(route('GET', 'no-cors', 'icons/icon.svg', pre)).toBe('cached');
    expect(route('GET', 'cors', 'assets/unknown.js', pre)).toBe('pass');
    expect(route('POST', 'cors', 'assets/index-abc.js', pre)).toBe('pass');
    expect(route('GET', 'cors', null, pre)).toBe('pass');
  });
  it('does nothing in development (empty precache list)', () => {
    expect(route('GET', 'navigate', '', new Set())).toBe('pass');
  });
});
