/**
 * Theme preference. This is the only thing Filehusk keeps in localStorage.
 * public/theme-init.js applies it before first paint.
 */
export type ThemePref = 'system' | 'light' | 'dark';

const KEY = 'filehusk-theme';

export function readTheme(): ThemePref {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

export function applyTheme(t: ThemePref): void {
  const root = document.documentElement;
  if (t === 'system') delete root.dataset.theme;
  else root.dataset.theme = t;
  try {
    if (t === 'system') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, t);
  } catch {
    /* storage may be disabled; the choice then lasts for this visit */
  }
}

export const nextTheme = (t: ThemePref): ThemePref => (t === 'system' ? 'light' : t === 'light' ? 'dark' : 'system');

export const themeLabel = (t: ThemePref) => (t === 'system' ? 'Auto' : t === 'light' ? 'Light' : 'Dark');
