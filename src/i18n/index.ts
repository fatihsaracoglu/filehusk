import { renderError } from '../core/error-text';
import type { VaultError } from '../core/errors';
import { en, type Messages } from './en';
import { tr } from './tr';

/** To add a language: copy tr.ts, translate it, and list it here under its language code. */
export const LANGUAGES = {
  en: { name: 'English', messages: en },
  tr: { name: 'Türkçe', messages: tr },
} satisfies Record<string, { name: string; messages: Messages }>;

export type Language = keyof typeof LANGUAGES;

const KEY = 'filehusk-language';
const isLanguage = (s: string | null | undefined): s is Language => !!s && Object.hasOwn(LANGUAGES, s);

/** The current language and its texts. Read them while rendering, never at module level, so a switch takes effect. */
export let language: Language = 'en';
export let msg: Messages = en;

export function setLanguage(l: Language): void {
  language = l;
  msg = LANGUAGES[l].messages;
  if (typeof document === 'undefined') return;
  document.documentElement.lang = l;
  document.title = msg.pageTitle;
}

export function rememberLanguage(l: Language): void {
  try {
    localStorage.setItem(KEY, l);
  } catch {}
}

/** The first preferred language Filehusk has, trying "tr" for "tr-TR". */
export function matchLanguage(preferred: readonly string[]): Language {
  for (const tag of preferred) {
    for (const l of [tag, tag.split('-')[0]]) if (isLanguage(l)) return l;
  }
  return 'en';
}

export function initialLanguage(): Language {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(KEY);
  } catch {}
  return isLanguage(saved) ? saved : matchLanguage(navigator.languages);
}

export const errorText = (e: VaultError): string => renderError(msg.errors, e.text);
