import type { ZxcvbnFactory } from '@zxcvbn-ts/core';
import type { Messages } from '../i18n/en';

export type WarningKey = keyof Messages['strength']['warnings'];
export type SuggestionKey = keyof Messages['strength']['suggestions'];

export interface Strength {
  readonly score: 0 | 1 | 2 | 3 | 4;
  readonly warning: WarningKey | null;
  readonly suggestion: SuggestionKey | null;
}

export const ACCEPTABLE_SCORE = 3;

/** Makes zxcvbn answer with the key of a message instead of its English text. */
const asKeys = <T extends object>(texts: T) => Object.fromEntries(Object.keys(texts).map((k) => [k, k])) as Record<keyof T, string>;

let factory: Promise<ZxcvbnFactory> | null = null;

function load(): Promise<ZxcvbnFactory> {
  factory ??= Promise.all([import('@zxcvbn-ts/core'), import('@zxcvbn-ts/language-common'), import('@zxcvbn-ts/language-en')]).then(
    ([core, common, en]) =>
      new core.ZxcvbnFactory({
        translations: { ...en.translations, warnings: asKeys(en.translations.warnings), suggestions: asKeys(en.translations.suggestions) },
        graphs: common.adjacencyGraphs,
        dictionary: { ...common.dictionary, ...en.dictionary },
        useLevenshteinDistance: true,
      }),
  );
  return factory;
}

/** zxcvbn becomes slow on very long inputs; anything this long is scored on its first part. */
const MAX_SCORED = 100;

export async function rate(passphrase: string): Promise<Strength> {
  const z = await load();
  const r = await z.checkAsync(passphrase.slice(0, MAX_SCORED));
  return {
    score: r.score,
    warning: (r.feedback.warning || null) as WarningKey | null,
    suggestion: (r.feedback.suggestions[0] ?? null) as SuggestionKey | null,
  };
}
