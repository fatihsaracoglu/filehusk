/**
 * Passphrase strength via zxcvbn-ts. The dictionaries are large, so they load
 * (from this site, as separate chunks) the first time someone types.
 */
import type { ZxcvbnFactory } from '@zxcvbn-ts/core';

export type StrengthLabel = 'Weak' | 'Fair' | 'Good' | 'Strong';

export interface Strength {
  /** 0–4 as zxcvbn reports it. */
  readonly score: 0 | 1 | 2 | 3 | 4;
  readonly label: StrengthLabel;
  readonly warning: string | null;
  readonly suggestion: string | null;
}

/** Below this, encrypting asks for confirmation. */
export const ACCEPTABLE_SCORE = 3;

let factory: Promise<ZxcvbnFactory> | null = null;

function load(): Promise<ZxcvbnFactory> {
  factory ??= Promise.all([import('@zxcvbn-ts/core'), import('@zxcvbn-ts/language-common'), import('@zxcvbn-ts/language-en')]).then(
    ([core, common, en]) =>
      new core.ZxcvbnFactory({
        translations: en.translations,
        graphs: common.adjacencyGraphs,
        dictionary: { ...common.dictionary, ...en.dictionary },
        useLevenshteinDistance: true,
      }),
  );
  return factory;
}

export function labelFor(score: number): StrengthLabel {
  return score >= 4 ? 'Strong' : score === 3 ? 'Good' : score === 2 ? 'Fair' : 'Weak';
}

/** zxcvbn becomes slow on very long inputs; anything this long is scored on its first part. */
const MAX_SCORED = 100;

export async function rate(passphrase: string): Promise<Strength> {
  const z = await load();
  const r = await z.checkAsync(passphrase.slice(0, MAX_SCORED));
  return {
    score: r.score,
    label: labelFor(r.score),
    warning: r.feedback.warning || null,
    suggestion: r.feedback.suggestions[0] ?? null,
  };
}
