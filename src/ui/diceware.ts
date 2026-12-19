/**
 * Diceware passphrases from the EFF large word list (7,776 words, CC BY 3.0,
 * https://www.eff.org/dice). The list is bundled; it is loaded on first use.
 * Words are chosen with crypto.getRandomValues and rejection sampling, so
 * every word is exactly equally likely.
 */

export const EFF_WORDS = 7776;
export const DEFAULT_WORDS = 6;

export function parseWordlist(text: string): string[] {
  const words: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line === '') continue;
    const m = /^[1-6]{5}\t([a-z-]+)$/.exec(line);
    if (!m) throw new Error('The bundled word list is damaged.');
    words.push(m[1]!);
  }
  if (words.length !== EFF_WORDS || new Set(words).size !== EFF_WORDS) {
    throw new Error('The bundled word list is damaged.');
  }
  return words;
}

let cached: Promise<string[]> | null = null;

export function loadWordlist(): Promise<string[]> {
  cached ??= import('./assets/eff_large_wordlist.txt?raw').then((m) => parseWordlist(m.default));
  return cached;
}

export type FillRandom = (buf: Uint32Array<ArrayBuffer>) => Uint32Array<ArrayBuffer>;
const systemFill: FillRandom = (buf) => crypto.getRandomValues(buf);

/** A uniform integer in [0, n) without modulo bias. */
export function uniformIndex(n: number, fill: FillRandom = systemFill): number {
  if (!Number.isInteger(n) || n < 1 || n > 2 ** 32) throw new RangeError('n out of range');
  const limit = Math.floor(2 ** 32 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    fill(buf);
    const x = buf[0]!;
    if (x < limit) return x % n;
  }
}

export interface GeneratedPassphrase {
  readonly phrase: string;
  readonly words: number;
  /** Exact entropy: words × log2(list size). */
  readonly bits: number;
}

export function generatePassphrase(list: readonly string[], count = DEFAULT_WORDS, fill?: FillRandom): GeneratedPassphrase {
  const words = Array.from({ length: count }, () => list[uniformIndex(list.length, fill)]!);
  return { phrase: words.join(' '), words: count, bits: count * Math.log2(list.length) };
}
