/** Number formatting for the UI. File sizes are decimal (as operating systems show them). */

export const int = new Intl.NumberFormat('en');
const one = new Intl.NumberFormat('en', { maximumFractionDigits: 1, minimumFractionDigits: 1 });
const zero = new Intl.NumberFormat('en', { maximumFractionDigits: 0 });

function scaled(n: number, base: number, units: readonly string[]): string {
  if (n < base) return `${int.format(n)} B`;
  let v = n / base;
  let i = 0;
  // Move up a unit if rounding would print "1,000.0 kB".
  while (i < units.length - 1 && Math.round(v * 10) / 10 >= base) {
    v /= base;
    i++;
  }
  return `${(v < 100 ? one : zero).format(v)} ${units[i]}`;
}

export function formatBytes(n: number): string {
  return scaled(n, 1000, ['kB', 'MB', 'GB', 'TB', 'PB']);
}

/** For sizes that are binary by definition (chunk size, KDF memory). */
export function formatBinary(n: number): string {
  if (n >= 1024 && n % 1024 === 0) {
    const units = ['KiB', 'MiB', 'GiB'];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && v % 1024 === 0 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${int.format(v)} ${units[i]}`;
  }
  return scaled(n, 1024, ['KiB', 'MiB', 'GiB', 'TiB']);
}

export function formatRate(bytesPerSecond: number): string {
  return `${formatBytes(Math.round(bytesPerSecond))}/s`;
}

/** 0:07, 4:05, 1:02:03 */
export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = String(s % 60).padStart(2, '0');
  return h ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}

export function plural(n: number, word: string, many = `${word}s`): string {
  return `${int.format(n)} ${n === 1 ? word : many}`;
}

export function formatPercent(fraction: number): string {
  return `${Math.floor(Math.min(1, Math.max(0, fraction)) * 100)}%`;
}
