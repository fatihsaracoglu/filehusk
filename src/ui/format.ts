import { language, msg } from '../i18n';

function formatters(locale: string) {
  const one = new Intl.NumberFormat(locale, { maximumFractionDigits: 1, minimumFractionDigits: 1 });
  return {
    int: new Intl.NumberFormat(locale),
    one,
    zero: new Intl.NumberFormat(locale, { maximumFractionDigits: 0 }),
    percent: new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 0 }),
    clock: new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }),
  };
}

const cache = new Map<string, ReturnType<typeof formatters>>();
function local() {
  let f = cache.get(language);
  if (!f) cache.set(language, (f = formatters(language)));
  return f;
}

function scaled(n: number, base: number, units: readonly string[]): string {
  if (n < base) return `${local().int.format(n)} B`;
  let v = n / base;
  let i = 0;
  // Move up a unit if rounding would print "1,000.0 kB".
  while (i < units.length - 1 && Math.round(v * 10) / 10 >= base) {
    v /= base;
    i++;
  }
  return `${(v < 100 ? local().one : local().zero).format(v)} ${units[i]}`;
}

export function formatBytes(n: number): string {
  return scaled(n, 1000, ['kB', 'MB', 'GB', 'TB', 'PB']);
}

export function formatBinary(n: number): string {
  if (n >= 1024 && n % 1024 === 0) {
    const units = ['KiB', 'MiB', 'GiB'];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && v % 1024 === 0 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${local().int.format(v)} ${units[i]}`;
  }
  return scaled(n, 1024, ['KiB', 'MiB', 'GiB', 'TiB']);
}

export const formatRate = (bytesPerSecond: number): string => msg.run.perSecond(formatBytes(Math.round(bytesPerSecond)));

export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const ss = String(s % 60).padStart(2, '0');
  return h ? `${h}:${String(m).padStart(2, '0')}:${ss}` : `${m}:${ss}`;
}

export const formatDecimal = (n: number): string => local().one.format(n);

export const formatPercent = (fraction: number): string => local().percent.format(Math.floor(Math.min(1, Math.max(0, fraction)) * 100) / 100);

export const formatTime = (at: Date): string => local().clock.format(at);
