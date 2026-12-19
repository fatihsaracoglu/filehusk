/**
 * Performance check: one large file through the real UI of the production
 * build, in Chromium, on the File System Access tier (the tier that large
 * files need).
 *
 * The native pickers are stood in by the origin-private file system (as in
 * the E2E tests); the input file is a real file on disk chosen through the
 * file input, so it is read from disk exactly as a user's file would be.
 *
 * Measures encrypt, verify and decrypt throughput (wall clock from the click
 * to the result, so it includes Argon2id), and the peak memory of the
 * browser's processes, which must stay flat however large the file is.
 *
 * Usage: npm run perf                     (1 GiB)
 *        FILEHUSK_PERF_MB=10240 npm run perf (the 10 GB target)
 */
import { chromium, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createWriteStream, mkdirSync, rmSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { build, preview } from 'vite';

const MB = Number(process.env.FILEHUSK_PERF_MB ?? 1024);
const MEMORY_LIMIT_MB = Number(process.env.FILEHUSK_PERF_MEMORY_MB ?? 1536);
const PASS = 'quartz lantern meadow obsidian ferry 2931';
const DIR = resolve('test-results/perf');

async function makeInput(path: string, mib: number) {
  // Incompressible, and different in every MiB (a counter in each block).
  const block = new Uint8Array(1 << 20);
  for (let i = 0; i < block.length; i++) block[i] = (i * 2654435761) >>> 24;
  const out = createWriteStream(path);
  for (let i = 0; i < mib; i++) {
    new DataView(block.buffer).setUint32(0, i);
    if (!out.write(block)) await new Promise((r) => out.once('drain', r));
  }
  await new Promise<void>((r, j) => out.end((e?: Error | null) => (e ? j(e) : r())));
}

/** Private memory (MB) of every process of Playwright's Chromium, summed. Windows, macOS and Linux. */
function browserMemoryMB(): number {
  try {
    if (process.platform === 'win32') {
      const out = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-Command', "(Get-Process | Where-Object { $_.Path -like '*ms-playwright*' } | Measure-Object PrivateMemorySize64 -Sum).Sum"],
        { encoding: 'utf8' },
      );
      return Number(out.trim() || 0) / 1e6;
    }
    const out = execFileSync('ps', ['-axo', 'rss=,command='], { encoding: 'utf8' });
    return out
      .split('\n')
      .filter((l) => l.includes('ms-playwright'))
      .reduce((s, l) => s + Number(l.trim().split(/\s+/)[0]) * 1024, 0) / 1e6;
  } catch {
    return 0;
  }
}

async function timed(page: Page, button: string): Promise<{ seconds: number; peakMB: number; title: string }> {
  const before = await page.locator('.record').count();
  let peak = 0;
  let sampling = true;
  const sampler = (async () => {
    while (sampling) {
      peak = Math.max(peak, browserMemoryMB());
      await new Promise((r) => setTimeout(r, 500));
    }
  })();
  const t0 = performance.now();
  await page.locator('.run').getByRole('button', { name: button, exact: true }).click();
  await page.locator('.record').nth(before).waitFor({ timeout: 0 });
  const seconds = (performance.now() - t0) / 1000;
  sampling = false;
  await sampler;
  const rec = page.locator('.record').first();
  const title = await rec.locator('.record-title').innerText();
  if (/Stopped|failed/i.test(title)) console.log(await rec.innerText());
  return { seconds, peakMB: peak, title };
}

rmSync(DIR, { recursive: true, force: true });
mkdirSync(DIR, { recursive: true });
const input = join(DIR, 'big.bin');
console.log(`Writing a ${MB} MiB test file…`);
await makeInput(input, MB);
const bytes = statSync(input).size;

await build({ logLevel: 'warn' });
const server = await preview({ preview: { port: 5192, strictPort: false }, logLevel: 'warn' });
const base = server.resolvedUrls!.local[0]!;
// A persistent profile, so the origin-private file system is on disk (a
// throwaway context keeps it in memory, with a small quota) — as for a user.
const browser = await chromium.launchPersistentContext(join(DIR, 'profile'));
const problems: string[] = [];
try {
  const page = browser.pages()[0] ?? (await browser.newPage());
  await page.addInitScript(() => {
    const w = window as unknown as Record<string, unknown>;
    delete w.showOpenFilePicker;
    const out = async () => (await navigator.storage.getDirectory()).getDirectoryHandle('perf-out', { create: true });
    w.showDirectoryPicker = async () => out();
    w.showSaveFilePicker = async (o?: { suggestedName?: string }) => (await out()).getFileHandle(o?.suggestedName ?? 'out.filehusk', { create: true });
  });
  await page.goto(base);
  await page.evaluate(async () => (await navigator.storage.getDirectory()).removeEntry('perf-out', { recursive: true }).catch(() => {}));
  await page.getByRole('heading', { name: 'Files to encrypt' }).waitFor();
  const idle = browserMemoryMB();

  const chooser = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: 'Add files' }).first().click();
  await (await chooser).setFiles(input);
  await page.locator('#pass').fill(PASS);
  await page.locator('#confirm').fill(PASS);
  const enc = await timed(page, 'Encrypt');

  // Feed the vault back in through a stand-in "drop" of the OPFS file (it is not on disk).
  await page.goto(base);
  await page.evaluate(async () => {
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle('perf-out');
    let handle: FileSystemFileHandle | undefined;
    for await (const h of (dir as unknown as { values(): AsyncIterable<FileSystemHandle> }).values())
      if (h.kind === 'file' && h.name.endsWith('.filehusk')) handle = h as FileSystemFileHandle;
    if (!handle) throw new Error('no .filehusk output');
    const file = await handle.getFile();
    const dt = new DataTransfer();
    dt.items.add(file);
    window.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
  });
  await page.getByRole('heading', { name: 'Unlock' }).waitFor();
  await page.locator('#pass').fill(PASS);
  const ver = await timed(page, 'Verify only');
  await page.locator('#pass').fill(PASS);
  const dec = await timed(page, 'Decrypt');
  const outSize = await page.evaluate(async () => {
    const root = await (await navigator.storage.getDirectory()).getDirectoryHandle('perf-out');
    const sizes: Record<string, number> = {};
    const walk = async (d: FileSystemDirectoryHandle, prefix: string) => {
      for await (const h of (d as unknown as { values(): AsyncIterable<FileSystemHandle> }).values()) {
        if (h.kind === 'file') sizes[prefix + h.name] = (await (h as FileSystemFileHandle).getFile()).size;
        else await walk(h as FileSystemDirectoryHandle, `${prefix}${h.name}/`);
      }
    };
    await walk(root, '');
    return sizes;
  });
  await page.evaluate(async () => (await navigator.storage.getDirectory()).removeEntry('perf-out', { recursive: true }));

  const rate = (s: number) => `${((bytes / 1e6) / s).toFixed(0)} MB/s`;
  console.log(`\nFile: ${MB} MiB (${(bytes / 1e9).toFixed(2)} GB). Browser idle: ${idle.toFixed(0)} MB.`);
  for (const [name, r] of [['Encrypt', enc], ['Verify only', ver], ['Decrypt', dec]] as const)
    console.log(`${name.padEnd(12)} ${r.seconds.toFixed(1).padStart(6)} s  ${rate(r.seconds).padStart(9)}  peak ${r.peakMB.toFixed(0)} MB  — ${r.title}`);

  const decrypted = Object.entries(outSize).find(([n]) => !n.endsWith('.filehusk'));
  if (!/encrypted/.test(enc.title)) problems.push(`encrypt: ${enc.title}`);
  if (!/1 file verified|intact/i.test(ver.title) && !/verified/i.test(ver.title)) problems.push(`verify: ${ver.title}`);
  if (decrypted?.[1] !== bytes) problems.push(`decrypt: output size ${decrypted?.[1]} ≠ ${bytes}`);
  for (const [name, r] of [['encrypt', enc], ['verify', ver], ['decrypt', dec]] as const)
    if (r.peakMB > MEMORY_LIMIT_MB) problems.push(`${name}: browser memory peaked at ${r.peakMB.toFixed(0)} MB (limit ${MEMORY_LIMIT_MB} MB)`);
} finally {
  await browser.close();
  await server.close();
  rmSync(DIR, { recursive: true, force: true });
}
if (problems.length) {
  console.log(`\n${problems.length} problem(s):\n${problems.join('\n')}`);
  process.exit(1);
}
console.log('\nPerformance check passed.');
