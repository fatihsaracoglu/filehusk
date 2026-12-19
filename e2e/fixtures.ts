import { test as base, expect, type Download, type Page } from '@playwright/test';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export { expect };

/** A strong passphrase (zxcvbn rates it 4), so no "easy to guess" dialog. */
export const PASS = 'quartz lantern meadow obsidian ferry 2931';

export const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

export interface InputFile {
  name: string;
  path: string;
  bytes: Buffer;
}

/** Write some test files: an empty file, a small text file, and a few MB of random bytes (several chunks). */
export function makeInputs(dir: string, big = 3 * 1024 * 1024 + 12_345): InputFile[] {
  mkdirSync(dir, { recursive: true });
  const files: [string, Buffer][] = [
    ['empty.txt', Buffer.alloc(0)],
    ['notes – ünïcode.txt', Buffer.from('Meeting notes\nnothing secret here\n'.repeat(50))],
    ['random.bin', randomBytes(big)],
  ];
  return files.map(([name, bytes]) => {
    const path = join(dir, name);
    writeFileSync(path, bytes);
    return { name, path, bytes };
  });
}

/**
 * Chromium "filesystem" project: stand in the native pickers with the
 * origin-private file system. The test-only script below is injected by
 * Playwright; nothing like it ships in the build.
 *  - showOpenFilePicker is removed, so "Add files" uses <input type=file>
 *    (which Playwright can fill).
 *  - showDirectoryPicker (readwrite) and showSaveFilePicker write into OPFS `e2e-out/`.
 * Chromium "download" project: all three are removed.
 */
async function installPickers(page: Page, tier: string) {
  if (tier === 'filesystem') {
    await page.addInitScript(() => {
      const w = window as unknown as Record<string, unknown>;
      // Chromium defines these on the window object itself.
      delete w.showOpenFilePicker;
      delete (Window.prototype as unknown as Record<string, unknown>).showOpenFilePicker;
      const out = async () => (await navigator.storage.getDirectory()).getDirectoryHandle('e2e-out', { create: true });
      w.showDirectoryPicker = async (o?: { mode?: string }) => {
        if (o?.mode !== 'readwrite') throw new DOMException('not used in e2e', 'AbortError');
        return out();
      };
      w.showSaveFilePicker = async (o?: { suggestedName?: string }) => (await out()).getFileHandle(o?.suggestedName ?? 'out.filehusk', { create: true });
    });
  } else if (tier === 'download') {
    await page.addInitScript(() => {
      for (const o of [window, Window.prototype] as unknown as Record<string, unknown>[]) {
        delete o.showOpenFilePicker;
        delete o.showDirectoryPicker;
        delete o.showSaveFilePicker;
      }
    });
  }
}

/** Record CSP violations and every request that leaves the app's origin. */
async function watchNetwork(page: Page, origin: string) {
  const offOrigin: string[] = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (u.protocol === 'blob:' || u.protocol === 'data:') return;
    if (u.origin !== origin) offOrigin.push(r.url());
  });
  await page.addInitScript(() => {
    const w = window as unknown as { __csp: string[] };
    w.__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => w.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  return {
    offOrigin,
    violations: () => page.evaluate(() => (window as unknown as { __csp: string[] }).__csp),
  };
}

export type Tier = 'filesystem' | 'download';

export const test = base.extend<{
  tier: Tier;
  app: Page;
  net: { offOrigin: string[]; violations: () => Promise<string[]> };
  work: string;
}>({
  tier: async ({}, use, info) => use((info.project.metadata as { tier: Tier }).tier),
  work: async ({}, use, info) => {
    const dir = info.outputPath('work');
    mkdirSync(dir, { recursive: true });
    await use(dir);
  },
  net: async ({ page, baseURL }, use) => use(await watchNetwork(page, new URL(baseURL!).origin)),
  app: async ({ page, tier, net }, use) => {
    void net; // installed before the page loads
    await installPickers(page, tier);
    await page.goto('./');
    await page.getByRole('heading', { name: 'Files to encrypt' }).waitFor();
    // Wait for the service worker, so the stream-download tier is available where the engine has it.
    await page.evaluate(async () => {
      const sw = navigator.serviceWorker;
      if (!sw) return;
      await Promise.race([sw.ready.then(() => !sw.controller && new Promise((r) => sw.addEventListener('controllerchange', r, { once: true }))), new Promise((r) => setTimeout(r, 5000))]);
    });
    await use(page);
  },
});

/** Add files through "Add files" and the browser's file chooser. */
export async function addFiles(page: Page, paths: string[]) {
  const chooser = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: 'Add files' }).first().click();
  await (await chooser).setFiles(paths);
}

/** Add .filehusk files and wait for the switch to Decrypt (which clears the key fields). */
export async function addVaults(page: Page, paths: string[]) {
  await addFiles(page, paths);
  await page.getByRole('heading', { name: 'Unlock' }).waitFor();
  await expect(page.getByText('Reading header…')).toHaveCount(0);
}

/** Click the main action and collect downloads until the job's result appears. */
export async function runCollecting(page: Page, button: 'Encrypt' | 'Decrypt' | 'Verify only', expectDownloads: number): Promise<Download[]> {
  const downloads: Download[] = [];
  const onDownload = (d: Download) => downloads.push(d);
  page.on('download', onDownload);
  const before = await page.locator('.record').count();
  await page.locator('.run').getByRole('button', { name: button, exact: true }).click();
  await expect(page.locator('.record')).toHaveCount(before + 1, { timeout: 90_000 });
  if (expectDownloads > 0) await expect.poll(() => downloads.length, { timeout: 30_000 }).toBe(expectDownloads);
  else await page.waitForTimeout(500);
  page.off('download', onDownload);
  return downloads;
}

export async function saveDownload(d: Download, dir: string): Promise<{ name: string; path: string; bytes: Buffer }> {
  mkdirSync(dir, { recursive: true });
  const name = d.suggestedFilename();
  const path = join(dir, name);
  await d.saveAs(path);
  return { name, path, bytes: readFileSync(path) };
}

/** Read every file under OPFS `e2e-out/` as { relative path: base64 }. */
export async function readOpfsOut(page: Page): Promise<Record<string, Buffer>> {
  const raw = await page.evaluate(async () => {
    const out: Record<string, string> = {};
    const root = await (await navigator.storage.getDirectory()).getDirectoryHandle('e2e-out', { create: true });
    const walk = async (d: FileSystemDirectoryHandle, prefix: string) => {
      for await (const h of (d as unknown as { values(): AsyncIterable<FileSystemHandle> }).values()) {
        const p = prefix + h.name;
        if (h.kind === 'directory') await walk(h as FileSystemDirectoryHandle, `${p}/`);
        else {
          const buf = new Uint8Array(await (await (h as FileSystemFileHandle).getFile()).arrayBuffer());
          let s = '';
          for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...buf.subarray(i, i + 0x8000));
          out[p] = btoa(s);
        }
      }
    };
    await walk(root, '');
    return out;
  });
  return Object.fromEntries(Object.entries(raw).map(([k, v]) => [k, Buffer.from(v, 'base64')]));
}

export async function clearOpfsOut(page: Page) {
  await page.evaluate(async () => {
    const root = await navigator.storage.getDirectory();
    await root.removeEntry('e2e-out', { recursive: true }).catch(() => {});
  });
}
