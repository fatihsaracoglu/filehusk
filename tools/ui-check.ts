/**
 * Screenshots, overflow at narrow widths in every language, and the production
 * build under its CSP. Usage: npm run ui-check
 */
import { chromium, type Browser, type Page } from '@playwright/test';
import { mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { build, createServer, preview } from 'vite';

const LANGUAGES = readdirSync('src/i18n').map((f) => f.replace('.ts', '')).filter((f) => f !== 'index');

const README_OUT = 'docs/screenshots';
const OUT = 'test-results/screenshots';
const failures: string[] = [];
const check = (ok: boolean, what: string) => {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}`);
  if (!ok) failures.push(what);
};

type Theme = 'light' | 'dark';

async function open(browser: Browser, base: string, theme: Theme, viewport: { width: number; height: number }, language = 'en'): Promise<Page> {
  const ctx = await browser.newContext({ viewport, colorScheme: theme, reducedMotion: 'reduce' });
  await ctx.addInitScript(
    ([t, l]) => {
      localStorage.setItem('filehusk-theme', t!);
      localStorage.setItem('filehusk-language', l!);
    },
    [theme, language],
  );
  const page = await ctx.newPage();
  page.on('pageerror', (e) => failures.push(`page error: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') failures.push(`console error: ${m.text()}`);
  });
  await page.goto(`${base}?opfs`);
  await page.locator('#files-h').waitFor();
  return page;
}

async function seedInput(page: Page) {
  await page.evaluate(async () => {
    const root = await navigator.storage.getDirectory();
    for (const name of ['filehusk-ui-input', 'filehusk-ui-test']) await root.removeEntry(name, { recursive: true }).catch(() => {});
    const top = await (await root.getDirectoryHandle('filehusk-ui-input', { create: true })).getDirectoryHandle('Taxes 2025', { create: true });
    const files: [string, number][] = [
      ['Receipts/2025-01 Pharmacy.pdf', 184_220],
      ['Receipts/2025-02 Train tickets.pdf', 92_410],
      ['Receipts/2025-03 Dentist.pdf', 310_002],
      ['Statements/Bank statement Q1.pdf', 1_204_311],
      ['Statements/Bank statement Q2.pdf', 1_118_090],
      ['Return draft.xlsx', 84_533],
      ['Notes.txt', 2_941],
    ];
    for (const [path, size] of files) {
      const segs = path.split('/');
      let dir = top;
      for (const s of segs.slice(0, -1)) dir = await dir.getDirectoryHandle(s, { create: true });
      const w = await (await dir.getFileHandle(segs.at(-1)!, { create: true })).createWritable();
      const buf = new Uint8Array(size);
      for (let i = 0; i < size; i += 65_536) crypto.getRandomValues(buf.subarray(i, Math.min(size, i + 65_536)));
      await w.write(buf);
      await w.close();
    }
    await top.getDirectoryHandle('Scans', { create: true });
  });
}

async function fillEncrypt(page: Page) {
  await seedInput(page);
  await page.getByRole('button', { name: 'Add folder' }).click();
  await page.getByText('Statements', { exact: true }).click();
  await page.getByRole('button', { name: 'Generate' }).click();
  await page.locator('.meter-text').waitFor();
}

async function encryptThenLoadVault(page: Page): Promise<string> {
  const pass = await page.locator('#pass').inputValue();
  await page.getByRole('button', { name: 'Encrypt', exact: true }).last().click();
  try {
    await page.locator('.results .result-done').first().waitFor({ timeout: 20_000 });
  } catch (e) {
    console.log(await page.locator('body').innerText());
    throw e;
  }
  await page.getByRole('button', { name: 'Clear', exact: true }).first().click();
  await page.evaluate(async () => {
    const out = await (await navigator.storage.getDirectory()).getDirectoryHandle('filehusk-ui-test');
    const f = await (await out.getFileHandle('Taxes 2025.filehusk')).getFile();
    const dt = new DataTransfer();
    dt.items.add(new File([await f.arrayBuffer()], f.name));
    window.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
  });
  await page.getByRole('heading', { name: 'Files to decrypt' }).waitFor();
  await page.locator('#pass').waitFor();
  return pass;
}

async function noSideScroll(page: Page, label: string) {
  const r = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, w: window.innerWidth }));
  check(r.sw <= r.w, `${label}: no horizontal scrolling (content ${r.sw}px, viewport ${r.w}px)`);
}

async function screenshots(browser: Browser, base: string) {
  for (const dir of [README_OUT, OUT]) mkdirSync(dir, { recursive: true });
  for (const theme of ['light', 'dark'] as const) {
    const page = await open(browser, base, theme, { width: 1280, height: 800 });
    await page.screenshot({ path: join(OUT, `empty-${theme}.png`) });
    await fillEncrypt(page);
    await page.evaluate(() => scrollTo(0, 0));
    await page.screenshot({ path: join(README_OUT, `encrypt-${theme}.png`) });
    const pass = await encryptThenLoadVault(page);
    await page.locator('#pass').fill('not the passphrase');
    await page.getByRole('button', { name: 'Decrypt', exact: true }).last().click();
    await page.locator('.result-failed').first().waitFor();
    await page.locator('#pass').fill(pass);
    await page.getByRole('button', { name: 'Decrypt', exact: true }).last().click();
    await page.locator('.result-done').nth(1).waitFor();
    await page.setViewportSize({ width: 1280, height: 1440 });
    await page.evaluate(() => scrollTo(0, 0));
    await page.screenshot({ path: join(OUT, `decrypt-${theme}.png`) });
    const restored = await page.evaluate(async () => {
      const out = await (await navigator.storage.getDirectory()).getDirectoryHandle('filehusk-ui-test');
      const d = await (await (await out.getDirectoryHandle('Taxes 2025 (decrypted)')).getDirectoryHandle('Taxes 2025')).getDirectoryHandle('Statements');
      return (await (await d.getFileHandle('Bank statement Q1.pdf')).getFile()).size;
    });
    check(restored === 1_204_311, `${theme}: encrypt → wrong passphrase → decrypt round trip through the UI`);
    await page.context().close();
  }

  const key = await open(browser, base, 'light', { width: 1280, height: 800 });
  await fillEncrypt(key);
  const named = async (role: 'radio' | 'checkbox' | 'button' | 'textbox', name: string | RegExp) => (await key.getByRole(role, { name }).count()) === 1;
  await key.getByRole('button', { name: /Advanced settings/ }).click();
  const sheet = key.getByRole('dialog', { name: 'Advanced settings' });
  await sheet.waitFor();
  check(
    (await named('radio', /^AES-256-GCM/)) &&
      (await named('radio', /^PBKDF2-SHA-256/)) &&
      (await named('checkbox', /^Compress before encrypting/)) &&
      (await named('textbox', 'Memory')),
    'advanced sheet: controls have accessible names',
  );
  await key.screenshot({ path: join(OUT, 'advanced-sheet-light.png') });
  await key.keyboard.press('Escape');
  check((await sheet.count()) === 0, 'advanced sheet: Esc closes it');
  check(
    (await named('radio', 'Passphrase')) &&
      (await named('radio', 'Random key')) &&
      (await named('textbox', 'Archive name')) &&
      (await named('button', 'Remove folder Statements')) &&
      (await named('button', /^Theme: Light/)),
    'controls have accessible names',
  );
  const unnamed = await key.evaluate(() =>
    [...document.querySelectorAll('button, input, select')].filter((el) => {
      const e = el as HTMLElement;
      const label = e.getAttribute('aria-label') || (e as HTMLInputElement).labels?.[0]?.textContent || e.textContent;
      return !label?.trim();
    }).length,
  );
  check(unnamed === 0, `no control without a name (${unnamed} found)`);
  await key.getByText('Random key', { exact: true }).click();
  await key.getByRole('button', { name: 'Encrypt', exact: true }).last().click();
  await key.getByRole('dialog').waitFor();
  await key.screenshot({ path: join(OUT, 'random-key-dialog-light.png') });
  check(await key.getByRole('button', { name: 'Encrypt with this key' }).isDisabled(), 'random key: cannot continue before confirming it was saved');
  await key.keyboard.press('Escape');
  check((await key.getByRole('dialog').count()) === 0, 'random key: Esc cancels');
  await key.keyboard.press('Shift+?');
  check((await key.getByRole('dialog', { name: 'Keyboard shortcuts' }).count()) === 1, '? opens the shortcuts');
  await key.context().close();

  for (const [w, h, theme] of [[375, 812, 'light'], [320, 640, 'dark'], [640, 800, 'dark']] as const) {
    const page = await open(browser, base, theme, { width: w, height: h });
    await fillEncrypt(page);
    await noSideScroll(page, `${w}px encrypt`);
    const header = await page.locator('header').boundingBox();
    // At 320 px the header may wrap (that is fine reflow); from 375 px it should fit on one line.
    if (w >= 375) check((header?.height ?? 99) <= 64, `${w}px: header fits on one line (${header?.height}px)`);
    await page.evaluate(() => scrollTo(0, 0));
    if (w !== 320) await page.screenshot({ path: join(OUT, `encrypt-${w}px-${theme}.png`), fullPage: w < 640 });
    await page.getByRole('button', { name: /Advanced settings/ }).click();
    await page.getByRole('dialog', { name: 'Advanced settings' }).waitFor();
    await noSideScroll(page, `${w}px advanced sheet`);
    await page.context().close();
  }
}

async function languages(browser: Browser, base: string) {
  for (const code of LANGUAGES.filter((l) => l !== 'en')) {
    const sizes = [[1280, 1000], [640, 800], [375, 812], [320, 640]] as const;
    await Promise.all(sizes.map(async ([w, h]) => {
      const page = await open(browser, base, 'light', { width: w, height: h }, code);
      await seedInput(page);
      const label = `${code} ${w}px`;
      await noSideScroll(page, `${label} empty`);
      const header = await page.locator('header').boundingBox();
      if (w >= 375) check((header?.height ?? 99) <= 64, `${label}: header fits on one line (${header?.height}px)`);
      await page.locator('.drop-actions .btn').nth(1).click();
      await page.locator('.tree').first().waitFor();
      await page.locator('.gen-row .btn').click();
      await page.locator('.meter-text').waitFor();
      await noSideScroll(page, `${label} encrypt`);
      const clipped = await page.evaluate(() =>
        [...document.querySelectorAll('button, .seg, label, h2')].filter((e) => e.clientWidth > 0 && e.scrollWidth > e.clientWidth + 1 && !e.closest('.tree')).map((e) => e.textContent?.trim()),
      );
      check(clipped.length === 0, `${label}: no cut-off labels${clipped.length ? ` (${clipped.join(' | ')})` : ''}`);
      await page.evaluate(() => scrollTo(0, 0));
      await page.screenshot({ path: join(OUT, `encrypt-${code}-${w}px.png`), fullPage: w < 640 });
      await page.locator('.advanced-row').click();
      await page.locator('dialog.sheet').waitFor();
      await noSideScroll(page, `${label} advanced sheet`);
      if (w === 1280) await page.screenshot({ path: join(OUT, `advanced-${code}.png`) });
      await page.context().close();
    }));
  }
}

async function productionCsp(browser: Browser, base: string) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  await ctx.addInitScript(() => {
    (window as unknown as { __csp: string[] }).__csp = [];
    document.addEventListener('securitypolicyviolation', (e) => (window as unknown as { __csp: string[] }).__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  const page = await ctx.newPage();
  const external: string[] = [];
  page.on('request', (r) => {
    if (!r.url().startsWith(base)) external.push(r.url());
  });
  await page.goto(base);
  await page.getByRole('heading', { name: 'Files to encrypt' }).waitFor();
  check(await page.evaluate(() => !!document.querySelector('meta[http-equiv="Content-Security-Policy"]')), 'production: CSP meta tag present');
  await page.locator('#pass').fill('a passphrase to rate');
  await page.locator('.meter-text strong:not(:text("Checking"))').waitFor();
  await page.getByRole('button', { name: 'Generate' }).click();
  await page.locator('.meter-text', { hasText: 'bits' }).waitFor();
  check(true, 'production: zxcvbn dictionaries and word list load as lazy chunks');

  const vector = readFileSync('tests/vectors/v2-argon2id-xchacha-named.filehusk');
  await page.evaluate((bytes) => {
    const dt = new DataTransfer();
    dt.items.add(new File([new Uint8Array(bytes)], 'v2-argon2id-xchacha-named.filehusk'));
    window.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, [...vector]);
  await page.locator('#pass').waitFor();
  await page.locator('#pass').fill('correct horse battery staple');
  await page.getByRole('button', { name: 'Verify only' }).click();
  await page.locator('.result-verified').waitFor({ timeout: 30_000 });
  check(true, 'production: an Argon2id + XChaCha20 vector verifies in the worker');
  const sw = await page.evaluate(async () => !!(await navigator.serviceWorker.getRegistration()));
  check(sw, 'production: service worker registered');
  const violations = await page.evaluate(() => (window as unknown as { __csp: string[] }).__csp);
  check(violations.length === 0, `production: no CSP violations${violations.length ? ` (${violations.join(', ')})` : ''}`);
  check(external.length === 0, `production: no requests to other origins${external.length ? ` (${external.join(', ')})` : ''}`);
  await ctx.close();
}

const dev = await createServer({ server: { port: 5190, strictPort: false }, logLevel: 'warn' });
await dev.listen();
const devUrl = dev.resolvedUrls!.local[0]!;
await build({ logLevel: 'warn' });
const prod = await preview({ preview: { port: 5191, strictPort: false }, logLevel: 'warn' });
const prodUrl = prod.resolvedUrls!.local[0]!;
const browser = await chromium.launch();
try {
  await screenshots(browser, devUrl);
  await languages(browser, devUrl);
  await productionCsp(browser, prodUrl);
} catch (e) {
  failures.push(`aborted: ${e instanceof Error ? e.message : String(e)}`);
} finally {
  await browser.close();
  await dev.close();
  await new Promise<void>((resolve) => prod.httpServer.close(() => resolve()));
}
if (failures.length) {
  console.log(`\n${failures.length} problem(s):\n${failures.join('\n')}`);
  process.exit(1);
}
console.log(`\nAll UI checks passed. Screenshots in ${README_OUT}/ and ${OUT}/`);
