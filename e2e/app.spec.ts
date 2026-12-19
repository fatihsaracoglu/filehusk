import { readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { decryptFile } from '../tools/decrypt';
import { addFiles, addVaults, clearOpfsOut, expect, makeInputs, PASS, readOpfsOut, runCollecting, saveDownload, sha256, test } from './fixtures';
import { untar } from './tar';

const VECTOR = 'tests/vectors/v2-argon2id-xchacha-named.filehusk';
const VECTOR_PASS = 'correct horse battery staple';

test('loads with zero network: same-origin requests only, strict CSP, no violations', async ({ page, net, baseURL }) => {
  const res = await page.goto('./');
  const csp = res!.headers()['content-security-policy'] ?? '';
  for (const d of ["connect-src 'none'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "default-src 'self'"]) expect(csp).toContain(d);
  expect(await page.locator('meta[http-equiv="Content-Security-Policy"]').count()).toBe(1);
  await page.locator('#pass').fill('a passphrase to rate');
  await expect(page.locator('.meter-text')).not.toContainText('Checking');
  await page.getByRole('button', { name: 'Generate' }).click();
  await expect(page.locator('.meter-text')).toContainText('bits');
  expect(net.offOrigin).toEqual([]);
  expect(await net.violations()).toEqual([]);
});

test('archive: encrypt and decrypt round trip, and the reference decryptor agrees', async ({ app: page, tier, work, net }) => {
  const inputs = makeInputs(join(work, 'in'));
  await addFiles(page, inputs.map((f) => f.path));
  await page.locator('#pass').fill(PASS);
  await page.locator('#confirm').fill(PASS);

  let vaultPath: string;
  if (tier === 'filesystem') {
    await clearOpfsOut(page);
    await runCollecting(page, 'Encrypt', 0);
    const out = await readOpfsOut(page);
    const names = Object.keys(out);
    expect(names).toHaveLength(1);
    vaultPath = join(work, names[0]!);
    writeFileSync(vaultPath, out[names[0]!]!);
  } else {
    const [d] = await runCollecting(page, 'Encrypt', 1);
    vaultPath = (await saveDownload(d!, join(work, 'enc'))).path;
  }
  await expect(page.locator('.record').first()).toContainText('Done');
  expect(basename(vaultPath)).toMatch(/\.filehusk$/);
  const vault = readFileSync(vaultPath);
  expect(vault.subarray(0, 8)).toEqual(Buffer.from([0x89, 0x43, 0x46, 0x52, 0x0d, 0x0a, 0x1a, 0x0a]));
  expect(vault.includes(Buffer.from('nothing secret here'))).toBe(false);

  // An independent implementation (Node's OpenSSL, written from FORMAT.md) decrypts it.
  const refTar = join(work, 'reference.tar');
  const r = await decryptFile(vaultPath, refTar, { passphrase: PASS });
  expect(r.mode).toBe('ARCHIVE');
  const ref = untar(readFileSync(refTar));
  for (const f of inputs) expect(sha256([...ref].find(([p]) => p.endsWith(f.name))![1])).toBe(sha256(f.bytes));

  await page.goto('./');
  await addVaults(page, [vaultPath]);
  await page.locator('#pass').fill(PASS);
  let restored: Map<string, Uint8Array>;
  if (tier === 'filesystem') {
    await clearOpfsOut(page);
    await runCollecting(page, 'Decrypt', 0);
    restored = new Map(Object.entries(await readOpfsOut(page)).map(([p, b]) => [p, new Uint8Array(b)]));
  } else {
    const [d] = await runCollecting(page, 'Decrypt', 1);
    const saved = await saveDownload(d!, join(work, 'dec'));
    expect(saved.name).toMatch(/\.tar$/);
    restored = untar(saved.bytes);
  }
  await expect(page.locator('.record').first()).toContainText('Done');
  for (const f of inputs) {
    const hit = [...restored].find(([p]) => p.endsWith(f.name));
    expect(hit, `${f.name} restored`).toBeTruthy();
    expect(sha256(hit![1])).toBe(sha256(f.bytes));
  }
  expect(net.offOrigin).toEqual([]);
  expect(await net.violations()).toEqual([]);
});

test('one per file with hidden names: names come back on decrypt', async ({ app: page, tier, work }) => {
  const inputs = makeInputs(join(work, 'in'), 200_000);
  await addFiles(page, inputs.map((f) => f.path));
  await page.getByText('One per file', { exact: true }).click();
  await expect(page.getByRole('checkbox', { name: /Hide file names/ })).toBeChecked();
  await page.locator('#pass').fill(PASS);
  await page.locator('#confirm').fill(PASS);

  let vaults: string[];
  if (tier === 'filesystem') {
    await clearOpfsOut(page);
    await runCollecting(page, 'Encrypt', 0);
    const out = await readOpfsOut(page);
    vaults = Object.entries(out).map(([p, b], i) => {
      const path = join(work, `v${i}-${basename(p)}`);
      writeFileSync(path, b);
      return path;
    });
  } else {
    const ds = await runCollecting(page, 'Encrypt', inputs.length);
    vaults = [];
    for (const [i, d] of ds.entries()) vaults.push((await saveDownload(d, join(work, `enc${i}`))).path);
  }
  expect(vaults).toHaveLength(inputs.length);
  for (const v of vaults) for (const f of inputs) expect(basename(v)).not.toContain(f.name.replace(/\..*$/, ''));

  await page.goto('./');
  await addVaults(page, vaults);
  await page.locator('#pass').fill(PASS);
  let restored: Record<string, Buffer>;
  if (tier === 'filesystem') {
    await clearOpfsOut(page);
    await runCollecting(page, 'Decrypt', 0);
    restored = Object.fromEntries(Object.entries(await readOpfsOut(page)).map(([p, b]) => [basename(p), b]));
  } else {
    const ds = await runCollecting(page, 'Decrypt', inputs.length);
    restored = {};
    for (const [i, d] of ds.entries()) {
      const s = await saveDownload(d, join(work, `dec${i}`));
      restored[s.name] = s.bytes;
    }
  }
  for (const f of inputs) expect(sha256(restored[f.name] ?? Buffer.from('missing'))).toBe(sha256(f.bytes));
});

test('fails closed: wrong passphrase, a damaged first chunk and a damaged last chunk', async ({ app: page, tier, work }) => {
  const original = readFileSync(VECTOR);
  const damage = (at: number, name: string) => {
    const b = Buffer.from(original);
    b[at]! ^= 0x01;
    const path = join(work, name);
    writeFileSync(path, b);
    return path;
  };
  const early = damage(4096, 'damaged-first-chunk.filehusk');
  const late = damage(original.length - 40, 'damaged-last-chunk.filehusk');

  for (const [path, pass, why, label] of [
    [VECTOR, 'not the passphrase', /Wrong passphrase or key file/, 'wrong passphrase'],
    [early, VECTOR_PASS, /chunk 1\b|modified|damaged/i, 'first chunk'],
    [late, VECTOR_PASS, /chunk 3\b|modified|damaged/i, 'last chunk'],
  ] as const) {
    await page.goto('./');
    await addVaults(page, [path]);
    await page.locator('#pass').fill(pass);
    if (tier === 'filesystem') await clearOpfsOut(page);
    const ds = await runCollecting(page, 'Decrypt', 0);
    const rec = page.locator('.record').first();
    await expect(rec.locator('.result-failed'), label).toHaveCount(1);
    await expect(rec, label).toContainText(why);
    if (tier === 'filesystem') expect(Object.keys(await readOpfsOut(page)), label).toEqual([]);
    else if (label === 'last chunk') {
      // Streamed: the first two (authenticated) chunks were already on their
      // way, so the browser received a download, and it must end as failed.
      for (const d of ds) expect(await d.failure(), `${label}: download must fail`).not.toBeNull();
    } else expect(ds, `${label}: nothing is offered for download`).toHaveLength(0);
  }
});

test('works offline after the first visit', async ({ app: page, context, work }) => {
  const controlled = await page.evaluate(() => !!navigator.serviceWorker?.controller);
  test.skip(!controlled, 'no service worker in this engine/context');
  // Let the install finish caching before going offline.
  await page.evaluate(() => navigator.serviceWorker.ready);
  await context.setOffline(true);
  try {
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Files to encrypt' })).toBeVisible();
    const local = join(work, basename(VECTOR));
    writeFileSync(local, readFileSync(VECTOR));
    await addVaults(page, [local]);
    await page.locator('#pass').fill(VECTOR_PASS);
    await runCollecting(page, 'Verify only', 0);
    await expect(page.locator('.record').first().locator('.result-verified')).toHaveCount(1);
  } finally {
    await context.setOffline(false);
  }
});

test('refuses to run outside a secure context, with a clear reason', async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(window, 'isSecureContext', { value: false }));
  await page.goto('./');
  await expect(page.getByRole('heading', { name: 'Filehusk can’t run here' })).toBeVisible();
  await expect(page.getByText(/HTTPS/)).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Files to encrypt' })).toHaveCount(0);
});

test('Encrypt and Decrypt each keep their own files', async ({ app: page, work }) => {
  const rows = page.locator('.row.file');
  const mode = (name: string) => page.getByRole('group', { name: 'Mode' }).getByRole('button', { name, exact: true });
  const notes = join(work, 'notes.txt');
  writeFileSync(notes, 'notes');

  await addFiles(page, [notes]);
  await expect(rows).toHaveText([/notes\.txt/]);
  await mode('Decrypt').click();
  await expect(rows).toHaveCount(0);
  await addFiles(page, [VECTOR]);
  await expect(rows).toHaveText([/\.filehusk/]);
  await mode('Encrypt').click();
  await expect(rows).toHaveText([/notes\.txt/]);

  // Added in the wrong section: the app switches, and the file goes along.
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await mode('Decrypt').click();
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await addFiles(page, [notes]);
  await expect(mode('Encrypt')).toHaveAttribute('aria-pressed', 'true');
  await expect(rows).toHaveText([/notes\.txt/]);
  await mode('Decrypt').click();
  await expect(rows).toHaveCount(0);
  await mode('Encrypt').click();
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await addFiles(page, [VECTOR]);
  await expect(mode('Decrypt')).toHaveAttribute('aria-pressed', 'true');
  await expect(rows).toHaveText([/\.filehusk/]);
  await page.getByRole('button', { name: /instead/ }).click();
  await expect(mode('Encrypt')).toHaveAttribute('aria-pressed', 'true');
  await expect(rows).toHaveText([/\.filehusk/]);
  await mode('Decrypt').click();
  await expect(rows).toHaveCount(0);
});

test('Encrypt and Decrypt each keep their own passphrase, and forget it after 5 idle minutes', async ({ app: page }) => {
  const mode = (name: string) => page.getByRole('group', { name: 'Mode' }).getByRole('button', { name, exact: true });
  const pass = page.locator('#pass');
  const cleared = page.getByText(/were cleared after 5 minutes/);
  await page.clock.install();

  await pass.fill('for encrypting');
  await mode('Decrypt').click();
  await addFiles(page, [VECTOR]);
  await expect(pass).toHaveValue('');
  await pass.fill(VECTOR_PASS);
  await mode('Encrypt').click();
  await expect(pass).toHaveValue('for encrypting');

  // A job clears the section it ran in, not the other one.
  await mode('Decrypt').click();
  await runCollecting(page, 'Verify only', 0);
  await expect(page.locator('.record').first().locator('.result-verified')).toHaveCount(1);
  await expect(pass).toHaveValue('');
  await mode('Encrypt').click();
  await expect(pass).toHaveValue('for encrypting');

  // The idle limit clears both, whichever one is on screen.
  await mode('Decrypt').click();
  await pass.fill('for decrypting');
  await page.clock.fastForward('05:01');
  await expect(pass).toHaveValue('');
  await expect(cleared).toBeVisible();
  await mode('Encrypt').click();
  await expect(pass).toHaveValue('');
  await expect(cleared).toBeVisible();
});

test('keyboard: ? opens the shortcuts, Esc closes them', async ({ app: page }) => {
  await page.keyboard.press('Shift+?');
  await expect(page.getByRole('dialog', { name: 'Keyboard shortcuts' })).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('motion: the sheet slides out and returns focus; reduced motion turns every animation off', async ({ app: page }) => {
  const opener = page.getByRole('button', { name: /^Advanced settings/ });
  const sheet = page.getByRole('dialog', { name: 'Advanced settings' });
  for (const close of ['Escape', 'Done'] as const) {
    await opener.focus();
    await page.keyboard.press('Enter');
    await expect(sheet).toBeVisible();
    if (close === 'Escape') await page.keyboard.press('Escape');
    else await sheet.getByRole('button', { name: 'Done' }).click();
    await expect(sheet).toHaveCount(0);
    await expect(opener).toBeFocused();
  }

  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.reload();
  await page.getByRole('heading', { name: 'Files to encrypt' }).waitFor();
  const named = await page.evaluate(() => [...document.querySelectorAll('*')].map((e) => getComputedStyle(e).animationName).filter((n) => n !== 'none'));
  expect(named).toEqual([]);
  await opener.click();
  await page.keyboard.press('Escape');
  expect(await sheet.count()).toBe(0);
});

test('refuses to run inside another page, even on a host that sends no headers', async ({ page }) => {
  await page.route('**/outer.html', (r) => r.fulfill({ contentType: 'text/html', body: '<iframe src="./" width="900" height="700"></iframe>' }));
  await page.route(/\/$/, async (r) => r.fulfill({ contentType: 'text/html', body: await (await r.fetch()).text() }));
  await page.goto('./outer.html');
  const inner = page.frameLocator('iframe');
  await expect(inner.getByRole('heading', { name: 'Filehusk can’t run here' })).toBeVisible();
  await expect(inner.getByText(/in its own tab/)).toBeVisible();
  await expect(inner.getByRole('heading', { name: 'Files to encrypt' })).toHaveCount(0);
});

test('without JavaScript, the page still says what it is', async ({ browser, baseURL }) => {
  const ctx = await browser.newContext({ javaScriptEnabled: false, reducedMotion: 'reduce' });
  const page = await ctx.newPage();
  await page.goto(baseURL!);
  await expect(page).toHaveTitle('Filehusk – Encrypt files and folders in your browser');
  await expect(page.getByRole('heading', { name: 'Encrypt files and folders in your browser' })).toBeVisible();
  // Playwright's text search skips <noscript>, so look the element up directly.
  const notice = page.locator('noscript p');
  await expect(notice).toBeVisible();
  await expect(notice).toContainText('Filehusk needs JavaScript');
  // Only the published site names an address; a plain build must not.
  await expect(page.locator('link[rel="canonical"], meta[property="og:image"]')).toHaveCount(0);
  await ctx.close();
});

test('the description is gone once the app has started', async ({ app: page }) => {
  await expect(page.locator('.about')).toHaveCount(0);
  await expect(page.locator('main')).toHaveCount(1);
});

test('language: switches in place, is remembered, and follows the browser by default', async ({ app: page, browser, baseURL, work }) => {
  await addFiles(page, makeInputs(join(work, 'in'), 1000).map((f) => f.path));
  await page.locator('#pass').fill(PASS);
  await page.getByRole('combobox', { name: 'Language' }).selectOption('tr');
  await expect(page.getByRole('heading', { name: 'Şifrelenecek dosyalar' })).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('lang', 'tr');
  await expect(page).toHaveTitle(/şifreleyin/);
  await expect(page.locator('.row.file')).toHaveCount(3);
  await expect(page.locator('#pass')).toHaveValue(PASS);

  await page.reload();
  await expect(page.getByRole('heading', { name: 'Şifrelenecek dosyalar' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Dil' }).selectOption('en');
  await expect(page.getByRole('heading', { name: 'Files to encrypt' })).toBeVisible();

  const ctx = await browser.newContext({ locale: 'tr-TR' });
  const turkish = await ctx.newPage();
  await turkish.goto(baseURL!);
  await expect(turkish.getByRole('heading', { name: 'Şifrelenecek dosyalar' })).toBeVisible();
  await ctx.close();
});

test('language: a failed job and its history are translated, also after the fact', async ({ app: page, tier }) => {
  await addVaults(page, [VECTOR]);
  await page.locator('#pass').fill('not the passphrase');
  if (tier === 'filesystem') await clearOpfsOut(page);
  await runCollecting(page, 'Decrypt', 0);
  const record = page.locator('.record').first();
  await expect(record).toContainText('Wrong passphrase or key file');
  await page.getByRole('combobox', { name: 'Language' }).selectOption('tr');
  await expect(record).toContainText('Parola veya anahtar dosyası yanlış');
  await expect(record).toContainText('Başarısız');
  await expect(record).not.toContainText(/passphrase|failed/i);
});
