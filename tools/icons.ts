/**
 * Render the app icons, the README logo and the GitHub social preview from
 * public/icons/icon.svg (run after changing the SVG): npm run icons.
 * Uses Playwright's Chromium and the bundled Inter font; no network.
 */
import { chromium } from '@playwright/test';
import { mkdirSync, readFileSync } from 'node:fs';

const svg = readFileSync('public/icons/icon.svg', 'utf8');
// Maskable: full-bleed background, with the mark scaled into the 80% safe zone.
const maskable = svg.replace('rx="112" ', '').replace('<g id="mark">', '<g id="mark" transform="translate(256 256) scale(.82) translate(-256 -256)">');
const inter = readFileSync('src/ui/assets/fonts/InterVariable.woff2').toString('base64');
const base = `<style>
  @font-face { font-family: Inter; font-weight: 100 900; src: url(data:font/woff2;base64,${inter}) }
  html, body { margin: 0; background: transparent; font-family: Inter }
  svg { display: block; width: 100%; height: 100% }
</style>`;

const logo = (color: string) => `<div style="display:flex;align-items:center;gap:22px;width:374px;height:112px;color:${color}">
  <div style="width:96px;height:96px;flex:none">${svg}</div>
  <span style="font-size:68px;font-weight:600;letter-spacing:-0.035em;line-height:1">Filehusk</span></div>`;

const social = `<div style="box-sizing:border-box;width:1280px;height:640px;padding:0 120px;background:#f5f5f7;color:#17171c;display:flex;align-items:center;gap:72px">
  <div style="width:260px;height:260px;flex:none">${svg}</div>
  <div><div style="font-size:116px;font-weight:600;letter-spacing:-0.04em;line-height:1">Filehusk</div>
  <div style="margin-top:28px;font-size:38px;line-height:1.35;color:#52525c">Encrypt files and folders in your browser. Nothing is uploaded.</div></div></div>`;

const square = (source: string, size: number) => `<div style="width:${size}px;height:${size}px">${source}</div>`;

mkdirSync('docs/brand', { recursive: true });
const browser = await chromium.launch();
for (const [file, html, width, height, scale] of [
  ['public/icons/icon-192.png', square(svg, 192), 192, 192, 1],
  ['public/icons/icon-512.png', square(svg, 512), 512, 512, 1],
  ['public/icons/apple-touch-icon.png', square(maskable, 180), 180, 180, 1],
  ['public/icons/icon-maskable-512.png', square(maskable, 512), 512, 512, 1],
  ['docs/brand/logo-light.png', logo('#17171c'), 374, 112, 2],
  ['docs/brand/logo-dark.png', logo('#f4f4f5'), 374, 112, 2],
  ['docs/brand/social-preview.png', social, 1280, 640, 1],
] as const) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: scale });
  await page.setContent(base + html);
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: file, omitBackground: true });
  await page.close();
  console.log(file);
}
await browser.close();
