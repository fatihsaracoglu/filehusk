import react from '@vitejs/plugin-react';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { build, type Plugin } from 'vite';
import { CSP_META, headersFile, headersFor } from './tools/security-headers.ts';
import { defineConfig } from 'vitest/config';

/** Files in public/ that are copied to the build but must not be precached. */
const NOT_PRECACHED = new Set(['_headers', 'social-preview.png']);

function publicFiles(dir = 'public'): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else out.push(relative(dir, p).split('\\').join('/'));
    }
  };
  walk(dir);
  return out.filter((f) => !NOT_PRECACHED.has(f));
}

/**
 * Compile src/sw/sw.ts into one classic script at /sw.js. A classic (not
 * module) service worker is needed because Firefox and older Safari do not
 * support module service workers. Served on the fly in dev (no offline
 * cache there), emitted in builds with the list of files to precache.
 */
function serviceWorker(): Plugin {
  const bundle = async (minify: boolean, precache: readonly string[] = [], version = 'dev'): Promise<string> => {
    const out = await build({
      configFile: false,
      logLevel: 'warn',
      define: precache.length ? { __PRECACHE__: JSON.stringify(precache), __CACHE_VERSION__: JSON.stringify(version) } : {},
      build: {
        write: false,
        minify,
        target: 'es2022',
        lib: { entry: 'src/sw/sw.ts', formats: ['iife'], name: 'filehuskServiceWorker', fileName: () => 'sw.js' },
      },
    });
    const result = Array.isArray(out) ? out[0] : out;
    if (!result || !('output' in result)) throw new Error('service worker build produced no output');
    const chunk = result.output.find((o) => o.type === 'chunk');
    if (!chunk || chunk.type !== 'chunk') throw new Error('service worker chunk missing');
    return chunk.code;
  };
  return {
    name: 'filehusk-service-worker',
    // Runs after Vite has added index.html to the bundle.
    enforce: 'post',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        if (req.url?.split('?')[0] !== '/sw.js') return next();
        bundle(false).then(
          (code) => {
            res.setHeader('Content-Type', 'text/javascript; charset=utf-8');
            res.setHeader('Cache-Control', 'no-store');
            res.end(code);
          },
          (err: unknown) => next(err),
        );
      });
    },
    async generateBundle(_options, output) {
      const files = [...Object.keys(output).filter((f) => f !== 'sw.js' && !NOT_PRECACHED.has(f)), ...publicFiles()].sort();
      const hash = createHash('sha256');
      for (const f of files) {
        hash.update(f);
        const item = output[f];
        if (item?.type === 'asset') hash.update(typeof item.source === 'string' ? item.source : Buffer.from(item.source));
        else if (!item) hash.update(readFileSync(join('public', f)));
      }
      const version = hash.digest('hex').slice(0, 16);
      this.emitFile({ type: 'asset', fileName: 'sw.js', source: await bundle(true, files, version) });
    },
  };
}

/**
 * Security headers (tools/security-headers.ts):
 *  - the CSP as a <meta> tag in production builds, for hosts that can't set
 *    headers (the dev server needs inline scripts for hot reload, so not there);
 *  - a `_headers` file for Netlify / Cloudflare Pages;
 *  - the same headers on `vite preview`, which the E2E tests run against.
 */
function securityHeaders(): Plugin {
  return {
    name: 'filehusk-security-headers',
    transformIndexHtml: {
      order: 'post',
      handler(html, ctx) {
        if (ctx.server) return html;
        return html.replace('<meta charset="utf-8" />', `<meta charset="utf-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP_META}" />`);
      },
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: '_headers', source: headersFile() });
    },
    configurePreviewServer(server) {
      server.middlewares.use((req, res, next) => {
        for (const [k, v] of Object.entries(headersFor(req.url ?? '/'))) res.setHeader(k, v);
        next();
      });
    },
  };
}

/**
 * Tags that need the site's full address: the canonical link and the link
 * preview image. Only added when FILEHUSK_SITE_URL is set, as the publish
 * workflow does, so that other copies never point to someone else's site.
 */
function siteAddress(): Plugin {
  const site = process.env['FILEHUSK_SITE_URL'];
  if (site && !/^https:\/\/[^\s"<>]+\/$/.test(site)) throw new Error('FILEHUSK_SITE_URL must start with https:// and end with /');
  return {
    name: 'filehusk-site-address',
    apply: 'build',
    transformIndexHtml: (html) =>
      site
        ? html.replace(
            '</title>',
            `</title>
    <link rel="canonical" href="${site}" />
    <meta property="og:url" content="${site}" />
    <meta property="og:image" content="${site}social-preview.png" />
    <meta property="og:image:width" content="1280" />
    <meta property="og:image:height" content="640" />
    <meta property="og:image:alt" content="The Filehusk logo: a file whose folded corner is a leaf" />
    <meta name="twitter:card" content="summary_large_image" />`,
          )
        : html,
    generateBundle() {
      if (site) this.emitFile({ type: 'asset', fileName: 'social-preview.png', source: readFileSync('docs/brand/social-preview.png') });
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), siteAddress(), serviceWorker(), securityHeaders()],
  worker: { format: 'es' },
  // The largest chunk is the zxcvbn English dictionary, loaded only once someone types a passphrase.
  // No module-preload polyfill: it uses fetch(), and the page itself never needs the network.
  build: { target: 'es2022', sourcemap: false, chunkSizeWarningLimit: 1300, modulePreload: { polyfill: false } },
  server: { port: 5173, strictPort: true },
  test: {
    include: ['tests/**/*.test.ts'],
    environment: 'node',
    testTimeout: 60_000,
    pool: 'threads',
  },
});
