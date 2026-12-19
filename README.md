<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.png">
    <img src="docs/brand/logo-light.png" width="281" alt="Filehusk">
  </picture>
</p>

<p align="center">
  <strong>Encrypt files and folders in your browser. Nothing is uploaded.</strong>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/encrypt-dark.png">
  <img src="docs/screenshots/encrypt-light.png" alt="Filehusk with a folder of seven files added and ready to encrypt">
</picture>

Add files, choose a key, save. Filehusk encrypts on your own device, sends
nothing to a server, and keeps working offline after the first visit.

> [!IMPORTANT]
> Filehusk has not had an independent security audit, and a lost key can't be
> recovered. Read the [threat model](#threat-model) before you rely on it.

## Features

- **Files and whole folders**, as one `.filehusk` archive that hides names and
  structure, or one `.filehusk` file each.
- **Authenticated encryption only:** AES-256-GCM or XChaCha20-Poly1305. Damaged
  or altered data is rejected, not saved.
- **Your choice of key:** a passphrase (Argon2id, scrypt or PBKDF2), a key file,
  both, or a random key. A generator and a strength meter help with passphrases.
- **Large files:** data is streamed, so memory use doesn't grow with file size.
  10 GiB encrypts in about 43 seconds in Chromium.
- **No network:** a strict Content Security Policy stops the page from sending
  data anywhere.
- **No lock-in:** [FORMAT.md](FORMAT.md) specifies every byte, and a
  [small Node script](tools/decrypt.ts) decrypts files without the app.

## Run it

You need [Node.js](https://nodejs.org/) 24 or later.

```sh
npm ci
npm run build
npx vite preview
```

To decrypt without the app:

```sh
FILEHUSK_PASSPHRASE='…' node tools/decrypt.ts secret.filehusk secret.out
```

## Threat model

Filehusk keeps files confidential and tamper-evident at rest and in transit.

**It protects against:**

- **A lost or stolen device or USB stick, and untrusted storage or email.**
  Without the key, nobody can read the contents or change them unnoticed.
- **The page leaking your data.** Even a bug in Filehusk or a dependency can't
  send data anywhere. There are no analytics, CDNs or remote scripts.

**It does not protect against:**

- **A weak passphrase or a lost key.** Use the generator, and keep the key safe.
- **Malware, a malicious browser extension or a compromised browser** on the
  device where you encrypt or decrypt.
- **A malicious copy of the app.** Whoever serves the page controls its code, so
  host it yourself or use a copy you trust.
- **What the format shows:** the approximate size, the time of writing and the
  algorithms used. With one file per input, also the number of files, their
  sizes and, unless hidden, their names.

[SECURITY.md](SECURITY.md) has the details.

## Browser support

| Browser | How results are saved | Tested |
|---|---|---|
| Chrome, Edge (desktop) | Straight to a folder you choose, at any size | Yes, in Chromium |
| Firefox | Streamed to Downloads | Yes |
| Safari 17 or later | Streamed to Downloads, or built in memory | Only in WebKit, Safari's engine |
| Firefox private window | Built in memory; warns above 1 GB | No |
| Chrome on Android | Streamed to Downloads | No |

In Downloads, separate files lose their folders, and an archive decrypts to a
single `.tar`. Every browser needs HTTPS (or `localhost`), Web Crypto and
module workers.

## Self-hosting

Filehusk is a static site. Serve `dist/` over HTTPS, from any path.

- **Headers:** the build includes its Content Security Policy in the page, but
  some protections only work as HTTP headers. `dist/_headers` lists them all;
  Netlify and Cloudflare Pages read it as it is, and other servers need the
  same values. `sw.js` has its own policy there: with the page's policy, offline
  use breaks.
- **GitHub Pages:** set the source to "GitHub Actions" under Settings → Pages.
  Every push to `main` is published once all tests pass. Pages can't send the
  headers, and all sites of one account share an origin, so publish only sites
  you trust from that account.
- **Updates:** a new version takes over once every Filehusk tab is closed, so it
  never interrupts a job.

## Development

| Command | What it does |
|---|---|
| `npm run dev` | Development server |
| `npm test` | Unit tests, published crypto test vectors, and the separate decryptor |
| `npm run e2e` | The production build in Chromium, Firefox and WebKit. First run `npx playwright install`. |
| `npm run ui-check` | Layout and accessibility checks, and the README screenshots |
| `npm run perf` | Speed and memory with a 1 GiB file |
| `npm run icons` | Renders the icons and logos from `public/icons/icon.svg` |

Windows Smart App Control blocks Playwright's Firefox and WebKit; run those two
in WSL or Linux.

Ground rules: the file format is frozen, so every file in `tests/vectors/` must
keep decrypting. No network access, no unauthenticated or home-made
cryptography, and no secrets or file names in storage, URLs or logs.

## Licence and credits

[MIT](LICENSE). The dependencies are listed in
[SECURITY.md](SECURITY.md#dependencies). Filehusk also bundles, unchanged:

- the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier
  Foundation ([CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/));
- the [Inter](https://github.com/rsms/inter) 4.1 typeface by the Inter Project
  Authors ([SIL Open Font License 1.1](public/licenses/Inter-OFL.txt)).
