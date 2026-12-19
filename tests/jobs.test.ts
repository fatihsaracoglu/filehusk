import { describe, expect, it } from 'vitest';
import { concat, equalBytes } from '../src/core/bytes';
import { Cipher, Compression, KDF_DEFAULTS, Kdf, Mode } from '../src/core/constants';
import type { VaultError } from '../src/core/errors';
import {
  type EncryptJobOptions,
  type InputFile,
  type JobEvent,
  runDecrypt,
  runEncrypt,
  SHARD_THRESHOLD,
} from '../src/core/jobs';
import { passphraseBytes } from '../src/core/keys';
import { collect, encryptBytes, FAST_KDF, pattern, pieces } from './helpers';

const input = (path: string, data: Uint8Array, lastModified = 1_700_000_000_000): InputFile => ({
  path,
  size: data.length,
  lastModified,
  open: () => pieces(data),
});

interface Sink {
  files: Map<string, Uint8Array>;
  dirs: Set<string>;
  mtimes: Map<string, number>;
  failed: Map<number, VaultError>;
  phases: string[];
  headers: number;
  notices: JobEvent[];
}

/** A sink that follows the fail-closed rule: discard everything from a failed unit. */
async function drain(events: AsyncIterable<JobEvent>): Promise<Sink> {
  const s: Sink = {
    files: new Map(),
    dirs: new Set(),
    mtimes: new Map(),
    failed: new Map(),
    phases: [],
    headers: 0,
    notices: [],
  };
  const byUnit = new Map<number, string[]>();
  let cur: { path: string; parts: Uint8Array[] } | null = null;
  for await (const e of events) {
    switch (e.t) {
      case 'phase':
        s.phases.push(e.phase);
        break;
      case 'header':
        s.headers++;
        break;
      case 'notice':
        s.notices.push(e);
        break;
      case 'dir':
        s.dirs.add(e.path);
        break;
      case 'file-start':
        cur = { path: e.path, parts: [] };
        if (e.mtime !== undefined) s.mtimes.set(e.path, e.mtime);
        break;
      case 'data':
        cur!.parts.push(e.bytes);
        break;
      case 'file-end':
        s.files.set(cur!.path, concat(...cur!.parts));
        byUnit.set(e.unit, [...(byUnit.get(e.unit) ?? []), cur!.path]);
        cur = null;
        break;
      case 'unit-failed':
        for (const p of byUnit.get(e.unit) ?? []) s.files.delete(p);
        if (cur) cur = null;
        s.failed.set(e.unit, e.error);
        break;
      default:
        break;
    }
  }
  return s;
}

const tree = () => [
  input('docs/a.txt', new TextEncoder().encode('alpha')),
  input('docs/sub/b.bin', pattern(200_000, 2)),
  input('docs/ü/日本.txt', pattern(10, 3)),
  input('docs/zero', new Uint8Array(0)),
];

const opts = (o: Partial<EncryptJobOptions> = {}): EncryptJobOptions => ({
  layout: 'archive',
  cipher: Cipher.Aes256Gcm,
  kdf: FAST_KDF.argon2id,
  compression: Compression.None,
  chunkLog2: 16,
  encryptNames: false,
  keepTimestamps: true,
  archiveName: 'docs',
  ...o,
});

const pw = () => ({ passphrase: passphraseBytes('job pass') });

/** Wrap an existing tar in an ARCHIVE vault (used to read a delivered .tar back). */
async function reencryptAsArchive(tar: Uint8Array): Promise<Uint8Array> {
  return encryptBytes(tar, pw(), { mode: Mode.Archive, kdf: FAST_KDF.pbkdf2 });
}

function asInputs(files: Map<string, Uint8Array>): InputFile[] {
  return [...files].map(([p, d]) => input(p, d));
}

describe('archive layout', () => {
  it('folder → one vault → same folder back, with empty dirs and timestamps', async () => {
    const enc = await drain(runEncrypt(tree(), ['docs/empty'], opts(), pw()));
    expect([...enc.files.keys()]).toEqual(['docs.filehusk']);
    expect(enc.phases).toEqual(['deriving-key', 'processing']);

    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false }));
    expect(dec.failed.size).toBe(0);
    for (const f of tree()) {
      const got = dec.files.get(f.path);
      expect(got, f.path).toBeDefined();
      expect(equalBytes(got!, await collect(f.open() as AsyncIterable<Uint8Array>))).toBe(true);
      expect(dec.mtimes.get(f.path)).toBe(1_700_000_000_000);
    }
    expect(dec.dirs).toContain('docs/empty');
    expect(dec.dirs).toContain('docs/sub');
  });

  it('timestamps off → mtime 0', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts({ keepTimestamps: false }), pw()));
    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false }));
    expect(dec.mtimes.get('docs/a.txt')).toBe(0);
  });

  it('with compression and XChaCha20', async () => {
    const enc = await drain(
      runEncrypt(tree(), [], opts({ cipher: Cipher.XChaCha20Poly1305, compression: Compression.DeflateRaw }), pw()),
    );
    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false }));
    expect(dec.files.get('docs/a.txt')).toEqual(new TextEncoder().encode('alpha'));
  });

  it('a corrupted archive yields no files at all (fail closed)', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts(), pw()));
    const v = enc.files.get('docs.filehusk')!.slice();
    v[v.length - 20]! ^= 1; // last chunk, after earlier entries have been extracted
    const dec = await drain(runDecrypt([input('docs.filehusk', v)], pw(), { verify: false }));
    expect(dec.failed.get(0)?.code).toBe('CHUNK_AUTH_FAILED');
    expect(dec.files.size).toBe(0);
  });

  it('extractArchives: false delivers one validated .tar', async () => {
    const enc = await drain(runEncrypt(tree(), ['docs/empty'], opts(), pw()));
    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false, extractArchives: false }));
    expect([...dec.files.keys()]).toEqual(['docs.tar']);
    // The .tar is the exact archive payload: read it back and compare entries.
    const back = await drain(
      runDecrypt(
        asInputs(new Map([['x.filehusk', await reencryptAsArchive(dec.files.get('docs.tar')!)]])),
        pw(),
        { verify: false },
      ),
    );
    expect([...back.files.keys()].sort()).toEqual(tree().map((f) => f.path).sort());
    expect(back.dirs).toContain('docs/empty');
  });

  it('extractArchives: false still fails closed on a bad chunk', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts(), pw()));
    const v = enc.files.get('docs.filehusk')!.slice();
    v[v.length - 20]! ^= 1;
    const dec = await drain(runDecrypt([input('docs.filehusk', v)], pw(), { verify: false, extractArchives: false }));
    expect(dec.failed.get(0)?.code).toBe('CHUNK_AUTH_FAILED');
    expect(dec.files.size).toBe(0);
  });

  it('verify mode authenticates without emitting plaintext', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts(), pw()));
    const events: JobEvent[] = [];
    for await (const e of runDecrypt(asInputs(enc.files), pw(), { verify: true })) events.push(e);
    expect(events.some((e) => e.t === 'data' || e.t === 'file-start')).toBe(false);
    const done = events.find((e) => e.t === 'unit-done');
    expect(done).toMatchObject({ files: 4, bytesOut: 5 + 200_000 + 10 });
  });

  it('wrong passphrase fails the unit and leaves nothing', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts(), pw()));
    const dec = await drain(runDecrypt(asInputs(enc.files), { passphrase: passphraseBytes('nope') }, { verify: false }));
    expect(dec.failed.get(0)?.code).toBe('WRONG_KEY_OR_HEADER_MODIFIED');
    expect(dec.files.size).toBe(0);
  });
});

describe('per-file layout', () => {
  it('mirrors the tree with .filehusk names', async () => {
    const enc = await drain(runEncrypt(tree(), ['docs/empty'], opts({ layout: 'per-file' }), pw()));
    expect([...enc.files.keys()].sort()).toEqual(
      ['docs/a.txt', 'docs/sub/b.bin', 'docs/ü/日本.txt', 'docs/zero'].map((p) => `${p}.filehusk`).sort(),
    );
    expect(enc.dirs).toContain('docs/empty');
    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false }));
    expect([...dec.files.keys()].sort()).toEqual(tree().map((f) => f.path).sort());
  });

  it('runs the KDF once for the whole job (shared salt)', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts({ layout: 'per-file' }), pw()));
    const salts = new Set([...enc.files.values()].map((v) => Buffer.from(v.subarray(32, 48)).toString('hex')));
    expect(salts.size).toBe(1);
    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false }));
    expect(dec.phases).toEqual(['deriving-key', 'processing']);
  });

  it('encrypted names: flat random names hide file and folder names; tree restored', async () => {
    const enc = await drain(
      runEncrypt(tree(), ['docs/empty', 'docs/sub'], opts({ layout: 'per-file', encryptNames: true }), pw()),
    );
    for (const name of enc.files.keys()) expect(name).toMatch(/^[a-z2-7]{26}\.filehusk$/);
    expect(enc.dirs.size).toBe(0);
    // Only the truly empty folder is lost; docs/sub still holds a file.
    expect(enc.notices).toEqual([{ t: 'notice', notice: 'empty-dirs-not-kept', count: 1 }]);
    const dec = await drain(runDecrypt(asInputs(enc.files), pw(), { verify: false }));
    expect([...dec.files.keys()].sort()).toEqual(tree().map((f) => f.path).sort());
  });

  it(`encrypted names: more than ${SHARD_THRESHOLD} files are sharded by ID prefix`, async () => {
    const many = Array.from({ length: SHARD_THRESHOLD + 1 }, (_, i) => input(`d/f${i}`, new Uint8Array([i & 255])));
    const enc = await drain(runEncrypt(many, [], opts({ layout: 'per-file', encryptNames: true, kdf: FAST_KDF.pbkdf2 }), pw()));
    expect(enc.files.size).toBe(SHARD_THRESHOLD + 1);
    for (const name of enc.files.keys()) {
      const m = /^([a-z2-7]{2})\/([a-z2-7]{26})\.filehusk$/.exec(name);
      expect(m, name).not.toBeNull();
      expect(m![2]!.startsWith(m![1]!)).toBe(true);
    }
    expect(enc.notices).toEqual([]);
  });

  it('no notice when nothing is lost', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts({ layout: 'per-file', encryptNames: true }), pw()));
    expect(enc.notices).toEqual([]);
  });

  it('one bad file fails alone; the others decrypt', async () => {
    const enc = await drain(runEncrypt(tree(), [], opts({ layout: 'per-file' }), pw()));
    const inputs = asInputs(enc.files);
    const bad = enc.files.get('docs/sub/b.bin.filehusk')!.slice();
    bad[bad.length - 1]! ^= 1;
    const idx = inputs.findIndex((f) => f.path === 'docs/sub/b.bin.filehusk');
    inputs[idx] = input('docs/sub/b.bin.filehusk', bad);
    const dec = await drain(runDecrypt(inputs, pw(), { verify: false }));
    expect(dec.failed.size).toBe(1);
    expect(dec.failed.get(idx)?.code).toBe('CHUNK_AUTH_FAILED');
    expect(dec.files.has('docs/sub/b.bin')).toBe(false);
    expect(dec.files.size).toBe(3);
  });

  it('a non-vault in the selection fails alone', async () => {
    const dec = await drain(runDecrypt([input('notes.txt', pattern(50))], pw(), { verify: false }));
    expect(dec.failed.get(0)?.code).toBe('NOT_A_VAULT');
  });
});

describe('job validation', () => {
  it('rejects duplicate paths and file/folder clashes', async () => {
    const dup = [input('a', pattern(1)), input('a', pattern(2))];
    await expect(drain(runEncrypt(dup, [], opts(), pw()))).rejects.toThrow(/same path/);
    const clash = [input('a', pattern(1)), input('a/b', pattern(2))];
    await expect(drain(runEncrypt(clash, [], opts(), pw()))).rejects.toThrow(/same path/);
  });

  it('rejects unsafe input paths', async () => {
    await expect(drain(runEncrypt([input('../x', pattern(1))], [], opts(), pw()))).rejects.toThrow(/unsafe/);
  });

  it('wipes the passphrase bytes after deriving', async () => {
    const creds = pw();
    await drain(runEncrypt(tree(), [], opts(), creds));
    expect(creds.passphrase.every((b) => b === 0)).toBe(true);
  });

  it('default Argon2id parameters are the documented ones', () => {
    expect(KDF_DEFAULTS[Kdf.Argon2id]).toEqual({ kdf: Kdf.Argon2id, p1: 65_536, p2: 3, p3: 1 });
  });

  it('cancellation stops the job with CANCELLED', async () => {
    const ac = new AbortController();
    const big = [input('big.bin', pattern(2_000_000))];
    const gen = runEncrypt(big, [], opts({ layout: 'per-file' }), pw(), {
      signal: ac.signal,
      onProgress: (done) => {
        if (done > 100_000) ac.abort();
      },
    });
    await expect(drain(gen)).rejects.toMatchObject({ code: 'CANCELLED' });
  });
});
