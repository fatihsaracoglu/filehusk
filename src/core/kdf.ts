import { argon2id, scrypt } from 'hash-wasm';
import { type Bytes } from './bytes';
import { ARGON2_LIMITS, Kdf, type KdfParams, KEY_LENGTH, PBKDF2_LIMITS, SALT_LENGTH } from './constants';
import { VaultError } from './errors';
import { validateKdfParams } from './header';

/**
 * Run the password KDF named in `params`. Always validates the parameters
 * first, so a crafted header cannot request absurd memory or time.
 */
export async function runKdf(params: KdfParams, passphrase: Bytes, salt: Bytes): Promise<Bytes> {
  validateKdfParams(params);
  if (passphrase.length === 0) throw new VaultError('INVALID_CREDENTIAL', 'The passphrase is empty.');
  if (salt.length !== SALT_LENGTH) throw new VaultError('INTERNAL', 'Bad salt length.');
  switch (params.kdf) {
    case Kdf.Argon2id:
      return argon2id({
        password: passphrase,
        salt,
        memorySize: params.p1,
        iterations: params.p2,
        parallelism: params.p3,
        hashLength: KEY_LENGTH,
        outputType: 'binary',
      }) as Promise<Bytes>;
    case Kdf.Scrypt:
      return scrypt({
        password: passphrase,
        salt,
        costFactor: 2 ** params.p1,
        blockSize: params.p2,
        parallelism: params.p3,
        hashLength: KEY_LENGTH,
        outputType: 'binary',
      }) as Promise<Bytes>;
    case Kdf.Pbkdf2Sha256: {
      const base = await crypto.subtle.importKey('raw', passphrase, 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: params.p1 },
        base,
        KEY_LENGTH * 8,
      );
      return new Uint8Array(bits);
    }
    default:
      throw new VaultError('INTERNAL', 'runKdf called without a password KDF.');
  }
}

export interface CalibrationResult {
  readonly params: KdfParams;
  /** Measured or extrapolated time for one derivation with `params`, in ms. */
  readonly estimatedMs: number;
}

const now = () => performance.now();

/**
 * Benchmark this device and suggest parameters that take about `targetMs`.
 * Never goes below the format's floors (FORMAT.md §3.2).
 */
export async function calibrate(kdf: Exclude<Kdf, 0>, targetMs = 1000): Promise<CalibrationResult> {
  const salt = new Uint8Array(SALT_LENGTH);
  const pw = new Uint8Array([0x63, 0x61, 0x6c]);
  const time = async (p: KdfParams) => {
    const t0 = now();
    (await runKdf(p, pw, salt)).fill(0);
    return now() - t0;
  };

  if (kdf === Kdf.Argon2id) {
    // Measure one pass at 64 MiB, then trade iterations for memory.
    const probe: KdfParams = { kdf, p1: 65_536, p2: 2, p3: 1 };
    const perPass = (await time(probe)) / 2;
    let m = 65_536;
    let t = Math.round(targetMs / perPass);
    while (t > 4 && m * 2 <= 262_144) {
      m *= 2;
      t = Math.round(t / 2);
    }
    t = Math.min(ARGON2_LIMITS.tMax, Math.max(ARGON2_LIMITS.tMin, t));
    if (t === ARGON2_LIMITS.tMin && perPass * 2 > targetMs * 1.5) {
      // Slow device: drop memory but never below the floor.
      m = Math.max(ARGON2_LIMITS.mMin, Math.round((m * targetMs) / (perPass * 2) / 1024) * 1024);
    }
    return { params: { kdf, p1: m, p2: t, p3: 1 }, estimatedMs: (perPass * t * m) / 65_536 };
  }
  if (kdf === Kdf.Scrypt) {
    const probe: KdfParams = { kdf, p1: 15, p2: 8, p3: 1 };
    const ms = await time(probe);
    let logN = 15 + Math.round(Math.log2(Math.max(1, targetMs / ms)));
    logN = Math.min(20, Math.max(15, logN)); // 2^20 · 8 · 128 = 1 GiB
    return { params: { kdf, p1: logN, p2: 8, p3: 1 }, estimatedMs: ms * 2 ** (logN - 15) };
  }
  const probeIters = 100_000;
  const ms = await time({ kdf, p1: PBKDF2_LIMITS.cMin, p2: 0, p3: 0 }) / (PBKDF2_LIMITS.cMin / probeIters);
  let c = Math.round(((targetMs / ms) * probeIters) / 50_000) * 50_000;
  c = Math.min(PBKDF2_LIMITS.cMax, Math.max(PBKDF2_LIMITS.cMin, c));
  return { params: { kdf, p1: c, p2: 0, p3: 0 }, estimatedMs: (ms * c) / probeIters };
}
