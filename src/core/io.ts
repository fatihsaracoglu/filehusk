import type { Bytes } from './bytes';
import { VaultError } from './errors';

export type ByteSource = AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>;

/**
 * Iterate a ReadableStream with getReader(): Safari does not support
 * async-iterating ReadableStream. Cancels the stream if the consumer stops early.
 */
export async function* iterate(src: ByteSource): AsyncGenerator<Uint8Array, void, undefined> {
  if (!(src instanceof ReadableStream)) {
    yield* src;
    return;
  }
  const reader = src.getReader();
  let done = false;
  try {
    for (;;) {
      const r = await reader.read();
      if (r.done) {
        done = true;
        return;
      }
      if (r.value.length) yield r.value;
    }
  } finally {
    if (!done) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export function toReadable(gen: AsyncIterable<Uint8Array>): ReadableStream<Uint8Array> {
  const it = gen[Symbol.asyncIterator]();
  return new ReadableStream<Uint8Array>(
    {
      async pull(ctl) {
        const r = await it.next();
        if (r.done) ctl.close();
        else ctl.enqueue(r.value);
      },
      async cancel(reason) {
        await it.return?.(reason);
      },
    },
    { highWaterMark: 0 },
  );
}

/** Pull-based byte reader with exact reads, used for headers and tar blocks. */
export class BufferedReader {
  readonly #it: AsyncIterator<Uint8Array>;
  #buf: Uint8Array = new Uint8Array(0);
  #eof = false;
  /** Total bytes handed out so far. */
  consumed = 0;

  constructor(src: ByteSource) {
    this.#it = iterate(src)[Symbol.asyncIterator]();
  }

  async #fill(): Promise<boolean> {
    if (this.#eof) return false;
    const r = await this.#it.next();
    if (r.done) {
      this.#eof = true;
      return false;
    }
    this.#buf = this.#buf.length ? concatTwo(this.#buf, r.value) : r.value;
    return true;
  }

  /** Read exactly n bytes, or fewer only at end of input. */
  async readUpTo(n: number): Promise<Bytes> {
    while (this.#buf.length < n && (await this.#fill()));
    const take = Math.min(n, this.#buf.length);
    const out = this.#buf.slice(0, take);
    this.#buf = this.#buf.subarray(take);
    this.consumed += take;
    return out;
  }

  /** Read up to n bytes but return as soon as anything is available. */
  async readSome(n: number): Promise<Bytes> {
    if (this.#buf.length === 0) await this.#fill();
    return this.readUpTo(Math.min(n, this.#buf.length));
  }

  async readExact(n: number, onShort: () => VaultError): Promise<Bytes> {
    const out = await this.readUpTo(n);
    if (out.length !== n) throw onShort();
    return out;
  }

  /** Everything not yet read. */
  async *rest(): AsyncGenerator<Uint8Array, void, undefined> {
    if (this.#buf.length) {
      const b = this.#buf;
      this.#buf = new Uint8Array(0);
      this.consumed += b.length;
      yield b;
    }
    while (!this.#eof) {
      const r = await this.#it.next();
      if (r.done) {
        this.#eof = true;
        return;
      }
      this.consumed += r.value.length;
      yield r.value;
    }
  }

  async close(): Promise<void> {
    await this.#it.return?.();
  }
}

function concatTwo(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

export interface Block {
  readonly data: Bytes;
  readonly last: boolean;
}

/**
 * Cut a byte stream into blocks of exactly `size` bytes, except the last one,
 * which holds 0..size bytes. A full block is only released once at least one
 * more byte has arrived, so `last` is always known. An empty input yields a
 * single empty last block.
 */
export async function* blocks(src: AsyncIterable<Uint8Array>, size: number): AsyncGenerator<Block, void, undefined> {
  let cur = new Uint8Array(size);
  let fill = 0;
  let pending: Bytes | null = null;
  for await (const piece of src) {
    let off = 0;
    while (off < piece.length) {
      if (pending) {
        yield { data: pending, last: false };
        pending = null;
      }
      const n = Math.min(size - fill, piece.length - off);
      cur.set(piece.subarray(off, off + n), fill);
      fill += n;
      off += n;
      if (fill === size) {
        pending = cur;
        cur = new Uint8Array(size);
        fill = 0;
      }
    }
  }
  if (pending) {
    if (fill === 0) {
      yield { data: pending, last: true };
      return;
    }
    yield { data: pending, last: false };
  }
  yield { data: cur.slice(0, fill), last: true };
}

/** Pipe bytes through a CompressionStream/DecompressionStream. */
export function transform(
  src: AsyncIterable<Uint8Array>,
  ts: TransformStream<Uint8Array, Uint8Array>,
): AsyncGenerator<Uint8Array, void, undefined> {
  return iterate(toReadable(src).pipeThrough(ts));
}

export function deflate(src: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array, void, undefined> {
  return transform(src, new CompressionStream('deflate-raw') as unknown as TransformStream<Uint8Array, Uint8Array>);
}

export async function* inflate(src: AsyncIterable<Uint8Array>): AsyncGenerator<Uint8Array, void, undefined> {
  // Errors from our own source (e.g. a failed chunk) must pass through unchanged;
  // only errors raised by the decompressor itself become DECOMPRESSION_FAILED.
  let upstream: unknown = null;
  async function* guarded() {
    try {
      yield* src;
    } catch (e) {
      upstream = e;
      throw e;
    }
  }
  try {
    yield* transform(
      guarded(),
      new DecompressionStream('deflate-raw') as unknown as TransformStream<Uint8Array, Uint8Array>,
    );
  } catch (e) {
    if (upstream !== null) throw upstream;
    if (e instanceof VaultError) throw e;
    throw new VaultError('DECOMPRESSION_FAILED', 'The decrypted data could not be decompressed.');
  }
}
