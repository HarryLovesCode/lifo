import { Buffer } from './buffer.js';
import { EventEmitter } from './events.js';
import { DIGESTS, digestBytes, hmacPads, hmacWith, normalizeDigest, toHex, type DigestAlgo } from './crypto-hash.js';
import {
  createPrivateKey,
  createPublicKey,
  createSecretKey,
  generateKey,
  generateKeyPair,
  generateKeyPairSync,
  generateKeySync,
  isCryptoKey,
  KeyObject,
  secretBytes,
} from './crypto-keys.js';
import { createSign, createVerify, sign, verify } from './crypto-sign.js';
import { encodeOutput } from './crypto-util.js';

// Web Crypto fills at most 65536 bytes per call; Node's random functions have no such limit.
function fillRandom(bytes: Uint8Array): void {
  for (let i = 0; i < bytes.length; i += 65536) crypto.getRandomValues(bytes.subarray(i, Math.min(i + 65536, bytes.length)));
}

export function randomBytes(size: number, callback?: (err: Error | null, buf: Buffer) => void): Buffer {
  const buf = Buffer.alloc(size);
  fillRandom(buf);
  if (callback) queueMicrotask(() => callback(null, buf));
  return buf;
}

/**
 * Fill a Buffer, typed array, DataView or ArrayBuffer (or the [offset, offset + size) part of it)
 * with random bytes. Emscripten programs running "under Node" get their entropy here (PGlite's
 * Postgres panics without it).
 */
export function randomFillSync<T extends ArrayBufferView | ArrayBuffer>(buffer: T, offset = 0, size?: number): T {
  const whole = ArrayBuffer.isView(buffer)
    ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
    : new Uint8Array(buffer as ArrayBuffer);
  // offset and size count elements for typed arrays, as in Node.
  const unit = ArrayBuffer.isView(buffer) && !(buffer instanceof DataView) ? ((buffer as unknown as { BYTES_PER_ELEMENT?: number }).BYTES_PER_ELEMENT ?? 1) : 1;
  const start = offset * unit;
  const end = size === undefined ? whole.length : start + size * unit;
  if (start < 0 || end > whole.length || start > end) throw new RangeError('The value of "offset" or "size" is out of range.');
  fillRandom(whole.subarray(start, end));
  return buffer;
}

export function randomFill<T extends ArrayBufferView | ArrayBuffer>(
  buffer: T,
  ...rest: [cb: (err: Error | null, buf: T) => void] | [offset: number, cb: (err: Error | null, buf: T) => void] | [offset: number, size: number, cb: (err: Error | null, buf: T) => void]
): void {
  const cb = rest[rest.length - 1] as (err: Error | null, buf: T) => void;
  const nums = rest.slice(0, -1) as number[];
  try {
    randomFillSync(buffer, nums[0] ?? 0, nums[1]);
    queueMicrotask(() => cb(null, buffer));
  } catch (err) {
    queueMicrotask(() => cb(err as Error, buffer));
  }
}

export function randomUUID(): string {
  return crypto.randomUUID();
}

/** Algorithms our pure-JS createHash supports. Libraries like ssri filter against this. */
export function getHashes(): string[] {
  return [...DIGESTS];
}

const SUPPORTED = 'md5, sha1, sha256, sha384 and sha512';

function digestOf(algo: DigestAlgo, chunks: Uint8Array[]): Uint8Array {
  let totalLen = 0;
  for (const c of chunks) totalLen += c.length;
  const merged = new Uint8Array(totalLen);
  let offset = 0;
  for (const c of chunks) { merged.set(c, offset); offset += c.length; }
  return digestBytes(algo, merged);
}

/**
 * Node's Hash is a Transform stream, not just an { update, digest } object.
 * Some packages (md5-file, used by expo-asset/metro for asset hashing) pipe a
 * file read stream into it and then read the digest via the 'readable' event.
 * So Hash is an EventEmitter exposing both the update/digest API and a minimal
 * writable/readable stream surface.
 */
class Hash extends EventEmitter {
  private chunks: Uint8Array[] = [];
  private _digest: Uint8Array | null = null;
  private _consumed = false;
  writable = true;
  readable = true;

  constructor(private algo: DigestAlgo) { super(); }

  update(data: string | Uint8Array, encoding?: string): this {
    this.chunks.push(toBytes(data, encoding));
    return this;
  }

  digest(encoding?: string): string | Buffer {
    const result = this._digest ?? digestOf(this.algo, this.chunks);
    if (encoding === 'hex') return toHex(result);
    if (encoding === 'base64') return Buffer.from(result).toString('base64');
    // base64url (RFC 4648 §5): base64 with -/_ and no padding. write-file-atomic
    // builds its temp filename as `${path}.${sha256(data).digest('base64url')}`,
    // so a missing case here yielded a raw Buffer stringified into the filename
    // (binary garbage → ENOENT), breaking every atomic write (e.g. create-expo-app).
    if (encoding === 'base64url') {
      return Buffer.from(result).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    }
    return Buffer.from(result);
  }

  // ── Stream surface (destination of a pipe) ──
  write(chunk: string | Uint8Array): boolean {
    this.update(chunk);
    return true;
  }

  end(chunk?: string | Uint8Array): this {
    if (chunk !== undefined && chunk !== null) this.update(chunk);
    this._digest = digestOf(this.algo, this.chunks);
    // Deliver events after listeners are attached (Readable.pipe wires 'end'
    // → dest.end() synchronously; consumers attach 'readable' before piping).
    queueMicrotask(() => {
      this.emit('readable');
      this.emit('finish');
      this.emit('end');
      this.emit('close');
    });
    return this;
  }

  read(): Buffer | null {
    if (this._consumed || !this._digest) return null;
    this._consumed = true;
    return Buffer.from(this._digest);
  }

  setEncoding(): this { return this; }
  pipe<T>(dest: T): T { return dest; }
}

export function createHash(algorithm: string): Hash {
  const algo = normalizeDigest(algorithm);
  if (!algo) throw new Error(`Digest method not supported: ${algorithm} (only ${SUPPORTED} are supported)`);
  return new Hash(algo);
}

export function randomInt(min: number, max?: number): number {
  if (max === undefined) {
    max = min;
    min = 0;
  }
  const range = max - min;
  const array = new Uint32Array(1);
  crypto.getRandomValues(array);
  return min + (array[0] % range);
}

// Node.js 19+ exposes Web Crypto APIs directly on the crypto module
export function getRandomValues<T extends ArrayBufferView>(array: T): T {
  return crypto.getRandomValues(array);
}

export const subtle = crypto.subtle;

/** Node's `crypto.webcrypto`: the platform's Web Crypto (jose reads `webcrypto.CryptoKey` from it). */
export const webcrypto = globalThis.crypto;

/** The OpenSSL constants the signature options use (values as in Node). */
export const constants = Object.freeze({
  RSA_PKCS1_PADDING: 1,
  RSA_NO_PADDING: 3,
  RSA_PKCS1_OAEP_PADDING: 4,
  RSA_X931_PADDING: 5,
  RSA_PKCS1_PSS_PADDING: 6,
  RSA_PSS_SALTLEN_DIGEST: -1,
  RSA_PSS_SALTLEN_MAX_SIGN: -2,
  RSA_PSS_SALTLEN_AUTO: -2,
});

// ── Sync one-shot hash (Node.js 21+ crypto.hash) ──
// crypto.subtle.digest is async-only, so the hashes are pure JS (crypto-hash.ts).
// This covers the common case: Vite calls crypto.hash('sha256', data, 'hex').

/** Node.js 21+ one-shot sync hash: crypto.hash(algo, data, encoding) */
export function hash(algorithm: string, data: string | Uint8Array, outputEncoding: string = 'hex'): string | Buffer {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const algo = normalizeDigest(algorithm);
  if (!algo) {
    throw new Error(`crypto.hash: only ${SUPPORTED} are supported in browser, got ${algorithm}`);
  }
  return encodeOutput(digestBytes(algo, bytes), outputEncoding);
}

// ── HMAC and PBKDF2 ──
// Postgres clients log in with SCRAM-SHA-256, which needs both synchronously (pg, postgres.js,
// tinbase's wire client: `pbkdf2Sync(password, salt, 4096, 32, 'sha256')`).

const toBytes = (data: string | ArrayBufferView | ArrayBuffer, encoding?: string): Uint8Array =>
  typeof data === 'string'
    ? encoding && encoding !== 'utf8' && encoding !== 'utf-8'
      ? new Uint8Array(Buffer.from(data, encoding as never))
      : new TextEncoder().encode(data)
    : data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
const hashAlgo = (algorithm: string): DigestAlgo => {
  const algo = normalizeDigest(algorithm);
  if (!algo) throw new Error(`Digest method not supported: ${algorithm} (only ${SUPPORTED} are supported)`);
  return algo;
};

/** An HMAC key: bytes, a string, or a secret KeyObject (jose passes one). Never a public/private key. */
function hmacKey(key: string | ArrayBufferView | ArrayBuffer | KeyObject): Uint8Array {
  if (key instanceof KeyObject) return secretBytes(key);
  if (isCryptoKey(key)) return secretBytes(KeyObject.from(key));
  return toBytes(key);
}

class Hmac extends EventEmitter {
  private chunks: Uint8Array[] = [];
  private pads: { ipad: Uint8Array; opad: Uint8Array };
  constructor(private algo: DigestAlgo, key: string | ArrayBufferView | ArrayBuffer | KeyObject) {
    super();
    this.pads = hmacPads(algo, hmacKey(key));
  }
  update(data: string | ArrayBufferView | ArrayBuffer, encoding?: string): this {
    this.chunks.push(toBytes(data, encoding));
    return this;
  }
  digest(encoding?: string): string | Buffer {
    let total = 0;
    for (const c of this.chunks) total += c.length;
    const merged = new Uint8Array(total);
    let o = 0;
    for (const c of this.chunks) {
      merged.set(c, o);
      o += c.length;
    }
    const out = Buffer.from(hmacWith(this.algo, this.pads, merged));
    if (encoding === 'hex') return toHex(out);
    if (encoding === 'base64') return out.toString('base64');
    if (encoding === 'base64url') return out.toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    return out;
  }
}

export function createHmac(algorithm: string, key: string | ArrayBufferView | ArrayBuffer | KeyObject): Hmac {
  return new Hmac(hashAlgo(algorithm), key);
}

export function pbkdf2Sync(
  password: string | ArrayBufferView | ArrayBuffer,
  salt: string | ArrayBufferView | ArrayBuffer,
  iterations: number,
  keylen: number,
  digest: string,
): Buffer {
  const algo = hashAlgo(digest);
  const pads = hmacPads(algo, toBytes(password));
  const s = toBytes(salt);
  const out = new Uint8Array(keylen);
  const block = new Uint8Array(s.length + 4);
  block.set(s);
  for (let i = 1, written = 0; written < keylen; i++) {
    block[s.length] = i >>> 24;
    block[s.length + 1] = (i >>> 16) & 0xff;
    block[s.length + 2] = (i >>> 8) & 0xff;
    block[s.length + 3] = i & 0xff;
    let u = hmacWith(algo, pads, block);
    const t = u.slice();
    for (let n = 1; n < iterations; n++) {
      u = hmacWith(algo, pads, u);
      for (let j = 0; j < t.length; j++) t[j] ^= u[j];
    }
    const take = Math.min(t.length, keylen - written);
    out.set(t.subarray(0, take), written);
    written += take;
  }
  return Buffer.from(out);
}

export function pbkdf2(
  password: string | ArrayBufferView | ArrayBuffer,
  salt: string | ArrayBufferView | ArrayBuffer,
  iterations: number,
  keylen: number,
  digest: string,
  callback: (err: Error | null, key?: Buffer) => void,
): void {
  try {
    const key = pbkdf2Sync(password, salt, iterations, keylen, digest);
    queueMicrotask(() => callback(null, key));
  } catch (err) {
    queueMicrotask(() => callback(err as Error));
  }
}

export function timingSafeEqual(a: ArrayBufferView, b: ArrayBufferView): boolean {
  const x = toBytes(a);
  const y = toBytes(b);
  if (x.length !== y.length) throw new RangeError('Input buffers must have the same byte length');
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

export {
  KeyObject, createSecretKey, createPrivateKey, createPublicKey, sign, verify, createSign, createVerify,
  generateKeyPair, generateKeyPairSync, generateKey, generateKeySync,
};

export default {
  randomBytes, randomFillSync, randomFill, randomUUID, createHash, createHmac, pbkdf2Sync, pbkdf2, timingSafeEqual, randomInt,
  getRandomValues, subtle, webcrypto, constants, hash, getHashes,
  KeyObject, createSecretKey, createPrivateKey, createPublicKey, sign, verify, createSign, createVerify,
  generateKeyPair, generateKeyPairSync, generateKey, generateKeySync,
};
