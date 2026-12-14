/**
 * PBKDF2: the pure-JS derivation behind pbkdf2Sync, and Node's callback form crypto.pbkdf2, which
 * runs on Web Crypto when it can (crypto-subtle.ts) so a long derivation doesn't block the box.
 */
import type { ActivityTracker } from './activity.js';
import { Buffer } from './buffer.js';
import { hmacPads, hmacWith, normalizeDigest, type DigestAlgo } from './crypto-hash.js';
import { runCallback, subtleCrypto, webCryptoHash, type Callback } from './crypto-subtle.js';
import { bytesOf, invalidArgType, isBinary, nodeError, type BinaryLike } from './crypto-util.js';

/** PBKDF2 (RFC 8018) with HMAC over `algo`, in JS. */
export function pbkdf2Js(algo: DigestAlgo, password: Uint8Array, salt: Uint8Array, iterations: number, keylen: number): Uint8Array {
	const pads = hmacPads(algo, password);
	const out = new Uint8Array(keylen);
	const block = new Uint8Array(salt.length + 4);
	block.set(salt);
	for (let i = 1, written = 0; written < keylen; i++) {
		block[salt.length] = i >>> 24;
		block[salt.length + 1] = (i >>> 16) & 0xff;
		block[salt.length + 2] = (i >>> 8) & 0xff;
		block[salt.length + 3] = i & 0xff;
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
	return out;
}

const INT32_MAX = 2 ** 31 - 1;

/** Node's validateInt32(value, name, min). */
function validateInt32(value: unknown, name: string, min: number): number {
	if (typeof value !== 'number') throw invalidArgType(name, 'of type number', value);
	if (!Number.isInteger(value)) {
		throw nodeError(RangeError, 'ERR_OUT_OF_RANGE', `The value of "${name}" is out of range. It must be an integer. Received ${value}`);
	}
	if (value < min || value > INT32_MAX) {
		throw nodeError(RangeError, 'ERR_OUT_OF_RANGE', `The value of "${name}" is out of range. It must be >= ${min} && <= ${INT32_MAX}. Received ${value}`);
	}
	return value;
}

/** A copy of a password or salt, taken at call time so later changes to the caller's buffer don't matter. */
function bytesArg(value: unknown, name: string): Uint8Array<ArrayBuffer> {
	if (typeof value !== 'string' && !isBinary(value)) {
		throw invalidArgType(name, 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView', value);
	}
	return bytesOf(value as BinaryLike).slice();
}

/**
 * The derivation on Web Crypto, or null where it does not apply: MD5, keylen 0 (Web Crypto
 * cannot derive zero bits), or a length past Web Crypto's 32-bit bit count.
 */
function viaSubtle(
	algo: DigestAlgo,
	password: Uint8Array<ArrayBuffer>,
	salt: Uint8Array<ArrayBuffer>,
	iterations: number,
	keylen: number,
): (() => Promise<Buffer>) | null {
	const subtle = subtleCrypto();
	const hash = webCryptoHash(algo);
	if (!subtle || !hash || keylen === 0 || keylen * 8 > 0xffffffff) return null;
	return () =>
		subtle
			.importKey('raw', password, 'PBKDF2', false, ['deriveBits'])
			.then((key) => subtle.deriveBits({ name: 'PBKDF2', hash, salt, iterations }, key, keylen * 8))
			.then((bits) => {
				if (bits.byteLength !== keylen) throw new Error('PBKDF2 returned the wrong length');
				return Buffer.from(bits);
			});
}

type Pbkdf2 = (
	password: BinaryLike,
	salt: BinaryLike,
	iterations: number,
	keylen: number,
	digest: string,
	callback: Callback<Buffer>,
) => void;

/** crypto.pbkdf2 for a run: its pending derivations keep the run alive (`activity`). */
export function pbkdf2For(activity: ActivityTracker | undefined): Pbkdf2 {
	return function pbkdf2(password, salt, iterations, keylen, digest, callback) {
		// Node's argument order and checks, all before anything runs (lib/internal/crypto/pbkdf2.js).
		if (typeof digest === 'function') {
			callback = digest;
			digest = undefined as never;
		}
		if (typeof digest !== 'string') throw invalidArgType('digest', 'of type string', digest);
		const pw = bytesArg(password, 'password');
		const s = bytesArg(salt, 'salt');
		validateInt32(iterations, 'iterations', 1);
		validateInt32(keylen, 'keylen', 0);
		if (typeof callback !== 'function') throw invalidArgType('callback', 'of type function', callback);
		const algo = normalizeDigest(digest);
		if (!algo) {
			const message = `Invalid digest: ${digest} (lifo's node:crypto supports md5, sha1, sha256, sha384 and sha512)`;
			throw nodeError(TypeError, 'ERR_CRYPTO_INVALID_DIGEST', message);
		}
		const viaJs = () => Buffer.from(pbkdf2Js(algo, pw, s, iterations, keylen));
		runCallback(callback, activity, viaSubtle(algo, pw, s, iterations, keylen), viaJs);
	};
}
