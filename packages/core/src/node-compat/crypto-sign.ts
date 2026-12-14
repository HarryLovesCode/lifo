/**
 * Node's one-shot crypto.sign/verify and the createSign/createVerify objects, for RSA (PKCS#1 v1.5
 * and PSS), ECDSA (P-256/P-384/P-521, DER or IEEE P1363) and Ed25519. The synchronous forms run in
 * JS, as Node's do on the calling thread; the callback forms of sign/verify run on Web Crypto
 * where it can do exactly what Node does (crypto-subtle.ts), so they don't block the box.
 */
import type { ActivityTracker } from './activity.js';
import { EventEmitter } from './events.js';
import { children, der, parseDer, readUint } from './crypto-asn1.js';
import { ecdsaSign, ecdsaVerify, type EcSignature } from './crypto-ec.js';
import { ed25519Sign, ed25519Verify } from './crypto-ed25519.js';
import { DIGEST_LEN, normalizeDigest, type DigestAlgo } from './crypto-hash.js';
import { publicPart, writeJwk, type AsymKey } from './crypto-key-codec.js';
import { asymmetricOf, isCryptoKey, KeyObject, privateKeyFrom, publicOrPrivateKeyFrom } from './crypto-keys.js';
import {
	modulusBytes,
	SALTLEN_AUTO,
	SALTLEN_AUTO_DIGEST_MAX,
	SALTLEN_DIGEST,
	SALTLEN_MAX,
	SALTLEN_MAX_SIGN,
	signPkcs1,
	signPss,
	verifyPkcs1,
	verifyPss,
} from './crypto-rsa.js';
import { cachedKey, runCallback, subtleCrypto, webCryptoHash, type Callback } from './crypto-subtle.js';
import {
	bigToBytes,
	bitLength,
	bytesOf,
	bytesToBig,
	encodeOutput,
	invalidArgType,
	invalidArgValue,
	isBinary,
	nodeError,
	unsupported,
	type BinaryLike,
} from './crypto-util.js';
import type { Buffer } from './buffer.js';

const RSA_PKCS1_PADDING = 1;
const RSA_NO_PADDING = 3;
const RSA_X931_PADDING = 5;
const RSA_PKCS1_PSS_PADDING = 6;

interface SigOptions {
	padding?: number;
	saltLength?: number;
	dsaEncoding: 'der' | 'ieee-p1363';
}

const LIFO_DIGESTS = "lifo's node:crypto signs with md5, sha1, sha256, sha384 and sha512";

/** The digest of sign()/verify(): null means "the key's default" (Ed25519 takes none). */
function oneShotDigest(algorithm: unknown): DigestAlgo | null {
	if (algorithm === null || algorithm === undefined) return null;
	if (typeof algorithm !== 'string') throw invalidArgType('algorithm', 'of type string', algorithm);
	const algo = normalizeDigest(algorithm);
	if (!algo) throw nodeError(TypeError, 'ERR_CRYPTO_INVALID_DIGEST', `Invalid digest: ${algorithm} (${LIFO_DIGESTS})`);
	return algo;
}

function streamDigest(algorithm: unknown): DigestAlgo {
	if (typeof algorithm !== 'string') throw invalidArgType('algorithm', 'of type string', algorithm);
	const algo = normalizeDigest(algorithm);
	if (!algo) throw nodeError(TypeError, 'ERR_CRYPTO_INVALID_DIGEST', `Invalid digest (${LIFO_DIGESTS})`);
	return algo;
}

function isOptionsObject(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !(v instanceof KeyObject) && !isBinary(v) && !isCryptoKey(v);
}

function sigOptions(input: unknown): SigOptions {
	if (!isOptionsObject(input)) return { dsaEncoding: 'der' };
	const { padding, saltLength, dsaEncoding } = input;
	if (padding !== undefined && !Number.isInteger(padding)) throw invalidArgValue('options.padding', padding);
	if (saltLength !== undefined && !Number.isInteger(saltLength)) throw invalidArgValue('options.saltLength', saltLength);
	if (dsaEncoding !== undefined && dsaEncoding !== 'der' && dsaEncoding !== 'ieee-p1363') {
		throw invalidArgValue('options.dsaEncoding', dsaEncoding);
	}
	return {
		padding: padding as number | undefined,
		saltLength: saltLength as number | undefined,
		dsaEncoding: (dsaEncoding as SigOptions['dsaEncoding']) ?? 'der',
	};
}

/** The key part of sign/verify's key argument: `{ key: KeyObject, ...options }` or anything createPrivateKey takes. */
function keyPart(input: unknown): unknown {
	if (isOptionsObject(input) && (input.key instanceof KeyObject || isCryptoKey(input.key))) return input.key;
	return input;
}

function invalidDigestForKey(): Error {
	return nodeError(Error, 'ERR_OSSL_INVALID_DIGEST', 'error:1C80007A:Provider routines::invalid digest');
}

/** The RSA padding of sign/verify: PKCS#1 v1.5 (also Node's "unset" value, -1) or PSS. */
function rsaPadding(padding: number | undefined): typeof RSA_PKCS1_PADDING | typeof RSA_PKCS1_PSS_PADDING {
	if (padding === undefined || padding === -1 || padding === RSA_PKCS1_PADDING) return RSA_PKCS1_PADDING;
	if (padding === RSA_PKCS1_PSS_PADDING) return padding;
	if (padding === RSA_X931_PADDING) throw unsupported('RSA X9.31 signatures (RSA_X931_PADDING)');
	if (padding === RSA_NO_PADDING) {
		throw nodeError(Error, 'ERR_OSSL_INVALID_PADDING_MODE', 'error:1C8000A8:Provider routines::invalid padding mode');
	}
	const reason = 'error:1C8000A5:Provider routines::illegal or unsupported padding mode';
	throw nodeError(Error, 'ERR_OSSL_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE', reason);
}

function encodeEcSig(sig: EcSignature, size: number, encoding: SigOptions['dsaEncoding']): Uint8Array {
	if (encoding === 'ieee-p1363') {
		const out = new Uint8Array(2 * size);
		out.set(bigToBytes(sig.r, size));
		out.set(bigToBytes(sig.s, size), size);
		return out;
	}
	return der.seq(der.uint(sig.r), der.uint(sig.s));
}

/** Decode an ECDSA signature; null when it is not exactly the canonical encoding (as OpenSSL). */
function decodeEcSig(bytes: Uint8Array, size: number, encoding: SigOptions['dsaEncoding']): EcSignature | null {
	if (encoding === 'ieee-p1363') {
		if (bytes.length !== 2 * size) return null;
		return { r: bytesToBig(bytes.subarray(0, size)), s: bytesToBig(bytes.subarray(size)) };
	}
	try {
		const [r, s, ...rest] = children(parseDer(bytes));
		if (rest.length) return null;
		const sig = { r: readUint(r), s: readUint(s) };
		const again = encodeEcSig(sig, size, 'der');
		if (again.length !== bytes.length || again.some((b, i) => b !== bytes[i])) return null;
		return sig;
	} catch {
		return null;
	}
}

function signWith(key: AsymKey, algo: DigestAlgo | null, data: Uint8Array, opts: SigOptions): Uint8Array {
	if (key.kind === 'ed25519') {
		if (algo !== null) throw invalidDigestForKey();
		return ed25519Sign(key.seed!, data);
	}
	const digest = algo ?? 'sha256';
	if (key.kind === 'ec') return encodeEcSig(ecdsaSign(key.curve, key.d!, digest, data), key.curve.size, opts.dsaEncoding);
	if (rsaPadding(opts.padding) === RSA_PKCS1_PADDING) return signPkcs1(key.priv!, digest, data);
	return signPss(key.priv!, digest, data, opts.saltLength ?? SALTLEN_MAX_SIGN);
}

function verifyWith(key: AsymKey, algo: DigestAlgo | null, data: Uint8Array, sig: Uint8Array, opts: SigOptions): boolean {
	if (key.kind === 'ed25519') {
		if (algo !== null) throw invalidDigestForKey();
		return ed25519Verify(key.pub, data, sig);
	}
	const digest = algo ?? 'sha256';
	if (key.kind === 'ec') {
		const decoded = decodeEcSig(sig, key.curve.size, opts.dsaEncoding);
		return decoded !== null && ecdsaVerify(key.curve, key.Q, digest, data, decoded);
	}
	if (rsaPadding(opts.padding) === RSA_PKCS1_PADDING) return verifyPkcs1(key.pub, digest, data, sig);
	return verifyPss(key.pub, digest, data, sig, opts.saltLength ?? SALTLEN_AUTO);
}

function dataBytes(data: unknown, name = 'data'): Uint8Array {
	if (typeof data === 'string' || isBinary(data)) return bytesOf(data as BinaryLike);
	throw invalidArgType(name, 'of type string or an instance of ArrayBuffer, Buffer, TypedArray, or DataView', data);
}

function signatureBytes(signature: unknown): Uint8Array {
	if (!ArrayBuffer.isView(signature)) throw invalidArgType('signature', 'an instance of Buffer, TypedArray, or DataView', signature);
	return bytesOf(signature);
}

function checkCallback(callback: unknown): void {
	if (callback !== undefined && typeof callback !== 'function') throw invalidArgType('callback', 'of type function', callback);
}

function signKeyRequired(key: unknown): void {
	if (key === undefined || key === null) throw nodeError(Error, 'ERR_CRYPTO_SIGN_KEY_REQUIRED', 'No key provided to sign');
}

// ── The callback forms on Web Crypto (crypto-subtle.ts) ──

interface SubtlePlan {
	/** The cache id of the imported key: its use, algorithm and (for RSA) hash. */
	id: string;
	importAlg: Algorithm | RsaHashedImportParams | EcKeyImportParams;
	params: Algorithm | RsaPssParams | EcdsaParams;
}

/**
 * How Web Crypto does this signature, or null when it can't do exactly what Node does (MD5,
 * paddings other than PKCS#1 v1.5 and PSS, PSS verification with automatic salt length, a key
 * too small for the digest or salt, a digest given for Ed25519): the JS code answers those,
 * errors included.
 */
function subtlePlan(key: AsymKey, algo: DigestAlgo | null, opts: SigOptions, use: 'sign' | 'verify'): SubtlePlan | null {
	if (key.kind === 'ed25519') {
		if (algo !== null) return null;
		return { id: `${use}:Ed25519`, importAlg: { name: 'Ed25519' }, params: { name: 'Ed25519' } };
	}
	const digest = algo ?? 'sha256';
	const hash = webCryptoHash(digest);
	if (!hash) return null;
	if (key.kind === 'ec') {
		return { id: `${use}:ECDSA:${key.curve.name}`, importAlg: { name: 'ECDSA', namedCurve: key.curve.name }, params: { name: 'ECDSA', hash } };
	}
	let padding: number;
	try {
		padding = rsaPadding(opts.padding);
	} catch {
		return null;
	}
	const hLen = DIGEST_LEN[digest];
	if (padding === RSA_PKCS1_PADDING) {
		// EMSA-PKCS1-v1_5 needs DigestInfo (at most 19 + hLen bytes) plus 11 bytes of padding.
		if (modulusBytes(key.pub) < hLen + 19 + 11) return null;
		return { id: `${use}:RSASSA-PKCS1-v1_5:${hash}`, importAlg: { name: 'RSASSA-PKCS1-v1_5', hash }, params: { name: 'RSASSA-PKCS1-v1_5' } };
	}
	const emLen = Math.ceil((bitLength(key.pub.n) - 1) / 8);
	const max = emLen - hLen - 2;
	const salt = opts.saltLength ?? (use === 'sign' ? SALTLEN_MAX_SIGN : SALTLEN_AUTO);
	let saltLength: number;
	if (salt === SALTLEN_DIGEST) saltLength = hLen;
	else if (salt === SALTLEN_MAX) saltLength = max;
	else if (use === 'sign' && salt === SALTLEN_MAX_SIGN) saltLength = max;
	else if (use === 'sign' && salt === SALTLEN_AUTO_DIGEST_MAX) saltLength = Math.min(hLen, max);
	else if (salt >= 0) saltLength = salt;
	else return null; // verification with automatic salt length (-2, -4), or an invalid value
	if (saltLength < 0 || emLen < hLen + saltLength + 2) return null;
	return { id: `${use}:RSA-PSS:${hash}`, importAlg: { name: 'RSA-PSS', hash }, params: { name: 'RSA-PSS', saltLength } };
}

function importFor(subtle: SubtleCrypto, owner: KeyObject, key: AsymKey, plan: SubtlePlan, use: 'sign' | 'verify'): Promise<CryptoKey> {
	return cachedKey(owner, plan.id, () => subtle.importKey('jwk', writeJwk(key, use === 'sign') as JsonWebKey, plan.importAlg, false, [use]));
}

function signViaSubtle(
	owner: KeyObject,
	key: AsymKey,
	algo: DigestAlgo | null,
	data: Uint8Array<ArrayBuffer>,
	opts: SigOptions,
): (() => Promise<Buffer>) | null {
	const subtle = subtleCrypto();
	const plan = subtle && subtlePlan(key, algo, opts, 'sign');
	if (!subtle || !plan) return null;
	return () =>
		importFor(subtle, owner, key, plan, 'sign')
			.then((cryptoKey) => subtle.sign(plan.params, cryptoKey, data))
			.then((result) => {
				let sig: Uint8Array = new Uint8Array(result);
				if (key.kind === 'ec') {
					// Web Crypto's ECDSA signature is r || s (IEEE P1363); Node's default is DER.
					const size = key.curve.size;
					if (sig.length !== 2 * size) throw new Error('Web Crypto returned an ECDSA signature of the wrong length');
					if (opts.dsaEncoding === 'der') {
					const rs = { r: bytesToBig(sig.subarray(0, size)), s: bytesToBig(sig.subarray(size)) };
					sig = encodeEcSig(rs, size, 'der');
				}
				}
				return encodeOutput(sig) as Buffer;
			});
}

function verifyViaSubtle(
	owner: KeyObject,
	key: AsymKey,
	algo: DigestAlgo | null,
	data: Uint8Array<ArrayBuffer>,
	sig: Uint8Array<ArrayBuffer>,
	opts: SigOptions,
): (() => Promise<boolean>) | null {
	const subtle = subtleCrypto();
	const plan = subtle && subtlePlan(key, algo, opts, 'verify');
	if (!subtle || !plan) return null;
	let signature = sig;
	if (key.kind === 'ec') {
		// Web Crypto takes r || s. A signature that doesn't decode, or whose r or s is out of
		// range, is false without any arithmetic: the JS code says so.
		const decoded = decodeEcSig(sig, key.curve.size, opts.dsaEncoding);
		const { n, size } = key.curve;
		if (!decoded || decoded.r < 1n || decoded.r >= n || decoded.s < 1n || decoded.s >= n) return null;
		signature = new Uint8Array(2 * size);
		signature.set(bigToBytes(decoded.r, size));
		signature.set(bigToBytes(decoded.s, size), size);
	} else if (key.kind === 'rsa' ? sig.length !== modulusBytes(key.pub) : sig.length !== 64) {
		return null; // a signature of the wrong length is false; the JS code says so
	}
	return () => importFor(subtle, owner, key, plan, 'verify').then((cryptoKey) => subtle.verify(plan.params, cryptoKey, signature, data));
}

export interface SignFunction {
	(algorithm: string | null | undefined, data: BinaryLike, key: unknown): Buffer;
	(algorithm: string | null | undefined, data: BinaryLike, key: unknown, callback: Callback<Buffer>): void;
}

export interface VerifyFunction {
	(algorithm: string | null | undefined, data: BinaryLike, key: unknown, signature: ArrayBufferView): boolean;
	(algorithm: string | null | undefined, data: BinaryLike, key: unknown, signature: ArrayBufferView, callback: Callback<boolean>): void;
}

/**
 * crypto.sign for a run. Without a callback it signs now in JS, as Node does synchronously. With
 * one it checks its arguments now (throwing as Node does), copies the data, and signs on Web
 * Crypto where it can; the pending signature keeps the run alive (`activity`).
 */
export function signFor(activity: ActivityTracker | undefined): SignFunction {
	return function sign(algorithm: string | null | undefined, data: BinaryLike, key: unknown, callback?: Callback<Buffer>): Buffer | void {
		checkCallback(callback);
		signKeyRequired(key);
		const algo = oneShotDigest(algorithm);
		const bytes = dataBytes(data);
		const opts = sigOptions(key);
		const owner = privateKeyFrom(keyPart(key));
		const material = asymmetricOf(owner, false);
		if (!callback) return encodeOutput(signWith(material, algo, bytes, opts)) as Buffer;
		const copy = bytes.slice();
		const viaJs = () => encodeOutput(signWith(material, algo, copy, opts)) as Buffer;
		runCallback(callback, activity, signViaSubtle(owner, material, algo, copy, opts), viaJs);
	} as SignFunction;
}

/** crypto.verify for a run; see signFor. */
export function verifyFor(activity: ActivityTracker | undefined): VerifyFunction {
	return function verify(
		algorithm: string | null | undefined,
		data: BinaryLike,
		key: unknown,
		signature: ArrayBufferView,
		callback?: Callback<boolean>,
	): boolean | void {
		checkCallback(callback);
		const algo = oneShotDigest(algorithm);
		const bytes = dataBytes(data);
		const opts = sigOptions(key);
		const owner = publicOrPrivateKeyFrom(keyPart(key));
		const material = publicPart(asymmetricOf(owner, true));
		const sig = signatureBytes(signature);
		if (!callback) return verifyWith(material, algo, bytes, sig, opts);
		const dataCopy = bytes.slice();
		const sigCopy = sig.slice();
		const viaJs = () => verifyWith(material, algo, dataCopy, sigCopy, opts);
		runCallback(callback, activity, verifyViaSubtle(owner, material, algo, dataCopy, sigCopy, opts), viaJs);
	} as VerifyFunction;
}

/** The module-level sign and verify, for code outside a box run (no pending-work tracking). */
export const sign: SignFunction = signFor(undefined);
export const verify: VerifyFunction = verifyFor(undefined);

function invalidState(): Error {
	return nodeError(Error, 'ERR_CRYPTO_INVALID_STATE', 'Not initialised');
}

function unsupportedOperation(): Error {
	return nodeError(Error, 'ERR_CRYPTO_UNSUPPORTED_OPERATION', 'Unsupported crypto operation');
}

/** Shared by Sign and Verify: buffered input with update() and the writable-stream surface. */
class SignatureStream extends EventEmitter {
	protected chunks: Uint8Array[] | null = [];
	writable = true;

	constructor(protected algo: DigestAlgo) {
		super();
	}

	update(data: BinaryLike, inputEncoding?: string): this {
		if (!this.chunks) throw invalidState();
		if (typeof data === 'string') this.chunks.push(bytesOf(data, inputEncoding).slice());
		else if (ArrayBuffer.isView(data)) this.chunks.push(bytesOf(data).slice());
		else throw invalidArgType('data', 'of type string or an instance of Buffer, TypedArray, or DataView', data);
		return this;
	}

	write(chunk: BinaryLike, encoding?: string | (() => void), cb?: () => void): boolean {
		this.update(chunk, typeof encoding === 'string' ? encoding : undefined);
		const done = typeof encoding === 'function' ? encoding : cb;
		if (done) queueMicrotask(done);
		return true;
	}

	end(chunk?: BinaryLike | (() => void), encoding?: string | (() => void), cb?: () => void): this {
		if (chunk !== undefined && chunk !== null && typeof chunk !== 'function') this.update(chunk, typeof encoding === 'string' ? encoding : undefined);
		const done = [chunk, encoding, cb].find((f) => typeof f === 'function') as (() => void) | undefined;
		this.writable = false;
		queueMicrotask(() => {
			this.emit('finish');
			done?.();
		});
		return this;
	}

	/** The buffered input; the object cannot be used again after this, as in Node. */
	protected take(): Uint8Array {
		if (!this.chunks) throw invalidState();
		let total = 0;
		for (const c of this.chunks) total += c.length;
		const out = new Uint8Array(total);
		let o = 0;
		for (const c of this.chunks) {
			out.set(c, o);
			o += c.length;
		}
		this.chunks = null;
		return out;
	}
}

class Sign extends SignatureStream {
	sign(privateKey: unknown, outputEncoding?: string): Buffer | string {
		if (!this.chunks) throw invalidState();
		signKeyRequired(privateKey);
		const opts = sigOptions(privateKey);
		const material = asymmetricOf(privateKeyFrom(keyPart(privateKey)), false);
		if (material.kind === 'ed25519') throw unsupportedOperation();
		return encodeOutput(signWith(material, this.algo, this.take(), opts), outputEncoding);
	}
}

class Verify extends SignatureStream {
	verify(publicKey: unknown, signature: string | ArrayBufferView, signatureEncoding?: string): boolean {
		if (!this.chunks) throw invalidState();
		const opts = sigOptions(publicKey);
		const material = publicPart(asymmetricOf(publicOrPrivateKeyFrom(keyPart(publicKey)), true));
		if (material.kind === 'ed25519') throw unsupportedOperation();
		const sig = typeof signature === 'string' ? bytesOf(signature, signatureEncoding) : signatureBytes(signature);
		return verifyWith(material, this.algo, this.take(), sig, opts);
	}
}

export function createSign(algorithm: string, _options?: unknown): Sign {
	return new Sign(streamDigest(algorithm));
}

export function createVerify(algorithm: string, _options?: unknown): Verify {
	return new Verify(streamDigest(algorithm));
}
