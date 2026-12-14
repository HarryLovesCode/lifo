/**
 * Small helpers shared by the crypto shim's key and signature modules: Node-style coded errors,
 * byte conversions and BigInt modular arithmetic.
 *
 * None of the BigInt arithmetic here is constant-time. It is correct, not side-channel hardened.
 */
import { Buffer } from './buffer.js';

// ── Errors ──

type ErrorCtor = new (message: string) => Error;

/** An error shaped like Node's internal ones: `code` set, and "Name [CODE]" in the stack's first line. */
export function nodeError(Ctor: ErrorCtor, code: string, message: string): Error {
	const err = new Ctor(message);
	Object.defineProperty(err, 'code', { value: code, enumerable: true, writable: true, configurable: true });
	return err;
}

/** How Node's ERR_INVALID_ARG_TYPE describes the value it got ("Received type number (5)"). */
export function describeReceived(v: unknown): string {
	if (v === undefined || v === null) return `Received ${v}`;
	if (typeof v === 'function') return `Received function ${(v as { name?: string }).name || '<anonymous>'}`;
	if (typeof v === 'object') {
		const name = (v as { constructor?: { name?: string } }).constructor?.name;
		return name ? `Received an instance of ${name}` : 'Received [Object: null prototype]';
	}
	let shown: string;
	if (typeof v === 'string') shown = `'${v.length > 28 ? v.slice(0, 25) + '...' : v}'`;
	else if (typeof v === 'bigint') shown = `${v}n`;
	else shown = String(v);
	return `Received type ${typeof v} (${shown})`;
}

function inspectValue(v: unknown): string {
	return typeof v === 'string' ? `'${v}'` : typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v);
}

export function invalidArgType(name: string, expected: string, actual: unknown): Error {
	const what = name.includes('.') ? `"${name}" property` : `"${name}" argument`;
	return nodeError(TypeError, 'ERR_INVALID_ARG_TYPE', `The ${what} must be ${expected}. ${describeReceived(actual)}`);
}

export function invalidArgValue(name: string, value: unknown, reason = 'is invalid'): Error {
	return nodeError(TypeError, 'ERR_INVALID_ARG_VALUE', `The property '${name}' ${reason}. Received ${inspectValue(value)}`);
}

/** Thrown for what lifo's crypto deliberately does not implement, so nothing returns a wrong result. */
export function unsupported(what: string): Error {
	return nodeError(Error, 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM', `${what} is not supported by lifo's node:crypto`);
}

/** OpenSSL's "could not decode this key" error, as Node surfaces it. */
export function decoderUnsupported(): Error {
	return nodeError(Error, 'ERR_OSSL_UNSUPPORTED', 'error:1E08010C:DECODER routines::unsupported');
}

// ── Bytes ──

export type BinaryLike = string | ArrayBuffer | ArrayBufferView;

export function isBinary(v: unknown): v is ArrayBuffer | ArrayBufferView {
	return v instanceof ArrayBuffer || ArrayBuffer.isView(v);
}

/** A view of (not a copy of) the bytes of an ArrayBuffer or view; strings are encoded. */
export function bytesOf(data: BinaryLike, encoding?: string): Uint8Array {
	if (typeof data === 'string') return new Uint8Array(Buffer.from(data, (encoding || 'utf8') as never));
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
	return diff === 0;
}

export function b64urlEncode(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

/** Strict base64url decoding (JWK members); null for anything that is not base64url. */
export function b64urlDecode(s: string): Uint8Array | null {
	if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
	return new Uint8Array(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
}

/** Encode bytes as Node's Buffer#toString would, or return a Buffer when no encoding is given. */
export function encodeOutput(bytes: Uint8Array, encoding?: string): Buffer | string {
	const buf = Buffer.from(bytes);
	if (encoding === undefined || encoding === 'buffer') return buf;
	if (encoding === 'base64url') return b64urlEncode(bytes);
	return buf.toString(encoding as never);
}

// ── BigInt arithmetic ──

export function bytesToBig(bytes: Uint8Array): bigint {
	let hex = '';
	for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
	return hex ? BigInt('0x' + hex) : 0n;
}

/** Big-endian bytes of a non-negative integer: minimal length, or left-padded to `len`. */
export function bigToBytes(n: bigint, len?: number): Uint8Array {
	if (n < 0n) throw new RangeError('negative integer');
	let hex = n.toString(16);
	if (hex.length % 2) hex = '0' + hex;
	if (len !== undefined) {
		if (hex.length > len * 2) throw new RangeError('integer too large');
		hex = hex.padStart(len * 2, '0');
	}
	const out = new Uint8Array(hex.length / 2);
	for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	return out;
}

export function bitLength(n: bigint): number {
	return n === 0n ? 0 : n.toString(2).length;
}

export function mod(a: bigint, m: bigint): bigint {
	const r = a % m;
	return r < 0n ? r + m : r;
}

export function modPow(base: bigint, exp: bigint, m: bigint): bigint {
	if (m === 1n) return 0n;
	let result = 1n;
	let b = mod(base, m);
	let e = exp;
	while (e > 0n) {
		if (e & 1n) result = (result * b) % m;
		e >>= 1n;
		b = (b * b) % m;
	}
	return result;
}

/** Inverse of a modulo m (extended Euclid). Throws if none exists. */
export function modInv(a: bigint, m: bigint): bigint {
	let [oldR, r] = [mod(a, m), m];
	let [oldS, s] = [1n, 0n];
	while (r !== 0n) {
		const q = oldR / r;
		[oldR, r] = [r, oldR - q * r];
		[oldS, s] = [s, oldS - q * s];
	}
	if (oldR !== 1n) throw new RangeError('not invertible');
	return mod(oldS, m);
}
