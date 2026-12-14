/**
 * Ed25519 (RFC 8032) on BigInt, with SHA-512 from crypto-hash.ts. Verification is cofactorless and
 * compares the encoding of [S]B - [k]A with R, as OpenSSL (and so Node) does.
 * Not constant-time. Correct, not side-channel hardened.
 */
import { concatBytes, sha512sync } from './crypto-hash.js';
import { equalBytes, mod, modInv, modPow } from './crypto-util.js';

const P = (1n << 255n) - 19n;
/** The order of the base point. */
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = mod(-121665n * modInv(121666n, P), P);
const D2 = (2n * D) % P;
const SQRT_M1 = modPow(2n, (P - 1n) / 4n, P);

/** Extended coordinates: x = X/Z, y = Y/Z, x*y = T/Z. */
type Ext = [bigint, bigint, bigint, bigint];

const BY = mod(4n * modInv(5n, P), P);
const BX = recoverX(BY, 0)!;
const BASE: Ext = [BX, BY, 1n, (BX * BY) % P];
const ZERO: Ext = [0n, 1n, 1n, 0n];

/**
 * The x of the point with this y and x's sign bit. As OpenSSL (and so Node) decodes public keys,
 * not as strictly as RFC 8032: y >= p is taken mod p, and x = 0 with the sign bit set is 0.
 */
function recoverX(y: bigint, sign: number): bigint | null {
	y %= P;
	const y2 = (y * y) % P;
	const u = mod(y2 - 1n, P);
	const v = mod(D * y2 + 1n, P);
	const x2 = (u * modInv(v, P)) % P;
	if (x2 === 0n) return 0n;
	let x = modPow(x2, (P + 3n) / 8n, P);
	if ((x * x) % P !== x2) x = (x * SQRT_M1) % P;
	if ((x * x) % P !== x2) return null;
	if (Number(x & 1n) !== sign) x = P - x;
	return x;
}

/** add-2008-hwcd-3 (a = -1), complete, so it doubles too. */
function add([X1, Y1, Z1, T1]: Ext, [X2, Y2, Z2, T2]: Ext): Ext {
	const A = mod((Y1 - X1) * (Y2 - X2), P);
	const B = ((Y1 + X1) * (Y2 + X2)) % P;
	const C = (T1 * D2 * T2) % P;
	const Dd = (2n * Z1 * Z2) % P;
	const E = mod(B - A, P);
	const F = mod(Dd - C, P);
	const G = (Dd + C) % P;
	const H = (B + A) % P;
	return [(E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P];
}

function mul(Pt: Ext, k: bigint): Ext {
	let R = ZERO;
	let Q = Pt;
	for (let e = k; e > 0n; e >>= 1n) {
		if (e & 1n) R = add(R, Q);
		Q = add(Q, Q);
	}
	return R;
}

function leToBig(b: Uint8Array): bigint {
	let n = 0n;
	for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
	return n;
}

function bigToLe(n: bigint, len: number): Uint8Array {
	const out = new Uint8Array(len);
	for (let i = 0; i < len; i++, n >>= 8n) out[i] = Number(n & 0xffn);
	return out;
}

function encode([X, Y, Z]: Ext): Uint8Array {
	const zi = modInv(Z, P);
	const x = (X * zi) % P;
	const y = (Y * zi) % P;
	const out = bigToLe(y, 32);
	if (x & 1n) out[31] |= 0x80;
	return out;
}

function decode(bytes: Uint8Array): Ext | null {
	if (bytes.length !== 32) return null;
	const sign = bytes[31] >> 7;
	const yb = bytes.slice();
	yb[31] &= 0x7f;
	const y = leToBig(yb) % P;
	const x = recoverX(y, sign);
	if (x === null) return null;
	return [x, y, 1n, (x * y) % P];
}

function expandSeed(seed: Uint8Array): { a: bigint; prefix: Uint8Array } {
	const h = sha512sync(seed);
	const a = h.slice(0, 32);
	a[0] &= 248;
	a[31] &= 127;
	a[31] |= 64;
	return { a: leToBig(a), prefix: h.subarray(32) };
}

/** The 32-byte public key of a 32-byte private key (seed). */
export function ed25519PublicKey(seed: Uint8Array): Uint8Array {
	return encode(mul(BASE, expandSeed(seed).a));
}

/** A 64-byte signature of `data` with the private key `seed` (RFC 8032 §5.1.6). */
export function ed25519Sign(seed: Uint8Array, data: Uint8Array): Uint8Array {
	const { a, prefix } = expandSeed(seed);
	const A = encode(mul(BASE, a));
	const r = mod(leToBig(sha512sync(concatBytes([prefix, data]))), L);
	const R = encode(mul(BASE, r));
	const k = mod(leToBig(sha512sync(concatBytes([R, A, data]))), L);
	const S = mod(r + k * a, L);
	return concatBytes([R, bigToLe(S, 32)]);
}

export function ed25519Verify(pub: Uint8Array, data: Uint8Array, sig: Uint8Array): boolean {
	if (sig.length !== 64 || pub.length !== 32) return false;
	const S = leToBig(sig.subarray(32));
	if (S >= L) return false;
	const A = decode(pub);
	if (!A) return false;
	const R = sig.subarray(0, 32);
	const k = mod(leToBig(sha512sync(concatBytes([R, pub, data]))), L);
	const negA: Ext = [mod(-A[0], P), A[1], A[2], mod(-A[3], P)];
	const check = encode(add(mul(BASE, S), mul(negA, k)));
	return equalBytes(check, R);
}
