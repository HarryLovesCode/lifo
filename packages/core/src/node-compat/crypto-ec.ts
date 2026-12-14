/**
 * ECDSA on the NIST prime curves P-256, P-384 and P-521 (FIPS 186-4), on BigInt, with nonces from
 * RFC 6979 (deterministic, HMAC-DRBG), so no signature depends on the quality of a random source.
 * Not constant-time: scalar multiplication and inversion leak timing. Correct, not side-channel hardened.
 */
import { concatBytes, digestBytes, DIGEST_LEN, hmac, type DigestAlgo } from './crypto-hash.js';
import { bigToBytes, bitLength, bytesToBig, mod, modInv, modPow } from './crypto-util.js';

export type CurveName = 'P-256' | 'P-384' | 'P-521';

export interface Curve {
	name: CurveName;
	/** OpenSSL's name, which Node reports as asymmetricKeyDetails.namedCurve. */
	opensslName: string;
	oid: string;
	p: bigint;
	a: bigint;
	b: bigint;
	gx: bigint;
	gy: bigint;
	n: bigint;
	/** Field element size in bytes. */
	size: number;
}

const h = (s: string) => BigInt('0x' + s.replace(/\s+/g, ''));

function curve(name: CurveName, opensslName: string, oid: string, p: bigint, b: bigint, gx: bigint, gy: bigint, n: bigint): Curve {
	return { name, opensslName, oid, p, a: p - 3n, b, gx, gy, n, size: Math.ceil(bitLength(p) / 8) };
}

export const CURVES: Record<CurveName, Curve> = {
	'P-256': curve(
		'P-256',
		'prime256v1',
		'1.2.840.10045.3.1.7',
		h('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff'),
		h('5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b'),
		h('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'),
		h('4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'),
		h('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
	),
	'P-384': curve(
		'P-384',
		'secp384r1',
		'1.3.132.0.34',
		h('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff'),
		h('b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef'),
		h('aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7'),
		h('3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f'),
		h('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
	),
	'P-521': curve(
		'P-521',
		'secp521r1',
		'1.3.132.0.35',
		(1n << 521n) - 1n,
		h(`0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf
			 073573df883d2c34f1ef451fd46b503f00`),
		h(`00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8
			 de3348b3c1856a429bf97e7e31c2e5bd66`),
		h(`011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad07
			 61353c7086a272c24088be94769fd16650`),
		h('01' + 'f'.repeat(65) + 'a51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409'),
	),
};

export function curveByOid(oid: string): Curve | undefined {
	return Object.values(CURVES).find((c) => c.oid === oid);
}

export interface Point {
	x: bigint;
	y: bigint;
}

/** Jacobian coordinates (X/Z², Y/Z³); Z = 0 is the point at infinity. */
type Jac = [bigint, bigint, bigint];
const INF: Jac = [1n, 1n, 0n];

function jDouble(c: Curve, [X, Y, Z]: Jac): Jac {
	const p = c.p;
	if (Z === 0n || Y === 0n) return INF;
	// dbl-2001-b, for a = -3.
	const delta = (Z * Z) % p;
	const gamma = (Y * Y) % p;
	const beta = (X * gamma) % p;
	const alpha = mod(3n * (X - delta) * (X + delta), p);
	const X3 = mod(alpha * alpha - 8n * beta, p);
	const Z3 = mod((Y + Z) * (Y + Z) - gamma - delta, p);
	const Y3 = mod(alpha * (4n * beta - X3) - 8n * gamma * gamma, p);
	return [X3, Y3, Z3];
}

function jAdd(c: Curve, P: Jac, Q: Jac): Jac {
	const p = c.p;
	const [X1, Y1, Z1] = P;
	const [X2, Y2, Z2] = Q;
	if (Z1 === 0n) return Q;
	if (Z2 === 0n) return P;
	const Z1Z1 = (Z1 * Z1) % p;
	const Z2Z2 = (Z2 * Z2) % p;
	const U1 = (X1 * Z2Z2) % p;
	const U2 = (X2 * Z1Z1) % p;
	const S1 = (Y1 * Z2 * Z2Z2) % p;
	const S2 = (Y2 * Z1 * Z1Z1) % p;
	if (U1 === U2) return S1 === S2 ? jDouble(c, P) : INF;
	const H = mod(U2 - U1, p);
	const R = mod(S2 - S1, p);
	const H2 = (H * H) % p;
	const H3 = (H * H2) % p;
	const U1H2 = (U1 * H2) % p;
	const X3 = mod(R * R - H3 - 2n * U1H2, p);
	const Y3 = mod(R * (U1H2 - X3) - S1 * H3, p);
	const Z3 = (H * Z1 * Z2) % p;
	return [X3, Y3, Z3];
}

function jMul(c: Curve, P: Jac, k: bigint): Jac {
	let R = INF;
	for (let i = bitLength(k) - 1; i >= 0; i--) {
		R = jDouble(c, R);
		if ((k >> BigInt(i)) & 1n) R = jAdd(c, R, P);
	}
	return R;
}

function toAffine(c: Curve, [X, Y, Z]: Jac): Point | null {
	if (Z === 0n) return null;
	const zi = modInv(Z, c.p);
	const zi2 = (zi * zi) % c.p;
	return { x: (X * zi2) % c.p, y: (Y * zi2 * zi) % c.p };
}

const jac = (P: Point): Jac => [P.x, P.y, 1n];

export function isOnCurve(c: Curve, P: Point): boolean {
	if (P.x < 0n || P.x >= c.p || P.y < 0n || P.y >= c.p) return false;
	return mod(P.y * P.y - (P.x * P.x * P.x + c.a * P.x + c.b), c.p) === 0n;
}

export function mulG(c: Curve, k: bigint): Point | null {
	return toAffine(c, jMul(c, [c.gx, c.gy, 1n], k));
}

export function publicFromPrivate(c: Curve, d: bigint): Point {
	const P = mulG(c, d);
	if (!P) throw new RangeError('invalid EC private key');
	return P;
}

/** SEC1 point encoding: 04 || X || Y, or 02/03 || X when compressed. */
export function encodePoint(c: Curve, P: Point, compressed = false): Uint8Array {
	if (compressed) return concatBytes([new Uint8Array([P.y & 1n ? 3 : 2]), bigToBytes(P.x, c.size)]);
	return concatBytes([new Uint8Array([4]), bigToBytes(P.x, c.size), bigToBytes(P.y, c.size)]);
}

/** Decode a SEC1 point and check it is on the curve; null if it is not a valid point. */
export function decodePoint(c: Curve, bytes: Uint8Array): { point: Point; compressed: boolean } | null {
	if (bytes.length === 1 + 2 * c.size && bytes[0] === 4) {
		const P = { x: bytesToBig(bytes.subarray(1, 1 + c.size)), y: bytesToBig(bytes.subarray(1 + c.size)) };
		return isOnCurve(c, P) ? { point: P, compressed: false } : null;
	}
	if (bytes.length === 1 + c.size && (bytes[0] === 2 || bytes[0] === 3)) {
		const x = bytesToBig(bytes.subarray(1));
		if (x >= c.p) return null;
		const rhs = mod(x * x * x + c.a * x + c.b, c.p);
		// All three primes are 3 mod 4, so a square root is rhs^((p+1)/4).
		let y = modPow(rhs, (c.p + 1n) / 4n, c.p);
		if ((y * y) % c.p !== rhs) return null;
		if ((y & 1n) !== BigInt(bytes[0] & 1)) y = c.p - y;
		return { point: { x, y }, compressed: true };
	}
	return null;
}

/** The leftmost bits of a digest as an integer, as long as the group order (SEC1 §4.1.3 step 5). */
function bits2int(c: Curve, bytes: Uint8Array): bigint {
	const x = bytesToBig(bytes);
	const excess = bytes.length * 8 - bitLength(c.n);
	return excess > 0 ? x >> BigInt(excess) : x;
}

/** RFC 6979 §3.2: the nonce candidates for this key and digest, in order. */
function* rfc6979Nonces(c: Curve, algo: DigestAlgo, d: bigint, hashBytes: Uint8Array): Generator<bigint> {
	const rlen = Math.ceil(bitLength(c.n) / 8);
	const qlen = bitLength(c.n);
	const hlen = DIGEST_LEN[algo];
	const x = bigToBytes(d, rlen);
	const h1 = bigToBytes(mod(bits2int(c, hashBytes), c.n), rlen);
	let V: Uint8Array = new Uint8Array(hlen).fill(1);
	let K: Uint8Array = new Uint8Array(hlen);
	K = hmac(algo, K, concatBytes([V, new Uint8Array([0]), x, h1]));
	V = hmac(algo, K, V);
	K = hmac(algo, K, concatBytes([V, new Uint8Array([1]), x, h1]));
	V = hmac(algo, K, V);
	for (;;) {
		const T: Uint8Array[] = [];
		let tlen = 0;
		while (tlen < qlen) {
			V = hmac(algo, K, V);
			T.push(V);
			tlen += V.length * 8;
		}
		const k = bits2int(c, concatBytes(T));
		if (k >= 1n && k < c.n) yield k;
		K = hmac(algo, K, concatBytes([V, new Uint8Array([0])]));
		V = hmac(algo, K, V);
	}
}

export interface EcSignature {
	r: bigint;
	s: bigint;
}

export function ecdsaSign(c: Curve, d: bigint, algo: DigestAlgo, data: Uint8Array): EcSignature {
	const hashBytes = digestBytes(algo, data);
	const e = bits2int(c, hashBytes);
	for (const k of rfc6979Nonces(c, algo, d, hashBytes)) {
		const R = mulG(c, k);
		if (!R) continue;
		const r = R.x % c.n;
		if (r === 0n) continue;
		const s = mod(modInv(k, c.n) * (e + r * d), c.n);
		if (s === 0n) continue;
		return { r, s };
	}
	throw new Error('unreachable');
}

export function ecdsaVerify(c: Curve, Q: Point, algo: DigestAlgo, data: Uint8Array, { r, s }: EcSignature): boolean {
	if (r < 1n || r >= c.n || s < 1n || s >= c.n) return false;
	const e = bits2int(c, digestBytes(algo, data));
	const w = modInv(s, c.n);
	const u1 = mod(e * w, c.n);
	const u2 = mod(r * w, c.n);
	const X = toAffine(c, jAdd(c, jMul(c, [c.gx, c.gy, 1n], u1), jMul(c, jac(Q), u2)));
	if (!X) return false;
	return X.x % c.n === r;
}
