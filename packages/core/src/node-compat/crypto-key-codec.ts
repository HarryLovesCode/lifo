/**
 * Asymmetric key material and its encodings: PKCS#1, PKCS#8, SPKI, SEC1, X.509 (read only) and JWK,
 * byte-compatible with what Node (OpenSSL 3) reads and writes. Supported key types are RSA, EC on
 * P-256/P-384/P-521 and Ed25519; every other key type is refused with a clear error.
 */
import { children, der, DerError, expectTag, parseDer, readBitString, readOid, readUint, TAG, type Der } from './crypto-asn1.js';
import { CURVES, curveByOid, decodePoint, encodePoint, isOnCurve, publicFromPrivate, type Curve, type Point } from './crypto-ec.js';
import { ed25519PublicKey } from './crypto-ed25519.js';
import type { RsaPrivate, RsaPublic } from './crypto-rsa.js';
import {
	b64urlDecode,
	b64urlEncode,
	bigToBytes,
	bitLength,
	bytesToBig,
	invalidArgType,
	invalidArgValue,
	nodeError,
	unsupported,
} from './crypto-util.js';

export type AsymKey =
	| { kind: 'rsa'; pub: RsaPublic; priv?: RsaPrivate }
	/**
	 * `compressed`: the point arrived compressed, and OpenSSL writes it back that way. `omitPublic`:
	 * the private key arrived without its optional public key, and OpenSSL writes it back without.
	 */
	| { kind: 'ec'; curve: Curve; Q: Point; d?: bigint; compressed: boolean; omitPublic?: boolean }
	| { kind: 'ed25519'; pub: Uint8Array; seed?: Uint8Array };

const OID = {
	rsaEncryption: '1.2.840.113549.1.1.1',
	rsassaPss: '1.2.840.113549.1.1.10',
	ecPublicKey: '1.2.840.10045.2.1',
	ed25519: '1.3.101.112',
	ed448: '1.3.101.113',
	x25519: '1.3.101.110',
	x448: '1.3.101.111',
	dsa: '1.2.840.10040.4.1',
	dh: '1.2.840.113549.1.3.1',
	secp256k1: '1.3.132.0.10',
} as const;

const UNSUPPORTED_ALGS: Record<string, string> = {
	[OID.rsassaPss]: 'RSA-PSS (id-RSASSA-PSS) keys',
	[OID.ed448]: 'Ed448 keys',
	[OID.x25519]: 'X25519 keys',
	[OID.x448]: 'X448 keys',
	[OID.dsa]: 'DSA keys',
	[OID.dh]: 'DH keys',
};

/** A structurally bad key encoding: the caller reports it as Node's decoder error. */
class BadKey extends Error {}
function bad(msg: string): never {
	throw new BadKey(msg);
}

export function isDecodeError(e: unknown): boolean {
	return e instanceof DerError || e instanceof BadKey;
}

export function asymmetricKeyDetails(k: AsymKey): Record<string, unknown> {
	if (k.kind === 'rsa') return { modulusLength: bitLength(k.pub.n), publicExponent: k.pub.e };
	if (k.kind === 'ec') return { namedCurve: k.curve.opensslName };
	return {};
}

export function isPrivate(k: AsymKey): boolean {
	return k.kind === 'rsa' ? !!k.priv : k.kind === 'ec' ? k.d !== undefined : !!k.seed;
}

/** The public half of a key. */
export function publicPart(k: AsymKey): AsymKey {
	if (k.kind === 'rsa') return { kind: 'rsa', pub: k.pub };
	if (k.kind === 'ec') return { kind: 'ec', curve: k.curve, Q: k.Q, compressed: k.compressed };
	return { kind: 'ed25519', pub: k.pub };
}

// ── Building keys from material (validated) ──

function ecCurveOf(oid: string): Curve {
	const c = curveByOid(oid);
	if (c) return c;
	if (oid === OID.secp256k1) throw unsupported('EC keys on secp256k1');
	throw unsupported(`EC keys on the curve with OID ${oid}`);
}

function ecPrivate(curve: Curve, d: bigint, compressed = false, omitPublic = false): AsymKey {
	if (d < 1n || d >= curve.n) bad('EC private key out of range');
	return { kind: 'ec', curve, Q: publicFromPrivate(curve, d), d, compressed, omitPublic };
}

function ed25519Private(seed: Uint8Array): AsymKey {
	if (seed.length !== 32) bad('Ed25519 private key must be 32 bytes');
	return { kind: 'ed25519', pub: ed25519PublicKey(seed), seed: seed.slice() };
}

// ── DER readers ──

export function readPkcs1Public(bytes: Uint8Array): AsymKey {
	const [n, e, ...rest] = children(parseDer(bytes));
	if (rest.length) bad('extra fields in RSAPublicKey');
	return { kind: 'rsa', pub: { n: readUint(n), e: readUint(e) } };
}

export function readPkcs1Private(bytes: Uint8Array): AsymKey {
	const f = children(parseDer(bytes));
	const version = readUint(f[0]);
	if (version === 1n) throw unsupported('Multi-prime RSA keys');
	if (version !== 0n || f.length !== 9) bad('bad RSAPrivateKey');
	const [n, e, d, p, q, dp, dq, qi] = f.slice(1).map((x) => readUint(x));
	if (n === 0n || p === 0n || q === 0n) bad('bad RSAPrivateKey');
	return { kind: 'rsa', pub: { n, e }, priv: { n, e, d, p, q, dp, dq, qi } };
}

/** SEC1 ECPrivateKey; `outerCurve` is the curve named by a PKCS#8 wrapper. */
export function readSec1(bytes: Uint8Array, outerCurve?: Curve): AsymKey {
	const f = children(parseDer(bytes));
	if (readUint(f[0]) !== 1n) bad('bad ECPrivateKey version');
	const dBytes = expectTag(f[1], TAG.OCTET_STRING).value;
	let curve = outerCurve;
	let pubBytes: Uint8Array | undefined;
	for (const el of f.slice(2)) {
		if (el.tag === 0xa0) {
			const [params, ...more] = children(el, 0xa0);
			if (more.length) bad('bad ECParameters');
			if (params.tag !== TAG.OID) throw unsupported('EC keys with explicit curve parameters');
			const c = ecCurveOf(readOid(params));
			if (curve && c !== curve) bad('curve mismatch');
			curve = c;
		} else if (el.tag === 0xa1) {
			const [bits, ...more] = children(el, 0xa1);
			if (more.length) bad('bad EC public key');
			pubBytes = readBitString(bits);
		} else bad('unexpected field in ECPrivateKey');
	}
	if (!curve) bad('EC private key names no curve');
	if (dBytes.length === 0 || dBytes.length > curve.size) bad('bad EC private key length');
	let compressed = false;
	if (pubBytes) {
		const decoded = decodePoint(curve, pubBytes);
		if (!decoded) bad('EC public key is not on the curve');
		compressed = decoded.compressed;
	}
	return ecPrivate(curve, bytesToBig(dBytes), compressed, !pubBytes);
}

function algorithm(el: Der): { oid: string; params?: Der } {
	const [oid, params, ...rest] = children(el);
	if (rest.length) bad('bad AlgorithmIdentifier');
	return { oid: readOid(oid), params };
}

function checkKnownAlgorithm(oid: string): void {
	if (UNSUPPORTED_ALGS[oid]) throw unsupported(UNSUPPORTED_ALGS[oid]);
	if (oid !== OID.rsaEncryption && oid !== OID.ecPublicKey && oid !== OID.ed25519) bad(`unknown key algorithm ${oid}`);
}

function ecParamsCurve(params: Der | undefined): Curve {
	if (!params) bad('EC key without curve parameters');
	if (params.tag !== TAG.OID) throw unsupported('EC keys with explicit curve parameters');
	return ecCurveOf(readOid(params));
}

export function readSpki(bytes: Uint8Array): AsymKey {
	const [algId, bits, ...rest] = children(parseDer(bytes));
	if (rest.length) bad('extra fields in SubjectPublicKeyInfo');
	const { oid, params } = algorithm(algId);
	checkKnownAlgorithm(oid);
	const key = readBitString(bits);
	if (oid === OID.rsaEncryption) return readPkcs1Public(key);
	if (oid === OID.ecPublicKey) {
		const curve = ecParamsCurve(params);
		const decoded = decodePoint(curve, key);
		if (!decoded) bad('EC public key is not on the curve');
		return { kind: 'ec', curve, Q: decoded.point, compressed: decoded.compressed };
	}
	if (params) bad('Ed25519 algorithm takes no parameters');
	// As OpenSSL, take any 32 bytes; a key that is not a curve point just never verifies.
	if (key.length !== 32) bad('Ed25519 public key must be 32 bytes');
	return { kind: 'ed25519', pub: key.slice() };
}

export function readPkcs8(bytes: Uint8Array): AsymKey {
	const f = children(parseDer(bytes));
	const version = readUint(f[0]);
	if (version !== 0n && version !== 1n) bad('bad PrivateKeyInfo version');
	const { oid, params } = algorithm(f[1]);
	checkKnownAlgorithm(oid);
	const inner = expectTag(f[2], TAG.OCTET_STRING).value;
	for (const el of f.slice(3)) if (el.tag !== 0xa0 && el.tag !== 0x81 && el.tag !== 0xa1) bad('unexpected field in PrivateKeyInfo');
	if (oid === OID.rsaEncryption) return readPkcs1Private(inner);
	if (oid === OID.ecPublicKey) return readSec1(inner, ecParamsCurve(params));
	if (params) bad('Ed25519 algorithm takes no parameters');
	return ed25519Private(expectTag(parseDer(inner), TAG.OCTET_STRING).value);
}

/** The SubjectPublicKeyInfo of an X.509 certificate (createPublicKey takes certificates). */
export function readCertificate(bytes: Uint8Array): AsymKey {
	const [tbs] = children(parseDer(bytes));
	const f = children(tbs);
	// [0] version is optional; then serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo.
	const start = f[0]?.tag === 0xa0 ? 1 : 0;
	const spki = f[start + 5];
	if (!spki) bad('truncated certificate');
	return readSpki(spki.raw);
}

// ── DER writers ──

const rsaAlgId = () => der.seq(der.oid(OID.rsaEncryption), der.null());
const ecAlgId = (c: Curve) => der.seq(der.oid(OID.ecPublicKey), der.oid(c.oid));
const edAlgId = () => der.seq(der.oid(OID.ed25519));

export function writePkcs1Public(k: AsymKey): Uint8Array {
	if (k.kind !== 'rsa') throw new Error('not an RSA key');
	return der.seq(der.uint(k.pub.n), der.uint(k.pub.e));
}

export function writePkcs1Private(k: AsymKey): Uint8Array {
	if (k.kind !== 'rsa' || !k.priv) throw new Error('not an RSA private key');
	const p = k.priv;
	return der.seq(der.uint(0n), ...[p.n, p.e, p.d, p.p, p.q, p.dp, p.dq, p.qi].map((x) => der.uint(x)));
}

/** SEC1 ECPrivateKey; PKCS#8 leaves the curve out of it, since its AlgorithmIdentifier names it. */
export function writeSec1(k: AsymKey, withCurve = true): Uint8Array {
	if (k.kind !== 'ec' || k.d === undefined) throw new Error('not an EC private key');
	const parts = [der.uint(1n), der.octets(bigToBytes(k.d, k.curve.size))];
	if (withCurve) parts.push(der.explicit(0, der.oid(k.curve.oid)));
	if (!k.omitPublic) parts.push(der.explicit(1, der.bits(encodePoint(k.curve, k.Q, k.compressed))));
	return der.seq(...parts);
}

export function writeSpki(k: AsymKey): Uint8Array {
	if (k.kind === 'rsa') return der.seq(rsaAlgId(), der.bits(writePkcs1Public(k)));
	if (k.kind === 'ec') return der.seq(ecAlgId(k.curve), der.bits(encodePoint(k.curve, k.Q, k.compressed)));
	return der.seq(edAlgId(), der.bits(k.pub));
}

export function writePkcs8(k: AsymKey): Uint8Array {
	if (k.kind === 'rsa') return der.seq(der.uint(0n), rsaAlgId(), der.octets(writePkcs1Private(k)));
	if (k.kind === 'ec') return der.seq(der.uint(0n), ecAlgId(k.curve), der.octets(writeSec1(k, false)));
	if (!k.seed) throw new Error('not a private key');
	return der.seq(der.uint(0n), edAlgId(), der.octets(der.octets(k.seed)));
}

// ── JWK ──

type Jwk = Record<string, unknown>;

function jwkString(jwk: Jwk, name: string): string {
	const v = jwk[name];
	if (typeof v !== 'string') throw invalidArgType(`key.${name}`, 'of type string', v);
	return v;
}

function invalidJwk(kind: string): Error {
	return nodeError(TypeError, 'ERR_CRYPTO_INVALID_JWK', `Invalid JWK ${kind} key`);
}

function jwkBytes(jwk: Jwk, name: string, kind: string): Uint8Array {
	const b = b64urlDecode(jwkString(jwk, name));
	if (!b) throw invalidJwk(kind);
	return b;
}

/** A key from a JWK; `wantPrivate` reads `d` (and for RSA the CRT members) as Node does. */
export function readJwk(jwk: unknown, wantPrivate: boolean): AsymKey {
	if (typeof jwk !== 'object' || jwk === null) throw invalidArgType('key.key', 'of type object', jwk);
	const j = jwk as Jwk;
	const kty = j.kty;
	if (kty !== 'RSA' && kty !== 'EC' && kty !== 'OKP' && kty !== 'AKP') {
		throw invalidArgValue('key.kty', kty, "must be one of: 'RSA', 'EC', 'OKP', 'AKP'");
	}
	if (kty === 'AKP') throw unsupported('AKP (ML-DSA) keys');
	if (kty === 'RSA') {
		const big = (name: string) => {
			const b = jwkBytes(j, name, 'RSA');
			if (b.length === 0) throw invalidJwk('RSA');
			return bytesToBig(b);
		};
		const n = big('n');
		const e = big('e');
		if (!wantPrivate) return { kind: 'rsa', pub: { n, e } };
		const [d, p, q, dp, dq, qi] = ['d', 'p', 'q', 'dp', 'dq', 'qi'].map(big);
		return { kind: 'rsa', pub: { n, e }, priv: { n, e, d, p, q, dp, dq, qi } };
	}
	if (kty === 'EC') {
		const crv = j.crv;
		if (crv !== 'P-256' && crv !== 'secp256k1' && crv !== 'P-384' && crv !== 'P-521') {
			throw invalidArgValue('key.crv', crv, "must be one of: 'P-256', 'secp256k1', 'P-384', 'P-521'");
		}
		if (crv === 'secp256k1') throw unsupported('EC keys on secp256k1');
		const curve = CURVES[crv];
		const x = jwkBytes(j, 'x', 'EC');
		const y = jwkBytes(j, 'y', 'EC');
		// Node checks that every member is present before it checks the point.
		if (wantPrivate) jwkString(j, 'd');
		if (x.length !== curve.size || y.length !== curve.size) throw invalidJwk('EC');
		const Q = { x: bytesToBig(x), y: bytesToBig(y) };
		if (!isOnCurve(curve, Q)) throw invalidJwk('EC');
		if (!wantPrivate) return { kind: 'ec', curve, Q, compressed: false };
		const d = jwkBytes(j, 'd', 'EC');
		if (d.length !== curve.size) throw invalidJwk('EC');
		try {
			return ecPrivate(curve, bytesToBig(d));
		} catch {
			throw invalidJwk('EC');
		}
	}
	const crv = j.crv;
	if (crv !== 'Ed25519' && crv !== 'Ed448' && crv !== 'X25519' && crv !== 'X448') {
		throw invalidArgValue('key.crv', crv, "must be one of: 'Ed25519', 'Ed448', 'X25519', 'X448'");
	}
	if (crv !== 'Ed25519') throw unsupported(`${crv} keys`);
	const xText = jwkString(j, 'x');
	if (wantPrivate) jwkString(j, 'd');
	const x = b64urlDecode(xText);
	if (!x || x.length !== 32) throw nodeError(TypeError, 'ERR_CRYPTO_INVALID_JWK', 'Invalid JWK data');
	if (!wantPrivate) return { kind: 'ed25519', pub: x };
	const d = b64urlDecode(jwkString(j, 'd'));
	if (!d || d.length !== 32) throw nodeError(TypeError, 'ERR_CRYPTO_INVALID_JWK', 'Invalid JWK data');
	return ed25519Private(d);
}

/** JWK members in the order Node writes them. */
export function writeJwk(k: AsymKey, withPrivate: boolean): Jwk {
	const e = (n: bigint, len?: number) => b64urlEncode(bigToBytes(n, len));
	if (k.kind === 'rsa') {
		const out: Jwk = { kty: 'RSA', n: e(k.pub.n), e: e(k.pub.e) };
		if (withPrivate && k.priv) {
			const p = k.priv;
			Object.assign(out, { d: e(p.d), p: e(p.p), q: e(p.q), dp: e(p.dp), dq: e(p.dq), qi: e(p.qi) });
		}
		return out;
	}
	if (k.kind === 'ec') {
		const out: Jwk = { kty: 'EC', x: e(k.Q.x, k.curve.size), y: e(k.Q.y, k.curve.size), crv: k.curve.name };
		if (withPrivate && k.d !== undefined) out.d = e(k.d, k.curve.size);
		return out;
	}
	if (withPrivate && k.seed) return { crv: 'Ed25519', d: b64urlEncode(k.seed), x: b64urlEncode(k.pub), kty: 'OKP' };
	return { crv: 'Ed25519', x: b64urlEncode(k.pub), kty: 'OKP' };
}
