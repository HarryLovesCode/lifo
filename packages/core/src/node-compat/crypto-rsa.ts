/**
 * RSA signatures (RFC 8017): RSASSA-PKCS1-v1_5 and RSASSA-PSS with MGF1, on BigInt.
 * Not constant-time: modular exponentiation leaks timing. Correct, not side-channel hardened.
 */
import { concatBytes, digestBytes, DIGEST_LEN, type DigestAlgo } from './crypto-hash.js';
import { bigToBytes, bitLength, bytesToBig, equalBytes, mod, modPow, nodeError } from './crypto-util.js';

export interface RsaPublic {
	n: bigint;
	e: bigint;
}

export interface RsaPrivate extends RsaPublic {
	d: bigint;
	p: bigint;
	q: bigint;
	dp: bigint;
	dq: bigint;
	qi: bigint;
}

/** DER DigestInfo prefixes (RFC 8017 §9.2 note 1). */
const DIGEST_INFO: Record<DigestAlgo, string> = {
	md5: '3020300c06082a864886f70d020505000410',
	sha1: '3021300906052b0e03021a05000414',
	sha256: '3031300d060960864801650304020105000420',
	sha384: '3041300d060960864801650304020205000430',
	sha512: '3051300d060960864801650304020305000440',
};

const hexBytes = (hex: string) => new Uint8Array(hex.match(/../g)!.map((h) => parseInt(h, 16)));

export const modulusBytes = (key: RsaPublic) => Math.ceil(bitLength(key.n) / 8);

function ossl(code: string, message: string): Error {
	return nodeError(Error, code, message);
}

/** RSASP1 with the CRT, checked against the public exponent so a fault never leaks a bad signature. */
function privateOp(key: RsaPrivate, m: bigint): bigint {
	if (m >= key.n) throw ossl('ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_MODULUS', 'error:02000084:rsa routines::data too large for modulus');
	const m1 = modPow(m, key.dp, key.p);
	const m2 = modPow(m, key.dq, key.q);
	const h = mod(key.qi * (m1 - m2), key.p);
	const s = m2 + h * key.q;
	if (modPow(s, key.e, key.n) !== m) throw ossl('ERR_OSSL_RSA_INTERNAL_ERROR', 'RSA private key is inconsistent (CRT check failed)');
	return s;
}

/** EMSA-PKCS1-v1_5 encoding of a message digest into k bytes. */
function pkcs1Encode(algo: DigestAlgo, mHash: Uint8Array, k: number): Uint8Array {
	const t = concatBytes([hexBytes(DIGEST_INFO[algo]), mHash]);
	if (k < t.length + 11) throw ossl('ERR_OSSL_RSA_DIGEST_TOO_BIG_FOR_RSA_KEY', 'error:02000070:rsa routines::digest too big for rsa key');
	const em = new Uint8Array(k).fill(0xff);
	em[0] = 0;
	em[1] = 1;
	em[k - t.length - 1] = 0;
	em.set(t, k - t.length);
	return em;
}

export function signPkcs1(key: RsaPrivate, algo: DigestAlgo, data: Uint8Array): Uint8Array {
	const k = modulusBytes(key);
	const em = pkcs1Encode(algo, digestBytes(algo, data), k);
	return bigToBytes(privateOp(key, bytesToBig(em)), k);
}

/** RSAVP1: the signature representative, or null when the signature is malformed. */
function publicOp(key: RsaPublic, sig: Uint8Array): bigint | null {
	if (sig.length !== modulusBytes(key)) return null;
	const s = bytesToBig(sig);
	if (s >= key.n) return null;
	return modPow(s, key.e, key.n);
}

/** Verification re-encodes the expected block and compares; it never parses the padding. */
export function verifyPkcs1(key: RsaPublic, algo: DigestAlgo, data: Uint8Array, sig: Uint8Array): boolean {
	const m = publicOp(key, sig);
	if (m === null) return false;
	const k = modulusBytes(key);
	let expected: Uint8Array;
	try {
		expected = pkcs1Encode(algo, digestBytes(algo, data), k);
	} catch {
		return false;
	}
	return equalBytes(bigToBytes(m, k), expected);
}

function mgf1(algo: DigestAlgo, seed: Uint8Array, len: number): Uint8Array {
	const out = new Uint8Array(len);
	const counter = new Uint8Array(4);
	for (let i = 0, o = 0; o < len; i++) {
		counter[0] = i >>> 24;
		counter[1] = (i >>> 16) & 0xff;
		counter[2] = (i >>> 8) & 0xff;
		counter[3] = i & 0xff;
		const h = digestBytes(algo, concatBytes([seed, counter]));
		out.set(h.subarray(0, Math.min(h.length, len - o)), o);
		o += h.length;
	}
	return out;
}

/**
 * PSS saltLength values, as OpenSSL 3 reads them: -1 the digest length; -2 the maximum when
 * signing and "any" when verifying; -3 the maximum; -4 the digest length capped at the maximum
 * when signing and "any" when verifying. Anything below -4 is invalid.
 */
export const SALTLEN_DIGEST = -1;
export const SALTLEN_MAX_SIGN = -2;
export const SALTLEN_AUTO = -2;
export const SALTLEN_MAX = -3;
export const SALTLEN_AUTO_DIGEST_MAX = -4;

const invalidSaltLength = () => ossl('ERR_OSSL_INVALID_SALT_LENGTH', 'error:1C800070:Provider routines::invalid salt length');

export function signPss(key: RsaPrivate, algo: DigestAlgo, data: Uint8Array, saltLength: number = SALTLEN_MAX_SIGN): Uint8Array {
	const modBits = bitLength(key.n);
	const emBits = modBits - 1;
	const emLen = Math.ceil(emBits / 8);
	const hLen = DIGEST_LEN[algo];
	let sLen: number;
	const max = emLen - hLen - 2;
	if (saltLength === SALTLEN_DIGEST) sLen = hLen;
	else if (saltLength === SALTLEN_MAX_SIGN || saltLength === SALTLEN_MAX) sLen = max;
	else if (saltLength === SALTLEN_AUTO_DIGEST_MAX) sLen = Math.min(hLen, max);
	else if (Number.isInteger(saltLength) && saltLength >= 0) sLen = saltLength;
	else throw invalidSaltLength();
	if (sLen < 0 || emLen < hLen + sLen + 2) {
		throw ossl('ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE', 'error:0200006E:rsa routines::data too large for key size');
	}
	const mHash = digestBytes(algo, data);
	const salt = new Uint8Array(sLen);
	if (sLen) crypto.getRandomValues(salt);
	const h = digestBytes(algo, concatBytes([new Uint8Array(8), mHash, salt]));
	const db = new Uint8Array(emLen - hLen - 1);
	db[emLen - sLen - hLen - 2] = 1;
	db.set(salt, emLen - sLen - hLen - 1);
	const mask = mgf1(algo, h, db.length);
	for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
	db[0] &= 0xff >>> (8 * emLen - emBits);
	const em = concatBytes([db, h, new Uint8Array([0xbc])]);
	return bigToBytes(privateOp(key, bytesToBig(em)), modulusBytes(key));
}

export function verifyPss(key: RsaPublic, algo: DigestAlgo, data: Uint8Array, sig: Uint8Array, saltLength: number = SALTLEN_AUTO): boolean {
	if (!Number.isInteger(saltLength) || saltLength < SALTLEN_AUTO_DIGEST_MAX) throw invalidSaltLength();
	const m = publicOp(key, sig);
	if (m === null) return false;
	const modBits = bitLength(key.n);
	const emBits = modBits - 1;
	const emLen = Math.ceil(emBits / 8);
	const hLen = DIGEST_LEN[algo];
	if (bitLength(m) > emBits) return false;
	const em = bigToBytes(m, emLen);
	if (emLen < hLen + 2 || em[emLen - 1] !== 0xbc) return false;
	const topMask = 0xff >>> (8 * emLen - emBits);
	if (em[0] & ~topMask & 0xff) return false;
	const db = em.slice(0, emLen - hLen - 1);
	const h = em.subarray(emLen - hLen - 1, emLen - 1);
	const mask = mgf1(algo, h, db.length);
	for (let i = 0; i < db.length; i++) db[i] ^= mask[i];
	db[0] &= topMask;
	// DB = PS (zeros) || 0x01 || salt
	let i = 0;
	while (i < db.length && db[i] === 0) i++;
	if (i === db.length || db[i] !== 1) return false;
	const salt = db.subarray(i + 1);
	if (saltLength === SALTLEN_DIGEST) {
		if (salt.length !== hLen) return false;
	} else if (saltLength === SALTLEN_MAX) {
		if (salt.length !== emLen - hLen - 2) return false;
	} else if (saltLength >= 0) {
		if (salt.length !== saltLength) return false;
	}
	// SALTLEN_AUTO and SALTLEN_AUTO_DIGEST_MAX take any salt length.
	const mHash = digestBytes(algo, data);
	return equalBytes(digestBytes(algo, concatBytes([new Uint8Array(8), mHash, salt])), h);
}
