import { describe, expect, it } from 'vitest';
import * as real from 'node:crypto';
import { promisify } from 'node:util';
import lifo, { createPrivateKey, createPublicKey, createSecretKey, createSign, createVerify, KeyObject, sign, verify } from '../../src/node-compat/crypto.js';
import { der } from '../../src/node-compat/crypto-asn1.js';
import { CURVES } from '../../src/node-compat/crypto-ec.js';

// Node's typings reject some inputs these tests feed it on purpose (bad arguments).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const nodeAny = real as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const lifoAny = lifo as any;

type Err = Error & { code?: string };

function caught(f: () => unknown): Err | undefined {
	try {
		f();
	} catch (e) {
		return e as Err;
	}
	return undefined;
}

/** Run `f` against lifo and against Node and expect the same error class and code. */
function sameError(lifoCall: () => unknown, nodeCall: () => unknown, label = ''): void {
	const nodeErr = caught(nodeCall);
	expect(nodeErr, `Node threw ${label}`).toBeDefined();
	const lifoErr = caught(lifoCall);
	expect(lifoErr, `lifo threw ${label} (Node: ${nodeErr!.code} ${nodeErr!.message})`).toBeDefined();
	expect(lifoErr!.code, `${label}: ${lifoErr!.message}`).toBe(nodeErr!.code);
	expect(lifoErr!.constructor.name, label).toBe(nodeErr!.constructor.name);
}

const hex = (s: string) => Buffer.from(s, 'hex');
const bytes = (b: Uint8Array) => Buffer.from(b);

interface Pair {
	name: string;
	node: real.KeyPairKeyObjectResult;
	priv: KeyObject;
	pub: KeyObject;
}

function pair(name: string, node: real.KeyPairKeyObjectResult): Pair {
	const priv = createPrivateKey(node.privateKey.export({ format: 'pem', type: 'pkcs8' }));
	return { name, node, priv, pub: createPublicKey(node.publicKey.export({ format: 'pem', type: 'spki' })) };
}

const rsa = [1024, 2048, 2049, 3072, 4096].map((modulusLength) => pair(`rsa-${modulusLength}`, real.generateKeyPairSync('rsa', { modulusLength })));
const rsaE3 = pair('rsa-2048-e3', real.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 3 }));
const ec = ['P-256', 'P-384', 'P-521'].map((namedCurve) => pair(`ec-${namedCurve}`, real.generateKeyPairSync('ec', { namedCurve })));
const ed = pair('ed25519', real.generateKeyPairSync('ed25519'));

const DIGESTS = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'];
const messages: [string, Buffer][] = [
	['empty', Buffer.alloc(0)],
	['one byte', Buffer.from([0x72])],
	['text', Buffer.from('The quick brown fox jumps over the lazy dog')],
	['127 bytes', real.randomBytes(127)],
	['64 KiB', real.randomBytes(65536)],
];

describe('RSASSA-PKCS1-v1_5', () => {
	it('signatures are byte-identical to Node for every key size and digest, and verify both ways', { timeout: 60_000 }, () => {
		for (const k of [...rsa, rsaE3]) {
			for (const digest of DIGESTS) {
				for (const [label, msg] of messages) {
					const mine = sign(digest, msg, k.priv);
					const theirs = real.sign(digest, msg, k.node.privateKey);
					expect(bytes(mine).equals(theirs), `${k.name} ${digest} ${label}`).toBe(true);
					expect(verify(digest, msg, k.pub, theirs)).toBe(true);
				}
			}
		}
	});

	it('rejects tampered messages and signatures, and signatures of the wrong length or out of range', () => {
		for (const k of rsa) {
			const msg = Buffer.from('message');
			const sig = real.sign('sha256', msg, k.node.privateKey);
			const cases: [string, Buffer, Buffer][] = [
				['tampered message', Buffer.from('messagf'), sig],
				['first byte flipped', msg, Buffer.concat([Buffer.from([sig[0] ^ 1]), sig.subarray(1)])],
				['last byte flipped', msg, Buffer.concat([sig.subarray(0, -1), Buffer.from([sig[sig.length - 1] ^ 1])])],
				['one byte short', msg, sig.subarray(1)],
				['leading zero added', msg, Buffer.concat([Buffer.alloc(1), sig])],
				['empty', msg, Buffer.alloc(0)],
				['all zero', msg, Buffer.alloc(sig.length)],
				['all ones (>= n)', msg, Buffer.alloc(sig.length, 0xff)],
				['other digest', msg, real.sign('sha384', msg, k.node.privateKey)],
			];
			for (const [label, m, s] of cases) {
				expect(verify('sha256', m, k.pub, s), `${k.name} ${label}`).toBe(false);
				expect(real.verify('sha256', m, k.node.publicKey, s), `Node ${k.name} ${label}`).toBe(false);
			}
		}
	});

	it('takes the digest name forms Node takes, and null for sha256', () => {
		const k = rsa[1];
		const msg = Buffer.from('aliases');
		const want = real.sign('sha256', msg, k.node.privateKey);
		for (const name of ['sha256', 'SHA256', 'SHA-256', 'RSA-SHA256', 'sha256WithRSAEncryption', null, undefined]) {
			expect(bytes(sign(name, msg, k.priv)).equals(want), String(name)).toBe(true);
		}
		expect(bytes(sign('RSA-SHA384', msg, k.priv)).equals(real.sign('sha384', msg, k.node.privateKey))).toBe(true);
	});
});

describe('RSASSA-PSS', () => {
	const RSA_PKCS1_PSS_PADDING = real.constants.RSA_PKCS1_PSS_PADDING;

	it('Node verifies lifo signatures and lifo verifies Node signatures for every salt length mode', { timeout: 60_000 }, () => {
		for (const k of [rsa[0], rsa[1], rsa[2], rsa[4]]) {
			for (const digest of ['sha1', 'sha256', 'sha384', 'sha512']) {
				const hLen = real.createHash(digest).digest().length;
				const maxSalt = Math.ceil((k.node.privateKey.asymmetricKeyDetails!.modulusLength! - 1) / 8) - hLen - 2;
				for (const saltLength of [undefined, -1, -2, -3, -4, 0, 20, hLen, maxSalt]) {
					for (const [label, msg] of messages.slice(0, 4)) {
						const what = `${k.name} ${digest} salt=${saltLength} ${label}`;
						const nodeErr = caught(() => real.sign(digest, msg, { key: k.node.privateKey, padding: RSA_PKCS1_PSS_PADDING, saltLength }));
						if (nodeErr) {
							// The salt does not fit this key with this digest.
							const lifoErr = caught(() => sign(digest, msg, { key: k.priv, padding: RSA_PKCS1_PSS_PADDING, saltLength }));
							expect(lifoErr?.code, what).toBe(nodeErr.code);
							continue;
						}
						const mine = sign(digest, msg, { key: k.priv, padding: RSA_PKCS1_PSS_PADDING, saltLength });
						expect(real.verify(digest, msg, { key: k.node.publicKey, padding: RSA_PKCS1_PSS_PADDING, saltLength }, mine), what).toBe(true);
						// Verify auto-detects the salt length by default.
						expect(real.verify(digest, msg, { key: k.node.publicKey, padding: RSA_PKCS1_PSS_PADDING }, mine), what).toBe(true);
						const theirs = real.sign(digest, msg, { key: k.node.privateKey, padding: RSA_PKCS1_PSS_PADDING, saltLength });
						expect(verify(digest, msg, { key: k.pub, padding: RSA_PKCS1_PSS_PADDING, saltLength }, theirs), what).toBe(true);
						expect(verify(digest, msg, { key: k.pub, padding: RSA_PKCS1_PSS_PADDING }, theirs), what).toBe(true);
						// PKCS#1 v1.5 verification of a PSS signature fails.
						expect(verify(digest, msg, k.pub, theirs), what).toBe(false);
						// Every verify-side salt mode agrees with Node about both signatures.
						for (const verifySalt of [-1, -2, -3, -4, 0, hLen, maxSalt]) {
							for (const sig of [mine, theirs]) {
								const want = real.verify(digest, msg, { key: k.node.publicKey, padding: RSA_PKCS1_PSS_PADDING, saltLength: verifySalt }, sig);
								expect(verify(digest, msg, { key: k.pub, padding: RSA_PKCS1_PSS_PADDING, saltLength: verifySalt }, sig), `${what} verify salt=${verifySalt}`).toBe(want);
							}
						}
					}
				}
			}
		}
	});

	it('is randomised, and a verify with the wrong explicit salt length fails as in Node', () => {
		const k = rsa[1];
		const msg = Buffer.from('pss');
		const opts = { key: k.priv, padding: RSA_PKCS1_PSS_PADDING, saltLength: 32 };
		expect(bytes(sign('sha256', msg, opts)).equals(sign('sha256', msg, opts))).toBe(false);
		const sig = real.sign('sha256', msg, { key: k.node.privateKey, padding: RSA_PKCS1_PSS_PADDING, saltLength: 32 });
		for (const saltLength of [0, 20, 31, 33, -1]) {
			const want = real.verify('sha256', msg, { key: k.node.publicKey, padding: RSA_PKCS1_PSS_PADDING, saltLength }, sig);
			expect(verify('sha256', msg, { key: k.pub, padding: RSA_PKCS1_PSS_PADDING, saltLength }, sig), `salt ${saltLength}`).toBe(want);
		}
		const tampered = Buffer.from(sig);
		tampered[10] ^= 1;
		expect(verify('sha256', msg, { key: k.pub, padding: RSA_PKCS1_PSS_PADDING }, tampered)).toBe(false);
		expect(verify('sha256', Buffer.from('psr'), { key: k.pub, padding: RSA_PKCS1_PSS_PADDING }, sig)).toBe(false);
	});

	it('bad salt lengths and padding modes fail as in Node', () => {
		const small = rsa[0];
		const cases: [string, Record<string, unknown>, string][] = [
			['negative salt', { padding: RSA_PKCS1_PSS_PADDING, saltLength: -5 }, 'sha256'],
			['padding 0', { padding: 0 }, 'sha256'],
			['padding 2', { padding: 2 }, 'sha256'],
			['padding 7', { padding: 7 }, 'sha256'],
			['padding 1.5', { padding: 1.5 }, 'sha256'],
			['salt too large', { padding: RSA_PKCS1_PSS_PADDING, saltLength: 1000 }, 'sha256'],
			['digest salt does not fit', { padding: RSA_PKCS1_PSS_PADDING, saltLength: -1 }, 'sha512'],
			['padding 4 (OAEP)', { padding: 4 }, 'sha256'],
			['padding 3 (none)', { padding: 3 }, 'sha256'],
			['padding as a string', { padding: 'pss' }, 'sha256'],
			['salt as a string', { padding: RSA_PKCS1_PSS_PADDING, saltLength: '20' }, 'sha256'],
		];
		const msg = Buffer.from('x');
		for (const [label, opts, digest] of cases) {
			sameError(
				() => sign(digest, msg, { key: small.priv, ...opts }),
				() => nodeAny.sign(digest, msg, { key: small.node.privateKey, ...opts }),
				label,
			);
		}
		const sig = real.sign('sha256', msg, small.node.privateKey);
		for (const opts of [{ padding: 3 }, { padding: 4 }, { padding: RSA_PKCS1_PSS_PADDING, saltLength: -5 }]) {
			sameError(
				() => verify('sha256', msg, { key: small.pub, ...opts }, sig),
				() => real.verify('sha256', msg, { key: small.node.publicKey, ...opts }, sig),
				`verify ${JSON.stringify(opts)}`,
			);
		}
		// -1 is Node's "unset" padding: PKCS#1 v1.5.
		expect(bytes(sign('sha256', msg, { key: small.priv, padding: -1 })).equals(sig)).toBe(true);
		// Node signs with X9.31 padding; lifo does not implement it and says so rather than sign otherwise.
		const e = caught(() => sign('sha256', msg, { key: small.priv, padding: 5 }));
		expect(e?.code).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
		expect(e?.message).toMatch(/X9\.31/);
		expect(caught(() => verify('sha256', msg, { key: small.pub, padding: 5 }, sig))?.code).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
	});
});

describe('ECDSA', () => {
	it('Node verifies lifo signatures and lifo verifies Node signatures, in DER and IEEE P1363, for every curve and digest', { timeout: 60_000 }, () => {
		// Includes the bits2int cross-pairings: a digest longer than the curve order (P-256 with sha512)
		// and shorter (P-521 with sha256).
		for (const k of ec) {
			for (const digest of DIGESTS) {
				for (const dsaEncoding of [undefined, 'der', 'ieee-p1363'] as const) {
					for (const [label, msg] of messages) {
						const what = `${k.name} ${digest} ${dsaEncoding} ${label}`;
						const mine = sign(digest, msg, { key: k.priv, dsaEncoding });
						expect(real.verify(digest, msg, { key: k.node.publicKey, dsaEncoding }, mine), what).toBe(true);
						const theirs = real.sign(digest, msg, { key: k.node.privateKey, dsaEncoding });
						expect(verify(digest, msg, { key: k.pub, dsaEncoding }, theirs), what).toBe(true);
						expect(verify(digest, Buffer.concat([msg, Buffer.from([0])]), { key: k.pub, dsaEncoding }, theirs), what).toBe(false);
					}
				}
			}
		}
	});

	it('signs deterministically (RFC 6979), matching the RFC test vectors', () => {
		// RFC 6979 A.2.5: P-256, x = C9AFA9D8...
		const d = hex('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721');
		const algId = der.seq(der.oid('1.2.840.10045.2.1'), der.oid('1.2.840.10045.3.1.7'));
		const pkcs8 = Buffer.from(der.seq(der.uint(0n), algId, der.octets(der.seq(der.uint(1n), der.octets(d)))));
		const key = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
		const jwk = key.export({ format: 'jwk' }) as real.JsonWebKey;
		expect(Buffer.from(jwk.x!, 'base64url').toString('hex')).toBe('60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6');
		expect(Buffer.from(jwk.y!, 'base64url').toString('hex')).toBe('7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299');
		const vectors: [string, string, string][] = [
			['sha256', 'sample', 'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8'],
			['sha256', 'test', 'f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083'],
			['sha512', 'sample', '8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe'],
		];
		const nodePub = real.createPublicKey({ key: jwk, format: 'jwk' });
		for (const [digest, msg, want] of vectors) {
			const sig = sign(digest, Buffer.from(msg), { key, dsaEncoding: 'ieee-p1363' });
			expect(bytes(sig).toString('hex'), `${digest} ${msg}`).toBe(want);
			expect(real.verify(digest, Buffer.from(msg), { key: nodePub, dsaEncoding: 'ieee-p1363' }, sig)).toBe(true);
		}
	});

	it('rejects malformed, out-of-range and wrong-length signatures as Node does, and accepts high-s as Node does', () => {
		for (const k of ec) {
			const curve = CURVES[k.name.slice(3) as keyof typeof CURVES];
			const n = curve.n;
			const size = curve.size;
			const msg = Buffer.from('ecdsa');
			const p1363 = real.sign('sha256', msg, { key: k.node.privateKey, dsaEncoding: 'ieee-p1363' });
			const r = BigInt(`0x${p1363.subarray(0, size).toString('hex')}`);
			const s = BigInt(`0x${p1363.subarray(size).toString('hex')}`);
			const fixed = (x: bigint) => Buffer.from(x.toString(16).padStart(size * 2, '0'), 'hex');
			const derSig = (a: bigint, b: bigint) => Buffer.from(der.seq(der.uint(a), der.uint(b)));
			const good = derSig(r, s);
			const p1363Cases: [string, Buffer][] = [
				['good', p1363],
				['high s', Buffer.concat([fixed(r), fixed(n - s)])],
				['r = 0', Buffer.concat([fixed(0n), fixed(s)])],
				['s = 0', Buffer.concat([fixed(r), fixed(0n)])],
				['r = n', Buffer.concat([fixed(n), fixed(s)])],
				['r + n', Buffer.concat([fixed(r + n < 1n << BigInt(size * 8) ? r + n : r), fixed(s)])],
				['short', p1363.subarray(1)],
				['long', Buffer.concat([p1363, Buffer.alloc(1)])],
				['empty', Buffer.alloc(0)],
				['DER given as P1363', good],
			];
			for (const [label, sig] of p1363Cases) {
				const want = real.verify('sha256', msg, { key: k.node.publicKey, dsaEncoding: 'ieee-p1363' }, sig);
				expect(verify('sha256', msg, { key: k.pub, dsaEncoding: 'ieee-p1363' }, sig), `${k.name} p1363 ${label}`).toBe(want);
			}
			const derCases: [string, Buffer][] = [
				['good', good],
				['high s', derSig(r, n - s)],
				['trailing byte', Buffer.concat([good, Buffer.alloc(1)])],
				['truncated', good.subarray(0, good.length - 1)],
				['P1363 given as DER', p1363],
				['r = 0', derSig(0n, s)],
				['s = n', derSig(r, n)],
				['third integer', Buffer.from(der.seq(der.uint(r), der.uint(s), der.uint(1n)))],
				['negative r', Buffer.from(der.seq(der.uint(r).map((b, i) => (i === 2 && b === 0 ? 0x80 : b)), der.uint(s)))],
			];
			for (const [label, sig] of derCases) {
				const want = real.verify('sha256', msg, k.node.publicKey, sig);
				expect(verify('sha256', msg, k.pub, sig), `${k.name} der ${label}`).toBe(want);
			}
		}
	});
});

describe('Ed25519', () => {
	const seedKey = (seed: string) =>
		createPrivateKey({ key: Buffer.concat([hex('302e020100300506032b657004220420'), hex(seed)]), format: 'der', type: 'pkcs8' });
	const nodeSeedKey = (seed: string) =>
		real.createPrivateKey({ key: Buffer.concat([hex('302e020100300506032b657004220420'), hex(seed)]), format: 'der', type: 'pkcs8' });

	it('matches the RFC 8032 section 7.1 test vectors', () => {
		const vectors: [string, string, string, string][] = [
			[
				'9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
				'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
				'',
				'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
			],
			[
				'4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
				'3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
				'72',
				'92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
			],
			[
				'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
				'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
				'af82',
				'6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
			],
		];
		for (const [seed, pub, msg, sig] of vectors) {
			const key = seedKey(seed);
			expect(Buffer.from((key.export({ format: 'jwk' }) as real.JsonWebKey).x!, 'base64url').toString('hex')).toBe(pub);
			expect(bytes(sign(null, hex(msg), key)).toString('hex')).toBe(sig);
			expect(real.sign(null, hex(msg), nodeSeedKey(seed)).toString('hex')).toBe(sig);
			expect(verify(null, hex(msg), createPublicKey(key), hex(sig))).toBe(true);
		}
	});

	it('signatures are byte-identical to Node and verify both ways, for small and large messages', () => {
		for (const [label, msg] of [...messages, ['1 MiB', real.randomBytes(1 << 20)] as [string, Buffer]]) {
			const mine = sign(null, msg, ed.priv);
			expect(bytes(mine).equals(real.sign(null, msg, ed.node.privateKey)), label).toBe(true);
			expect(verify(null, msg, ed.pub, mine), label).toBe(true);
			expect(verify(undefined, msg, ed.priv, mine), label).toBe(true);
		}
	}, 30_000); // SHA-512 over 1 MiB is pure JS here; a loaded machine passes the 5 s default

	it('rejects tampered, non-canonical and wrong-length signatures as Node does', () => {
		const msg = Buffer.from('ed25519');
		const sig = real.sign(null, msg, ed.node.privateKey);
		const L = (1n << 252n) + 27742317777372353535851937790883648493n;
		const le = (b: Buffer) => BigInt(`0x${Buffer.from(b).reverse().toString('hex')}`);
		const toLe = (x: bigint) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex').reverse();
		const S = le(sig.subarray(32));
		const cases: [string, Buffer, Buffer][] = [
			['good', msg, sig],
			['tampered message', Buffer.from('ed25518'), sig],
			['R flipped', msg, Buffer.concat([Buffer.from([sig[0] ^ 1]), sig.subarray(1)])],
			['S flipped', msg, Buffer.concat([sig.subarray(0, 40), Buffer.from([sig[40] ^ 1]), sig.subarray(41)])],
			['S + L (non-canonical)', msg, Buffer.concat([sig.subarray(0, 32), toLe(S + L)])],
			['short', msg, sig.subarray(1)],
			['long', msg, Buffer.concat([sig, Buffer.alloc(1)])],
			['zero', msg, Buffer.alloc(64)],
		];
		for (const [label, m, s] of cases) {
			expect(verify(null, m, ed.pub, s), label).toBe(real.verify(null, m, ed.node.publicKey, s));
		}
		// A public key that is not a curve point is accepted (as OpenSSL), but nothing verifies under it.
		const bogus = Buffer.alloc(32, 0xff);
		bogus[31] = 0x7f;
		const spki = Buffer.concat([hex('302a300506032b6570032100'), bogus]);
		expect(verify(null, msg, { key: spki, format: 'der', type: 'spki' }, sig)).toBe(
			real.verify(null, msg, { key: spki, format: 'der', type: 'spki' }, sig),
		);
	});

	it('ignores padding and dsaEncoding, and refuses a digest as Node does', () => {
		const msg = Buffer.from('m');
		expect(bytes(sign(null, msg, { key: ed.priv, dsaEncoding: 'ieee-p1363', padding: 6 })).equals(real.sign(null, msg, ed.node.privateKey))).toBe(true);
		sameError(
			() => sign('sha512', msg, ed.priv),
			() => real.sign('sha512', msg, ed.node.privateKey),
		);
		sameError(
			() => verify('sha256', msg, ed.pub, Buffer.alloc(64)),
			() => real.verify('sha256', msg, ed.node.publicKey, Buffer.alloc(64)),
		);
	});
});

describe('sign/verify key and option forms', () => {
	it('takes PEM, DER, JWK, KeyObjects and { key, ...options } as Node does; verify also takes a private key', () => {
		const msg = Buffer.from('forms');
		for (const k of [rsa[1], ec[0], ed]) {
			const digest = k === ed ? null : 'sha256';
			const privPem = k.node.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
			const pubPem = k.node.publicKey.export({ format: 'pem', type: 'spki' }) as string;
			const privForms: unknown[] = [
				privPem,
				Buffer.from(privPem),
				{ key: privPem },
				{ key: k.node.privateKey.export({ format: 'der', type: 'pkcs8' }), format: 'der', type: 'pkcs8' },
				{ key: k.node.privateKey.export({ format: 'jwk' }), format: 'jwk' },
				k.priv,
				{ key: k.priv },
			];
			const pubForms: unknown[] = [
				pubPem,
				{ key: pubPem, format: 'pem' },
				{ key: k.node.publicKey.export({ format: 'der', type: 'spki' }), format: 'der', type: 'spki' },
				{ key: k.node.publicKey.export({ format: 'jwk' }), format: 'jwk' },
				k.pub,
				{ key: k.pub },
				k.priv,
				privPem,
			];
			for (const form of privForms) {
				const sig = sign(digest, msg, form);
				expect(real.verify(digest, msg, k.node.publicKey, sig), k.name).toBe(true);
				for (const pubForm of pubForms) expect(verify(digest, msg, pubForm, sig), k.name).toBe(true);
			}
		}
	});

	it('takes data as a string, TypedArray, DataView and ArrayBuffer', () => {
		const k = ec[0];
		const raw = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
		const want = Buffer.from(raw.subarray(2, 6));
		for (const data of [raw.subarray(2, 6), new DataView(raw.buffer, 2, 4), raw.buffer.slice(2, 6), Buffer.from(want)]) {
			const sig = sign('sha256', data as never, k.priv);
			expect(real.verify('sha256', want, k.node.publicKey, sig)).toBe(true);
			expect(verify('sha256', data as never, k.pub, sig)).toBe(true);
		}
		const sig = sign('sha256', 'héllo', k.priv);
		expect(real.verify('sha256', Buffer.from('héllo', 'utf8'), k.node.publicKey, sig)).toBe(true);
	});

	it('delivers the callback forms asynchronously, and works with util.promisify', async () => {
		const k = rsa[1];
		const msg = Buffer.from('callback');
		let called = false;
		const sigPromise = new Promise<Uint8Array>((resolve, reject) => {
			const ret = sign('sha256', msg, k.priv, (err, sig) => {
				called = true;
				if (err) reject(err);
				else resolve(sig!);
			});
			expect(ret).toBeUndefined();
		});
		expect(called).toBe(false);
		const sig = await sigPromise;
		expect(bytes(sig).equals(real.sign('sha256', msg, k.node.privateKey))).toBe(true);
		const ok = await new Promise<boolean>((resolve, reject) => {
			verify('sha256', msg, k.pub, sig, (err, result) => (err ? reject(err) : resolve(result!)));
		});
		expect(ok).toBe(true);
		const pSign = promisify(lifoAny.sign) as (...a: unknown[]) => Promise<Buffer>;
		const pVerify = promisify(lifoAny.verify) as (...a: unknown[]) => Promise<boolean>;
		const edSig = await pSign(null, msg, ed.priv);
		expect(await pVerify(null, msg, ed.pub, edSig)).toBe(true);
		expect(await pVerify(null, Buffer.from('other'), ed.pub, edSig)).toBe(false);
		// An error in the operation itself reaches the callback.
		const err = await new Promise<Err | null>((resolve) => {
			sign('sha256', msg, { key: rsa[0].priv, padding: 6, saltLength: 1000 }, (e) => resolve(e as Err | null));
		});
		expect(err?.code).toBe('ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE');
	});
});

describe('createSign / createVerify', () => {
	it('stream data in pieces, with encodings, and agree with Node', () => {
		for (const k of [rsa[1], ec[0], ec[2]]) {
			const s = createSign('SHA384');
			s.update('part one, ');
			s.update(Buffer.from('part two, '));
			s.update('706172742074687265652e', 'hex');
			s.write('!');
			const sigB64 = s.sign(k.priv, 'base64') as string;
			const nodeVerify = real.createVerify('sha384');
			nodeVerify.update('part one, part two, part three.!');
			expect(nodeVerify.verify(k.node.publicKey, sigB64, 'base64'), k.name).toBe(true);

			const ns = real.createSign('RSA-SHA384');
			ns.update('part one, part two, part three.!');
			const nodeSig = ns.sign(k.node.privateKey);
			const v = createVerify('sha384');
			v.update('part one, ');
			v.end('part two, part three.!');
			expect(v.verify(k.pub, nodeSig), k.name).toBe(true);
			const v2 = createVerify('sha384');
			v2.update('part one, part two, part three.?');
			expect(v2.verify(k.pub, nodeSig.toString('hex'), 'hex'), k.name).toBe(false);
		}
	});

	it('passes PSS and dsaEncoding options through', () => {
		const k = rsa[1];
		const s = createSign('sha256').update('pss');
		const sig = s.sign({ key: k.priv, padding: 6, saltLength: 32 }) as Uint8Array;
		expect(real.verify('sha256', Buffer.from('pss'), { key: k.node.publicKey, padding: 6, saltLength: 32 }, sig)).toBe(true);
		const e = ec[1];
		const p1363 = createSign('sha256').update('x').sign({ key: e.priv, dsaEncoding: 'ieee-p1363' });
		expect(p1363.length).toBe(96);
		expect(createVerify('sha256').update('x').verify({ key: e.pub, dsaEncoding: 'ieee-p1363' }, p1363)).toBe(true);
	});

	it('fails as Node does when misused', () => {
		const k = rsa[0];
		const nk = k.node.privateKey;
		sameError(() => createSign('foo'), () => real.createSign('foo'), 'unknown digest');
		sameError(() => lifoAny.createSign(5), () => nodeAny.createSign(5), 'digest not a string');
		sameError(() => lifoAny.createVerify(), () => nodeAny.createVerify(), 'no digest');
		sameError(
			() => createSign('sha256').update('x').sign(ed.priv),
			() => real.createSign('sha256').update('x').sign(ed.node.privateKey),
			'Ed25519 with createSign',
		);
		sameError(
			() => createVerify('sha256').update('x').verify(ed.pub, Buffer.alloc(64)),
			() => real.createVerify('sha256').update('x').verify(ed.node.publicKey, Buffer.alloc(64)),
			'Ed25519 with createVerify',
		);
		const twice = () => {
			const s = createSign('sha256').update('x');
			s.sign(k.priv);
			return s;
		};
		const nodeTwice = () => {
			const s = real.createSign('sha256').update('x');
			s.sign(nk);
			return s;
		};
		sameError(() => twice().sign(k.priv), () => nodeTwice().sign(nk), 'sign twice');
		sameError(() => twice().update('y'), () => nodeTwice().update('y'), 'update after sign');
		sameError(() => createSign('sha256').update(5 as never), () => real.createSign('sha256').update(5 as never), 'update(5)');
		sameError(() => createSign('sha256').update('x').sign(undefined), () => real.createSign('sha256').update('x').sign(undefined as never), 'Sign#sign without a key');
		sameError(
			() => createVerify('sha256').update('x').verify(undefined, Buffer.alloc(3)),
			() => real.createVerify('sha256').update('x').verify(undefined as never, Buffer.alloc(3)),
			'Verify#verify without a key',
		);
		sameError(
			() => createSign('sha256').update('x').sign(k.pub),
			() => real.createSign('sha256').update('x').sign(k.node.publicKey as never),
			'sign with a public key',
		);
	});
});

describe('sign/verify argument errors match Node', () => {
	const k = ec[0];
	const msg = Buffer.from('x');
	const secret = createSecretKey(Buffer.alloc(16));
	const nodeSecret = real.createSecretKey(Buffer.alloc(16));
	const pem = k.node.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;

	it('sign', () => {
		const cases: [string, unknown[], unknown[]][] = [
			['secret key', ['sha256', msg, secret], ['sha256', msg, nodeSecret]],
			['public key', ['sha256', msg, k.pub], ['sha256', msg, k.node.publicKey]],
			['data a number', ['sha256', 5, k.priv], ['sha256', 5, k.node.privateKey]],
			['data an object', ['sha256', {}, k.priv], ['sha256', {}, k.node.privateKey]],
			['algorithm a number', [5, msg, k.priv], [5, msg, k.node.privateKey]],
			['unknown digest', ['foo', msg, k.priv], ['foo', msg, k.node.privateKey]],
			['rejected alias', ['ecdsa-with-SHA256', msg, k.priv], ['ecdsa-with-SHA256', msg, k.node.privateKey]],
			['bad dsaEncoding', ['sha256', msg, { key: k.priv, dsaEncoding: 'foo' }], ['sha256', msg, { key: k.node.privateKey, dsaEncoding: 'foo' }]],
			['garbage key string', ['sha256', msg, 'not a key'], ['sha256', msg, 'not a key']],
			['no key', ['sha256', msg, undefined], ['sha256', msg, undefined]],
			['null key', ['sha256', msg, null], ['sha256', msg, null]],
			['callback not a function', ['sha256', msg, pem, 5], ['sha256', msg, pem, 5]],
		];
		for (const [label, mine, theirs] of cases) {
			sameError(
				() => lifoAny.sign(...mine),
				() => nodeAny.sign(...theirs),
				label,
			);
		}
	});

	it('verify', () => {
		const sig = real.sign('sha256', msg, k.node.privateKey);
		const cases: [string, unknown[], unknown[]][] = [
			['secret key', ['sha256', msg, secret, sig], ['sha256', msg, nodeSecret, sig]],
			['signature a string', ['sha256', msg, k.pub, sig.toString('hex')], ['sha256', msg, k.node.publicKey, sig.toString('hex')]],
			['signature missing', ['sha256', msg, k.pub], ['sha256', msg, k.node.publicKey]],
			['data a number', ['sha256', 5, k.pub, sig], ['sha256', 5, k.node.publicKey, sig]],
			['unknown digest', ['foo', msg, k.pub, sig], ['foo', msg, k.node.publicKey, sig]],
			['bad dsaEncoding', ['sha256', msg, { key: k.pub, dsaEncoding: 'p1363' }, sig], ['sha256', msg, { key: k.node.publicKey, dsaEncoding: 'p1363' }, sig]],
			['garbage key string', ['sha256', msg, 'not a key', sig], ['sha256', msg, 'not a key', sig]],
		];
		for (const [label, mine, theirs] of cases) {
			sameError(
				() => lifoAny.verify(...mine),
				() => nodeAny.verify(...theirs),
				label,
			);
		}
	});

	it('padding is ignored for EC keys and dsaEncoding for RSA keys, as in Node', () => {
		const sig = sign('sha256', msg, { key: k.priv, padding: 6, saltLength: 5 });
		expect(real.verify('sha256', msg, k.node.publicKey, sig)).toBe(true);
		const r = rsa[1];
		expect(bytes(sign('sha256', msg, { key: r.priv, dsaEncoding: 'ieee-p1363' })).equals(real.sign('sha256', msg, r.node.privateKey))).toBe(true);
	});
});
