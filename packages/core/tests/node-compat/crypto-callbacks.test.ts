import { afterEach, describe, expect, it, vi } from 'vitest';
import * as real from 'node:crypto';
import { promisify } from 'node:util';
import lifo, { createPrivateKey, createPublicKey, createSign, KeyObject, pbkdf2, pbkdf2Sync, sign, verify } from '../../src/node-compat/crypto.js';
import { der } from '../../src/node-compat/crypto-asn1.js';
import { AsyncLocalStorage } from '../../src/node-compat/async_hooks.js';
import { setCryptoBackendForTests, type CryptoBackend } from '../../src/node-compat/crypto-subtle.js';

/**
 * The callback forms of pbkdf2, sign and verify run on Web Crypto where they can and fall back to
 * the JS code elsewhere. Every matrix here runs under both (`subtle` reports Web Crypto's failures
 * instead of retrying in JS, so a silent fallback can't pass for it) and is checked against Node.
 */

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const nodeAny = real as any;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const lifoAny = lifo as any;

type Err = Error & { code?: string };

afterEach(() => {
	setCryptoBackendForTests('auto');
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

const settle = <T>(start: (cb: (err: Error | null, result?: T) => void) => void) =>
	new Promise<{ err: Err | null; result?: T }>((resolve) => start((err, result) => resolve({ err: err as Err | null, result })));

const pPbkdf2 = (...args: unknown[]) => settle<Buffer>((cb) => lifoAny.pbkdf2(...args, cb));
const pSign = (alg: string | null, data: Uint8Array, key: unknown) => settle<Buffer>((cb) => lifoAny.sign(alg, data, key, cb));
const pVerify = (alg: string | null, data: Uint8Array, key: unknown, sig: Uint8Array) => settle<boolean>((cb) => lifoAny.verify(alg, data, key, sig, cb));

const ok = async <T>(p: Promise<{ err: Err | null; result?: T }>, what: string): Promise<T> => {
	const { err, result } = await p;
	expect(err, `${what}: ${err?.message}`).toBeNull();
	return result!;
};

function nodeError(f: () => unknown): Err | undefined {
	try {
		f();
	} catch (e) {
		return e as Err;
	}
	return undefined;
}

interface Pair {
	name: string;
	node: real.KeyPairKeyObjectResult;
	priv: KeyObject;
	pub: KeyObject;
}

function pair(name: string, node: real.KeyPairKeyObjectResult): Pair {
	return {
		name,
		node,
		priv: createPrivateKey(node.privateKey.export({ format: 'pem', type: 'pkcs8' })),
		pub: createPublicKey(node.publicKey.export({ format: 'pem', type: 'spki' })),
	};
}

const rsa = [1024, 2048, 2049].map((modulusLength) => pair(`rsa-${modulusLength}`, real.generateKeyPairSync('rsa', { modulusLength })));
const rsaE3 = pair('rsa-2048-e3', real.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 3 }));
const rsa512 = pair('rsa-512', real.generateKeyPairSync('rsa', { modulusLength: 512 }));
const ec = ['P-256', 'P-384', 'P-521'].map((namedCurve) => pair(`ec-${namedCurve}`, real.generateKeyPairSync('ec', { namedCurve })));
const ed = pair('ed25519', real.generateKeyPairSync('ed25519'));
const PSS = real.constants.RSA_PKCS1_PSS_PADDING;
const DIGESTS = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'];
const messages: [string, Buffer][] = [
	['empty', Buffer.alloc(0)],
	['text', Buffer.from('The quick brown fox jumps over the lazy dog')],
	['4 KiB', real.randomBytes(4096)],
];

const BACKENDS: CryptoBackend[] = ['subtle', 'js'];

for (const backend of BACKENDS) {
	describe(`callback forms on ${backend === 'subtle' ? 'Web Crypto' : 'JS'}`, () => {
		const forced = () => setCryptoBackendForTests(backend);

		it('pbkdf2 derives what Node derives, for every digest, length and input', { timeout: 60_000 }, async () => {
			forced();
			const passwords: [string, string | Buffer][] = [['empty', ''], ['text', 'correct horse'], ['200 bytes', real.randomBytes(200)]];
			const salts: [string, string | Buffer][] = [['empty', ''], ['text', 'salt'], ['16 bytes', real.randomBytes(16)]];
			for (const digest of [...DIGESTS, 'SHA256', 'RSA-SHA512']) {
				for (const [pl, password] of passwords) {
					for (const [sl, salt] of salts) {
						for (const [iterations, keylen] of [[1, 1], [2, 20], [1000, 32], [3, 65], [7, 200]]) {
							const what = `${digest} password=${pl} salt=${sl} ${iterations}/${keylen}`;
							const key = await ok(pPbkdf2(password, salt, iterations, keylen, digest), what);
							expect(key.toString('hex'), what).toBe(real.pbkdf2Sync(password, salt, iterations, keylen, digest).toString('hex'));
						}
					}
				}
			}
			// Payload's settings.
			for (const [iterations, keylen] of [[100_000, 32], [25_000, 512]]) {
				const key = await ok(pPbkdf2('pw', 'payload-salt', iterations, keylen, 'sha256'), `${iterations}/${keylen}`);
				expect(key.toString('hex')).toBe(real.pbkdf2Sync('pw', 'payload-salt', iterations, keylen, 'sha256').toString('hex'));
			}
			// keylen 0: an empty key (Node 25's callback form reports "Deriving bits failed" instead).
			expect((await ok(pPbkdf2('pw', 'salt', 1, 0, 'sha256'), 'keylen 0')).length).toBe(0);
		});

		it('RSASSA-PKCS1-v1_5 signatures are byte-identical to Node, and verify as Node verifies', { timeout: 60_000 }, async () => {
			forced();
			for (const k of [...rsa, rsaE3]) {
				for (const digest of DIGESTS) {
					for (const [label, msg] of messages) {
						const what = `${k.name} ${digest} ${label}`;
						const mine = await ok(pSign(digest, msg, k.priv), what);
						const theirs = real.sign(digest, msg, k.node.privateKey);
						expect(mine.toString('hex'), what).toBe(theirs.toString('hex'));
						expect(await ok(pVerify(digest, msg, k.pub, theirs), what), what).toBe(true);
						const tampered = Buffer.from(theirs);
						tampered[5] ^= 1;
						expect(await ok(pVerify(digest, msg, k.pub, tampered), what), what).toBe(false);
						expect(await ok(pVerify(digest, Buffer.concat([msg, Buffer.from('!')]), k.pub, theirs), what), what).toBe(false);
						for (const wrongLength of [theirs.subarray(1), Buffer.concat([theirs, Buffer.alloc(1)]), Buffer.alloc(0)]) {
							expect(await ok(pVerify(digest, msg, k.pub, wrongLength), what)).toBe(real.verify(digest, msg, k.node.publicKey, wrongLength));
						}
					}
				}
			}
			// A key too small for the digest fails as Node fails.
			const nodeErr = nodeError(() => real.sign('sha512', Buffer.from('m'), { key: rsa512.node.privateKey, padding: PSS, saltLength: 64 }));
			const { err } = await pSign('sha512', Buffer.from('m'), { key: rsa512.priv, padding: PSS, saltLength: 64 });
			expect(err?.code).toBe(nodeErr?.code);
		});

		it('RSA-PSS: Node verifies lifo signatures and lifo verifies Node signatures for every salt length mode', { timeout: 60_000 }, async () => {
			forced();
			for (const k of [rsa[0], rsa[2]]) {
				for (const digest of ['sha1', 'sha256', 'sha384', 'sha512']) {
					const hLen = real.createHash(digest).digest().length;
					const maxSalt = Math.ceil((k.node.privateKey.asymmetricKeyDetails!.modulusLength! - 1) / 8) - hLen - 2;
					const msg = Buffer.from('pss message');
					for (const saltLength of [undefined, -1, -2, -3, -4, 0, 20, hLen, maxSalt, 1000]) {
						const what = `${k.name} ${digest} salt=${saltLength}`;
						const nodeErr = nodeError(() => real.sign(digest, msg, { key: k.node.privateKey, padding: PSS, saltLength }));
						const signed = await pSign(digest, msg, { key: k.priv, padding: PSS, saltLength });
						if (nodeErr) {
							expect(signed.err?.code, what).toBe(nodeErr.code);
							continue;
						}
						expect(signed.err, what).toBeNull();
						const mine = signed.result!;
						expect(real.verify(digest, msg, { key: k.node.publicKey, padding: PSS, saltLength }, mine), what).toBe(true);
						const theirs = real.sign(digest, msg, { key: k.node.privateKey, padding: PSS, saltLength });
						for (const verifySalt of [undefined, -1, -2, -3, -4, 0, hLen, maxSalt]) {
							for (const [which, sig] of [['mine', mine], ['theirs', theirs]] as const) {
								const opts = { padding: PSS, saltLength: verifySalt };
								const want = real.verify(digest, msg, { key: k.node.publicKey, ...opts }, sig);
								expect(await ok(pVerify(digest, msg, { key: k.pub, ...opts }, sig), what), `${what} ${which} verify salt=${verifySalt}`).toBe(want);
							}
						}
					}
				}
			}
		});

		it('ECDSA: Node verifies lifo signatures in DER and IEEE P1363, and malformed signatures fail as in Node', { timeout: 60_000 }, async () => {
			forced();
			for (const k of ec) {
				for (const digest of DIGESTS) {
					for (const dsaEncoding of ['der', 'ieee-p1363'] as const) {
						for (const [label, msg] of messages) {
							const what = `${k.name} ${digest} ${dsaEncoding} ${label}`;
							const mine = await ok(pSign(digest, msg, { key: k.priv, dsaEncoding }), what);
							expect(real.verify(digest, msg, { key: k.node.publicKey, dsaEncoding }, mine), what).toBe(true);
							const theirs = real.sign(digest, msg, { key: k.node.privateKey, dsaEncoding });
							expect(await ok(pVerify(digest, msg, { key: k.pub, dsaEncoding }, theirs), what), what).toBe(true);
							expect(await ok(pVerify(digest, msg, { key: k.priv, dsaEncoding }, theirs), what), what).toBe(true);
						}
					}
				}
				const size = { 'ec-P-256': 32, 'ec-P-384': 48, 'ec-P-521': 66 }[k.name]!;
				const msg = Buffer.from('ecdsa');
				const p1363 = real.sign('sha256', msg, { key: k.node.privateKey, dsaEncoding: 'ieee-p1363' });
				const r = BigInt(`0x${p1363.subarray(0, size).toString('hex')}`);
				const s = BigInt(`0x${p1363.subarray(size).toString('hex')}`);
				const good = Buffer.from(der.seq(der.uint(r), der.uint(s)));
				const derCases: [string, Buffer][] = [
					['good', good],
					['trailing byte', Buffer.concat([good, Buffer.alloc(1)])],
					['truncated', good.subarray(0, good.length - 1)],
					['P1363 given as DER', p1363],
					['r = 0', Buffer.from(der.seq(der.uint(0n), der.uint(s)))],
					['huge s', Buffer.from(der.seq(der.uint(r), der.uint(1n << BigInt(8 * size + 8))))],
					['tampered', Buffer.from(der.seq(der.uint(r ^ 1n), der.uint(s)))],
					['empty', Buffer.alloc(0)],
				];
				for (const [label, sig] of derCases) {
					const want = real.verify('sha256', msg, k.node.publicKey, sig);
					expect(await ok(pVerify('sha256', msg, k.pub, sig), label), `${k.name} der ${label}`).toBe(want);
				}
				for (const [label, sig] of [['good', p1363], ['short', p1363.subarray(1)], ['DER given as P1363', good]] as const) {
					const want = real.verify('sha256', msg, { key: k.node.publicKey, dsaEncoding: 'ieee-p1363' }, sig);
					expect(await ok(pVerify('sha256', msg, { key: k.pub, dsaEncoding: 'ieee-p1363' }, sig), label), `${k.name} p1363 ${label}`).toBe(want);
				}
			}
		});

		it('Ed25519: signatures are byte-identical to Node, and edge cases verify as in Node', async () => {
			forced();
			for (const [label, msg] of messages) {
				const mine = await ok(pSign(null, msg, ed.priv), label);
				expect(mine.toString('hex'), label).toBe(real.sign(null, msg, ed.node.privateKey).toString('hex'));
			}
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
				['S = L', msg, Buffer.concat([sig.subarray(0, 32), toLe(L)])],
				['short', msg, sig.subarray(1)],
				['long', msg, Buffer.concat([sig, Buffer.alloc(1)])],
				['zero', msg, Buffer.alloc(64)],
			];
			for (const [label, m, s] of cases) {
				expect(await ok(pVerify(null, m, ed.pub, s), label), label).toBe(real.verify(null, m, ed.node.publicKey, s));
			}
			// Odd public keys, which OpenSSL decodes more leniently than RFC 8032: off the curve,
			// small order, y >= p, x = 0 with the sign bit set. The sync form must agree too.
			const P = (1n << 255n) - 19n;
			const yKey = (y: bigint, signBit = false) => {
				const b = toLe(y);
				if (signBit) b[31] |= 0x80;
				return b;
			};
			const offCurve = Buffer.alloc(32, 0xff);
			offCurve[31] = 0x7f;
			const identitySig = Buffer.concat([yKey(1n), Buffer.alloc(32)]);
			const pubCases: [string, Buffer][] = [
				['off the curve', offCurve],
				['identity', yKey(1n)],
				['identity, sign bit set', yKey(1n, true)],
				['order 2 (y = -1)', yKey(P - 1n)],
				['order 2, sign bit set', yKey(P - 1n, true)],
				['y = p + 1', yKey(P + 1n)],
				['y = p', yKey(P)],
			];
			for (const [label, raw] of pubCases) {
				const key = { key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' } as const;
				for (const [sl, s] of [['real signature', sig], ['R = identity, S = 0', identitySig]] as const) {
					const want = real.verify(null, msg, key, s);
					expect(await ok(pVerify(null, msg, key, s), label), `${label}, ${sl}`).toBe(want);
					expect(verify(null, msg, key, s), `${label}, ${sl} (sync)`).toBe(want);
				}
			}
			// A digest for Ed25519 fails as in Node.
			const nodeErr = nodeError(() => real.sign('sha256', msg, ed.node.privateKey));
			expect((await pSign('sha256', msg, ed.priv)).err?.code).toBe(nodeErr?.code);
		});

		it('works through util.promisify, as jose calls it', async () => {
			forced();
			const pSignP = promisify(lifoAny.sign) as (...a: unknown[]) => Promise<Buffer>;
			const pVerifyP = promisify(lifoAny.verify) as (...a: unknown[]) => Promise<boolean>;
			const data = Buffer.from('header.payload');
			for (const [alg, key, pub] of [
				['sha256', rsa[1].priv, rsa[1].pub],
				['sha256', { key: ec[0].priv, dsaEncoding: 'ieee-p1363' }, { key: ec[0].pub, dsaEncoding: 'ieee-p1363' }],
				[null, ed.priv, ed.pub],
				['sha256', { key: rsa[1].priv, padding: PSS, saltLength: -1 }, { key: rsa[1].pub, padding: PSS, saltLength: -1 }],
			] as const) {
				const sig = await pSignP(alg, data, key);
				expect(await pVerifyP(alg, data, pub, sig)).toBe(true);
				expect(await pVerifyP(alg, Buffer.from('header.other'), pub, sig)).toBe(false);
			}
			const pbkdf2P = promisify(lifoAny.pbkdf2) as (...a: unknown[]) => Promise<Buffer>;
			expect((await pbkdf2P('pw', 'salt', 10, 16, 'sha256')).toString('hex')).toBe(real.pbkdf2Sync('pw', 'salt', 10, 16, 'sha256').toString('hex'));
		});

		it('uses the bytes as they were at the call, not after the caller changes them', async () => {
			forced();
			const password = Buffer.from('password');
			const salt = Buffer.from('salt-salt');
			const derived = pPbkdf2(password, salt, 1000, 32, 'sha256');
			password.fill(0);
			salt.fill(0);
			expect((await ok(derived, 'pbkdf2')).toString('hex')).toBe(real.pbkdf2Sync('password', 'salt-salt', 1000, 32, 'sha256').toString('hex'));

			for (const [alg, key, pub] of [['sha256', ec[0].priv, ec[0].pub], [null, ed.priv, ed.pub], ['sha256', rsa[1].priv, rsa[1].pub]] as const) {
				const data = Buffer.from('signed data');
				const signed = pSign(alg, data, key);
				data.fill(0);
				const sig = await ok(signed, 'sign');
				expect(verify(alg, Buffer.from('signed data'), pub, sig)).toBe(true);
				const data2 = Buffer.from('signed data');
				const sig2 = Buffer.from(sig);
				const verified = pVerify(alg, data2, pub, sig2);
				data2.fill(0);
				sig2.fill(0);
				expect(await ok(verified, 'verify')).toBe(true);
			}
		});

		it('calls back once, after the call returns, in the async context of the call', async () => {
			forced();
			const als = new AsyncLocalStorage<string>();
			const stores: (string | undefined)[] = [];
			let synchronous = true;
			const results = await Promise.all([
				new Promise((resolve) => als.run('pbkdf2', () => pbkdf2('pw', 's', 10, 16, 'sha256', () => resolve([synchronous, als.getStore()])))),
				new Promise((resolve) => als.run('sign', () => sign('sha256', Buffer.from('m'), ec[0].priv, () => resolve([synchronous, als.getStore()])))),
				new Promise((resolve) => als.run('verify', () => verify(null, Buffer.from('m'), ed.pub, Buffer.alloc(64), () => resolve([synchronous, als.getStore()])))),
				new Promise((resolve) => als.run('error', () => sign('sha256', Buffer.from('m'), ed.priv, () => resolve([synchronous, als.getStore()])))),
				(synchronous = false),
			]);
			stores.push(...results.slice(0, 4).map((r) => (r as [boolean, string])[1]));
			expect(results.slice(0, 4).map((r) => (r as [boolean, string])[0])).toEqual([false, false, false, false]);
			expect(stores).toEqual(['pbkdf2', 'sign', 'verify', 'error']);
		});

		it('a throw in the callback escapes as an uncaught exception, once, and does not run the operation again', async () => {
			forced();
			// Record what the delivery microtasks throw (vitest would report it as an unhandled error).
			const thrown: unknown[] = [];
			const realQueue = globalThis.queueMicrotask;
			vi.stubGlobal('queueMicrotask', (task: () => void) =>
				realQueue(() => {
					try {
						task();
					} catch (e) {
						thrown.push(e);
					}
				}),
			);
			const unhandled: unknown[] = [];
			const onUnhandled = (e: unknown) => unhandled.push(e);
			process.on('unhandledRejection', onUnhandled);
			const calls = { pbkdf2: 0, sign: 0, verify: 0 };
			pbkdf2('pw', 's', 1000, 32, 'sha256', () => {
				calls.pbkdf2++;
				throw new Error('boom pbkdf2');
			});
			sign('sha256', Buffer.from('m'), rsa[1].priv, () => {
				calls.sign++;
				throw new Error('boom sign');
			});
			verify(null, Buffer.from('m'), ed.pub, Buffer.alloc(64), () => {
				calls.verify++;
				throw new Error('boom verify');
			});
			await new Promise((resolve) => setTimeout(resolve, 200));
			process.off('unhandledRejection', onUnhandled);
			expect(calls).toEqual({ pbkdf2: 1, sign: 1, verify: 1 });
			expect(thrown.map((e) => (e as Error).message).sort()).toEqual(['boom pbkdf2', 'boom sign', 'boom verify']);
			expect(unhandled).toEqual([]);
		});
	});
}

describe('argument errors are thrown by the call itself, as in Node', () => {
	const cb = () => {};
	it('pbkdf2', () => {
		const cases: [string, unknown[]][] = [
			['no callback', ['pw', 's', 1, 32, 'sha256']],
			['callback not a function', ['pw', 's', 1, 32, 'sha256', 5]],
			['unknown digest', ['pw', 's', 1, 32, 'foo', cb]],
			['digest undefined', ['pw', 's', 1, 32, undefined, cb]],
			['digest omitted', ['pw', 's', 1, 32, cb]],
			['iterations 0', ['pw', 's', 0, 32, 'sha256', cb]],
			['iterations -1', ['pw', 's', -1, 32, 'sha256', cb]],
			['iterations 1.5', ['pw', 's', 1.5, 32, 'sha256', cb]],
			['iterations string', ['pw', 's', '1', 32, 'sha256', cb]],
			['iterations too big', ['pw', 's', 2 ** 31, 32, 'sha256', cb]],
			['keylen -1', ['pw', 's', 1, -1, 'sha256', cb]],
			['keylen 1.5', ['pw', 's', 1, 1.5, 'sha256', cb]],
			['keylen string', ['pw', 's', 1, '3', 'sha256', cb]],
			['password number', [5, 's', 1, 32, 'sha256', cb]],
			['salt number', ['pw', 5, 1, 32, 'sha256', cb]],
			['salt null', ['pw', null, 1, 32, 'sha256', cb]],
			['bad digest and no callback', ['pw', 's', 1, 32, 'foo']],
			['bad iterations and bad digest', ['pw', 's', 0, 32, 'foo', cb]],
		];
		for (const backend of BACKENDS) {
			setCryptoBackendForTests(backend);
			for (const [label, args] of cases) {
				const theirs = nodeError(() => nodeAny.pbkdf2(...args));
				expect(theirs, `Node throws: ${label}`).toBeDefined();
				const mine = nodeError(() => lifoAny.pbkdf2(...args));
				expect(mine?.code, `${label}: ${mine?.message}`).toBe(theirs!.code);
				expect(mine?.constructor.name, label).toBe(theirs!.constructor.name);
				if (theirs!.code !== 'ERR_CRYPTO_INVALID_DIGEST') expect(mine?.message, label).toBe(theirs!.message);
			}
		}
	});

	it('sign and verify', () => {
		const cases: [string, () => unknown, () => unknown][] = [
			['sign: callback not a function', () => lifoAny.sign('sha256', Buffer.from('m'), ec[0].priv, 5), () => nodeAny.sign('sha256', Buffer.from('m'), ec[0].node.privateKey, 5)],
			['sign: no key', () => lifoAny.sign('sha256', Buffer.from('m'), undefined, cb), () => nodeAny.sign('sha256', Buffer.from('m'), undefined, cb)],
			['sign: unknown digest', () => lifoAny.sign('foo', Buffer.from('m'), ec[0].priv, cb), () => nodeAny.sign('foo', Buffer.from('m'), ec[0].node.privateKey, cb)],
			['sign: data number', () => lifoAny.sign('sha256', 5, ec[0].priv, cb), () => nodeAny.sign('sha256', 5, ec[0].node.privateKey, cb)],
			['sign: public key', () => lifoAny.sign('sha256', Buffer.from('m'), ec[0].pub, cb), () => nodeAny.sign('sha256', Buffer.from('m'), ec[0].node.publicKey, cb)],
			['verify: signature string', () => lifoAny.verify('sha256', Buffer.from('m'), ec[0].pub, 'sig', cb), () => nodeAny.verify('sha256', Buffer.from('m'), ec[0].node.publicKey, 'sig', cb)],
			['verify: bad dsaEncoding', () => lifoAny.verify('sha256', Buffer.from('m'), { key: ec[0].pub, dsaEncoding: 'x' }, Buffer.alloc(64), cb), () => nodeAny.verify('sha256', Buffer.from('m'), { key: ec[0].node.publicKey, dsaEncoding: 'x' }, Buffer.alloc(64), cb)],
		];
		for (const backend of BACKENDS) {
			setCryptoBackendForTests(backend);
			for (const [label, mineCall, nodeCall] of cases) {
				const theirs = nodeError(nodeCall);
				expect(theirs, `Node throws: ${label}`).toBeDefined();
				const mine = nodeError(mineCall);
				expect(mine?.code, `${label}: ${mine?.message}`).toBe(theirs!.code);
			}
		}
	});
});

describe('which calls reach crypto.subtle', () => {
	const spies = () => {
		const subtle = globalThis.crypto.subtle;
		return {
			sign: vi.spyOn(subtle, 'sign'),
			verify: vi.spyOn(subtle, 'verify'),
			deriveBits: vi.spyOn(subtle, 'deriveBits'),
			importKey: vi.spyOn(subtle, 'importKey'),
		};
	};
	const msg = Buffer.from('m');

	it('eligible callback calls use it', async () => {
		const s = spies();
		await ok(pPbkdf2('pw', 's', 1000, 32, 'sha256'), 'pbkdf2 sha256');
		await ok(pPbkdf2('pw', 's', 1000, 32, 'sha1'), 'pbkdf2 sha1');
		expect(s.deriveBits).toHaveBeenCalledTimes(2);
		const signs: [string | null, unknown][] = [
			['sha256', rsa[1].priv],
			['sha384', { key: rsa[1].priv, padding: PSS, saltLength: -1 }],
			['sha512', { key: rsa[1].priv, padding: PSS }],
			['sha256', ec[0].priv],
			['sha256', { key: ec[1].priv, dsaEncoding: 'ieee-p1363' }],
			[null, ed.priv],
		];
		for (const [alg, key] of signs) await ok(pSign(alg, msg, key), `sign ${alg}`);
		expect(s.sign).toHaveBeenCalledTimes(signs.length);
		const sig = real.sign('sha256', msg, ec[0].node.privateKey);
		await ok(pVerify('sha256', msg, ec[0].pub, sig), 'verify ec');
		await ok(pVerify('sha256', msg, { key: rsa[1].pub, padding: PSS, saltLength: -1 }, Buffer.alloc(256)), 'verify pss -1');
		await ok(pVerify('sha256', msg, { key: rsa[1].pub, padding: PSS, saltLength: 32 }, Buffer.alloc(256)), 'verify pss 32');
		await ok(pVerify(null, msg, ed.pub, Buffer.alloc(64)), 'verify ed');
		expect(s.verify).toHaveBeenCalledTimes(4);
	});

	it('imports a KeyObject once per use and algorithm', async () => {
		const k = pair('rsa-2048-cache', real.generateKeyPairSync('rsa', { modulusLength: 2048 }));
		const s = spies();
		for (let i = 0; i < 3; i++) await ok(pSign('sha256', msg, k.priv), 'sign');
		expect(s.importKey).toHaveBeenCalledTimes(1);
		await ok(pSign('sha384', msg, k.priv), 'sign sha384');
		await ok(pSign('sha256', msg, { key: k.priv, padding: PSS }), 'sign pss');
		const sig = await ok(pSign('sha256', msg, k.priv), 'sign');
		await ok(pVerify('sha256', msg, k.priv, sig), 'verify with the private key');
		await ok(pVerify('sha256', msg, k.priv, sig), 'verify again');
		expect(s.importKey).toHaveBeenCalledTimes(4);
		expect(s.sign).toHaveBeenCalledTimes(6);
	});

	it('ineligible and synchronous calls do not', async () => {
		const s = spies();
		await ok(pPbkdf2('pw', 's', 10, 32, 'md5'), 'pbkdf2 md5');
		await ok(pPbkdf2('pw', 's', 10, 0, 'sha256'), 'pbkdf2 keylen 0');
		pbkdf2Sync('pw', 's', 10, 32, 'sha256');
		await ok(pSign('md5', msg, rsa[1].priv), 'sign md5');
		await ok(pSign('md5', msg, ec[0].priv), 'sign ec md5');
		await ok(pVerify('sha256', msg, { key: rsa[1].pub, padding: PSS }, Buffer.alloc(256)), 'verify pss auto');
		await ok(pVerify('sha256', msg, { key: rsa[1].pub, padding: PSS, saltLength: -2 }, Buffer.alloc(256)), 'verify pss -2');
		await ok(pVerify('sha256', msg, ec[0].pub, Buffer.from('not der')), 'verify malformed DER');
		await ok(pVerify('sha256', msg, rsa[1].pub, Buffer.alloc(10)), 'verify short RSA signature');
		expect((await pSign('sha256', msg, { key: rsa[1].priv, padding: 6, saltLength: 1000 })).err?.code).toBe('ERR_OSSL_RSA_DATA_TOO_LARGE_FOR_KEY_SIZE');
		expect((await pSign('sha256', msg, { key: rsa[1].priv, padding: 5 })).err?.code).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
		sign('sha256', msg, rsa[1].priv);
		verify('sha256', msg, ec[0].pub, Buffer.alloc(64));
		createSign('sha256').update(msg).sign(ec[0].priv);
		for (const spy of Object.values(s)) expect(spy).not.toHaveBeenCalled();
	});

	it('the JS backend never touches it', async () => {
		setCryptoBackendForTests('js');
		const s = spies();
		await ok(pPbkdf2('pw', 's', 10, 32, 'sha256'), 'pbkdf2');
		await ok(pSign(null, msg, ed.priv), 'sign');
		await ok(pVerify('sha256', msg, ec[0].pub, real.sign('sha256', msg, ec[0].node.privateKey)), 'verify');
		for (const spy of Object.values(s)) expect(spy).not.toHaveBeenCalled();
	});

	it('without crypto.subtle (an insecure context) the JS code answers', async () => {
		const { getRandomValues, randomUUID } = globalThis.crypto;
		vi.stubGlobal('crypto', { getRandomValues: getRandomValues.bind(globalThis.crypto), randomUUID: randomUUID.bind(globalThis.crypto) });
		const key = await ok(pPbkdf2('pw', 's', 100, 32, 'sha256'), 'pbkdf2');
		expect(key.toString('hex')).toBe(real.pbkdf2Sync('pw', 's', 100, 32, 'sha256').toString('hex'));
		const sig = await ok(pSign('sha256', msg, { key: rsa[1].priv, padding: PSS }), 'sign pss');
		expect(real.verify('sha256', msg, { key: rsa[1].node.publicKey, padding: PSS }, sig)).toBe(true);
		expect(await ok(pVerify('sha256', msg, rsa[1].pub, real.sign('sha256', msg, rsa[1].node.privateKey)), 'verify')).toBe(true);
	});

	it('if Web Crypto fails, the JS code answers (and the forced subtle backend reports the failure)', async () => {
		const subtle = globalThis.crypto.subtle;
		const failure = () => Promise.reject(new DOMException('engine says no', 'NotSupportedError'));
		vi.spyOn(subtle, 'deriveBits').mockImplementation(failure);
		vi.spyOn(subtle, 'sign').mockImplementation(failure);
		vi.spyOn(subtle, 'verify').mockImplementation(failure);
		const importKey = vi.spyOn(subtle, 'importKey');
		const key = await ok(pPbkdf2('pw', 's', 100, 32, 'sha256'), 'pbkdf2');
		expect(key.toString('hex')).toBe(real.pbkdf2Sync('pw', 's', 100, 32, 'sha256').toString('hex'));
		const sig = await ok(pSign(null, msg, ed.priv), 'sign');
		expect(sig.toString('hex')).toBe(real.sign(null, msg, ed.node.privateKey).toString('hex'));
		expect(await ok(pVerify(null, msg, ed.pub, sig), 'verify')).toBe(true);
		setCryptoBackendForTests('subtle');
		expect((await pPbkdf2('pw', 's', 100, 32, 'sha256')).err?.message).toBe('engine says no');
		expect((await pVerify(null, msg, ed.pub, sig)).err?.message).toBe('engine says no');
		setCryptoBackendForTests('auto');
		// importKey throwing synchronously, as a broken engine might (a key not imported before).
		const fresh = pair('ec-fresh', real.generateKeyPairSync('ec', { namedCurve: 'P-384' }));
		importKey.mockImplementation(() => {
			throw new TypeError('no');
		});
		const ecSig = await ok(pSign('sha256', msg, fresh.priv), 'sign with a throwing importKey');
		expect(real.verify('sha256', msg, fresh.node.publicKey, ecSig)).toBe(true);

		setCryptoBackendForTests('subtle');
		expect((await pSign('sha384', msg, fresh.priv)).err?.message).toBe('no');
	});
});
