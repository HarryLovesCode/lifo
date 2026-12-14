import { describe, expect, it } from 'vitest';
import * as real from 'node:crypto';
import lifo, { createHmac, createSecretKey, KeyObject, timingSafeEqual } from '../../src/node-compat/crypto.js';
import { types } from '../../src/node-compat/util.js';

const rand = (n: number) => new Uint8Array(real.randomBytes(n));
// Node's typings reject some inputs these tests feed it on purpose (bad arguments, string keys).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const nodeAny = real as any;

/** Run `f` against lifo and against Node and expect the same error class and code. */
function sameError(lifoCall: () => unknown, nodeCall: () => unknown): void {
	let nodeErr: (Error & { code?: string }) | undefined;
	try {
		nodeCall();
	} catch (e) {
		nodeErr = e as Error & { code?: string };
	}
	expect(nodeErr, 'Node threw').toBeDefined();
	let lifoErr: (Error & { code?: string }) | undefined;
	try {
		lifoCall();
	} catch (e) {
		lifoErr = e as Error & { code?: string };
	}
	expect(lifoErr, `lifo threw (Node: ${nodeErr!.code} ${nodeErr!.message})`).toBeDefined();
	expect(lifoErr!.code).toBe(nodeErr!.code);
	expect(lifoErr!.constructor.name).toBe(nodeErr!.constructor.name);
}

describe('crypto.createSecretKey', () => {
	it('makes a secret KeyObject from every binary input type and from strings with an encoding', () => {
		const bytes = rand(32);
		const inputs: [unknown, string?][] = [
			[Buffer.from(bytes)],
			[bytes],
			[bytes.buffer],
			[new DataView(bytes.buffer, 4, 8)],
			[new Uint16Array(bytes.buffer, 0, 4)],
			['a secret'],
			['616263', 'hex'],
			['YWJj', 'base64'],
			['', undefined],
		];
		for (const [input, enc] of inputs) {
			const ours = createSecretKey(input as never, enc);
			const theirs = nodeAny.createSecretKey(input as never, enc as never);
			expect(ours).toBeInstanceOf(KeyObject);
			expect(ours.type).toBe('secret');
			expect(ours.symmetricKeySize).toBe(theirs.symmetricKeySize);
			expect(ours.asymmetricKeyType).toBeUndefined();
			expect(ours.asymmetricKeyDetails).toBeUndefined();
			expect(Buffer.from(ours.export() as Buffer).equals(theirs.export())).toBe(true);
		}
	});

	it('copies its input, and export() returns a copy', () => {
		const src = Buffer.from('abc');
		const key = createSecretKey(src);
		src[0] = 0;
		const out = key.export() as Buffer;
		out[1] = 0;
		expect((key.export() as Buffer).toString()).toBe('abc');
	});

	it('exports to buffer and JWK exactly as Node does', () => {
		for (const len of [0, 1, 16, 32, 33, 64, 100]) {
			const bytes = rand(len);
			const ours = createSecretKey(bytes);
			const theirs = nodeAny.createSecretKey(bytes);
			expect(Buffer.from(ours.export({ format: 'buffer' }) as Buffer).equals(theirs.export({ format: 'buffer' }))).toBe(true);
			expect(JSON.stringify(ours.export({ format: 'jwk' }))).toBe(JSON.stringify(theirs.export({ format: 'jwk' })));
			expect(Buffer.from(ours.export({}) as Buffer).equals(theirs.export({}))).toBe(true);
		}
	});

	it('round-trips a JWK through Node', () => {
		const jwk = createSecretKey(rand(48)).export({ format: 'jwk' }) as { k: string };
		const back = nodeAny.createSecretKey(Buffer.from(jwk.k, 'base64url'));
		expect(createSecretKey(Buffer.from(jwk.k, 'base64url')).equals(createSecretKey(back.export()))).toBe(true);
	});

	it('throws the errors Node throws', () => {
		for (const bad of [5, undefined, null, {}, [1, 2], true]) {
			sameError(() => createSecretKey(bad as never), () => nodeAny.createSecretKey(bad as never));
		}
		sameError(() => createSecretKey(createSecretKey('a') as never), () => nodeAny.createSecretKey(nodeAny.createSecretKey('a') as never));
		const ours = createSecretKey('abc');
		const theirs = nodeAny.createSecretKey('abc');
		for (const opts of ['x', null, 5]) sameError(() => ours.export(opts as never), () => theirs.export(opts as never));
		for (const format of ['pem', 'der', 'xyz']) sameError(() => ours.export({ format }), () => theirs.export({ format: format as never }));
	});
});

describe('KeyObject', () => {
	it('is a class that programs can test with instanceof, with the toStringTag and subclass name of Node', () => {
		const key = createSecretKey('k');
		expect(key instanceof KeyObject).toBe(true);
		expect(Object.prototype.toString.call(key)).toBe(Object.prototype.toString.call(nodeAny.createSecretKey('k')));
		expect(key.constructor.name).toBe(nodeAny.createSecretKey('k').constructor.name);
		expect(Object.keys(key)).toEqual(Object.keys(nodeAny.createSecretKey('k')));
		expect(lifo.KeyObject).toBe(KeyObject);
		expect(lifo.createSecretKey).toBe(createSecretKey);
	});

	it('cannot be constructed without a key handle', () => {
		sameError(() => new (KeyObject as never as new (t: string, h: unknown) => unknown)('secret', {}), () => new nodeAny.KeyObject('secret', {}));
		sameError(() => new (KeyObject as never as new (t: string) => unknown)('secret'), () => new (real.KeyObject as never as new (t: string) => unknown)('secret'));
		sameError(() => new (KeyObject as never as new (t: string, h: unknown) => unknown)('foo', {}), () => new nodeAny.KeyObject('foo' as never, {}));
	});

	it('equals() compares type and key material', () => {
		const bytes = rand(32);
		const a = createSecretKey(bytes);
		expect(a.equals(createSecretKey(Buffer.from(bytes)))).toBe(true);
		const other = Buffer.from(bytes);
		other[31] ^= 1;
		expect(a.equals(createSecretKey(other))).toBe(false);
		expect(a.equals(createSecretKey(bytes.subarray(0, 31)))).toBe(false);
		expect(createSecretKey('').equals(createSecretKey(new Uint8Array(0)))).toBe(true);
		sameError(() => a.equals('x' as never), () => nodeAny.createSecretKey(bytes).equals('x' as never));
		sameError(() => a.equals({} as never), () => nodeAny.createSecretKey(bytes).equals({} as never));
	});

	it('KeyObject.from() refuses non-CryptoKeys as Node does', () => {
		for (const bad of [undefined, {}, 'x', createSecretKey('a')]) sameError(() => KeyObject.from(bad), () => real.KeyObject.from(bad as never));
	});

	it('KeyObject.from(CryptoKey) throws a clear error: the key material is only available asynchronously', async () => {
		const ck = await crypto.subtle.importKey('raw', new Uint8Array(16), { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);
		expect(() => KeyObject.from(ck)).toThrow(/asynchronously/);
		try {
			KeyObject.from(ck);
		} catch (e) {
			expect((e as { code?: string }).code).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
		}
		expect(() => createHmac('sha256', ck as never)).toThrow(/asynchronously/);
	});

	it('toCryptoKey() throws rather than pretend', () => {
		expect(() => createSecretKey('a').toCryptoKey()).toThrow(/not supported/);
	});
});

describe('createHmac with a KeyObject', () => {
	it('uses the key material, for every digest and key size, matching Node', () => {
		for (const algo of ['md5', 'sha1', 'sha256', 'sha384', 'sha512']) {
			for (const len of [0, 1, 32, 64, 65, 128, 129, 200]) {
				const bytes = rand(len);
				const data = rand(100);
				const want = real.createHmac(algo, nodeAny.createSecretKey(bytes)).update(data).digest('hex');
				expect(createHmac(algo, createSecretKey(bytes)).update(data).digest('hex')).toBe(want);
				expect(createHmac(algo, bytes).update(data).digest('hex')).toBe(want);
			}
		}
	});

	it('gives the HS256 signature of a known JWT (RFC 7515 appendix A.1)', () => {
		const k = 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';
		const signingInput =
			'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
		const key = createSecretKey(Buffer.from(k, 'base64url'));
		expect(createHmac('sha256', key).update(signingInput).digest('base64url')).toBe('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk');
	});

	it('refuses public and private keys as Node does', () => {
		const { privateKey, publicKey } = real.generateKeyPairSync('ed25519');
		expect(() => real.createHmac('sha256', privateKey)).toThrow();
		expect(() => real.createHmac('sha256', publicKey)).toThrow();
		// The lifo equivalents are covered with lifo keys in crypto-keys.test.ts.
		const sig = createHmac('sha256', createSecretKey('k')).update('x').digest();
		expect(timingSafeEqual(sig as Buffer, real.createHmac('sha256', 'k').update('x').digest())).toBe(true);
	});
});

describe('util.types', () => {
	it('isKeyObject recognises lifo KeyObjects only', () => {
		expect(types.isKeyObject(createSecretKey('a'))).toBe(true);
		for (const v of [{}, null, undefined, 'x', Buffer.from('a'), { type: 'secret' }]) expect(types.isKeyObject(v)).toBe(false);
	});

	it('isCryptoKey recognises Web Crypto keys', async () => {
		const ck = await crypto.subtle.importKey('raw', new Uint8Array(16), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
		expect(types.isCryptoKey(ck)).toBe(true);
		for (const v of [{}, null, createSecretKey('a'), Buffer.from('a')]) expect(types.isCryptoKey(v)).toBe(false);
	});
});

describe('crypto module surface', () => {
	it('exposes webcrypto and the RSA constants with Node values', () => {
		expect(lifo.webcrypto).toBe(globalThis.crypto);
		for (const name of ['RSA_PKCS1_PADDING', 'RSA_NO_PADDING', 'RSA_PKCS1_OAEP_PADDING', 'RSA_X931_PADDING', 'RSA_PKCS1_PSS_PADDING', 'RSA_PSS_SALTLEN_DIGEST', 'RSA_PSS_SALTLEN_MAX_SIGN', 'RSA_PSS_SALTLEN_AUTO'] as const) {
			expect(lifo.constants[name], name).toBe(real.constants[name]);
		}
	});
});
