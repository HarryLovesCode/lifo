import { describe, expect, it } from 'vitest';
import * as real from 'node:crypto';
import lifo, { createPrivateKey, createPublicKey, createSecretKey, KeyObject } from '../../src/node-compat/crypto.js';
import { der, encodeDer } from '../../src/node-compat/crypto-asn1.js';
import { types } from '../../src/node-compat/util.js';

// Node's typings reject some inputs these tests feed it on purpose (bad arguments, partial JWKs).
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

function unsupportedError(f: () => unknown, mention: RegExp): void {
	const e = caught(f);
	expect(e, 'threw').toBeDefined();
	expect(e!.code, e!.message).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
	expect(e!.message).toMatch(mention);
	expect(e!.message).toMatch(/not supported by lifo's node:crypto/);
}

interface Fixture {
	name: string;
	pair: real.KeyPairKeyObjectResult;
	privateTypes: string[];
	publicTypes: string[];
}

const fixtures: Fixture[] = [
	...[1024, 2048, 2049, 3072, 4096].map((modulusLength) => ({
		name: `rsa-${modulusLength}`,
		pair: real.generateKeyPairSync('rsa', { modulusLength }),
		privateTypes: ['pkcs8', 'pkcs1'],
		publicTypes: ['spki', 'pkcs1'],
	})),
	{
		name: 'rsa-2048-e3',
		pair: real.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 3 }),
		privateTypes: ['pkcs8', 'pkcs1'],
		publicTypes: ['spki', 'pkcs1'],
	},
	...['P-256', 'P-384', 'P-521'].map((namedCurve) => ({
		name: `ec-${namedCurve}`,
		pair: real.generateKeyPairSync('ec', { namedCurve }),
		privateTypes: ['pkcs8', 'sec1'],
		publicTypes: ['spki'],
	})),
	{ name: 'ed25519', pair: real.generateKeyPairSync('ed25519'), privateTypes: ['pkcs8'], publicTypes: ['spki'] },
];

/** Byte strings as hex, so Node's Buffer and lifo's Buffer compare by content. */
function hexBytes(v: unknown): unknown {
	return v instanceof Uint8Array ? `hex:${Buffer.from(v).toString('hex')}` : v;
}

/** Every encoding Node writes for a key, keyed by a label. */
function nodeEncodings(key: real.KeyObject, typesFor: string[]): Record<string, unknown> {
	const out: Record<string, unknown> = { jwk: key.export({ format: 'jwk' }) };
	for (const type of typesFor) {
		for (const format of ['pem', 'der']) out[`${format}-${type}`] = (key as any).export({ format, type });
	}
	return out;
}

const hexed = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, hexBytes(v)]));

/** What createPrivateKey/createPublicKey takes for each encoding Node wrote. */
function inputs(encodings: Record<string, unknown>): [string, unknown][] {
	return Object.entries(encodings).map(([label, value]) => {
		if (label === 'jwk') return [label, { key: value, format: 'jwk' }];
		const [format, type] = label.split('-');
		return format === 'pem' ? [label, value] : [label, { key: value, format: 'der', type }];
	});
}

function lifoEncodings(key: KeyObject, typesFor: string[]): Record<string, unknown> {
	const out: Record<string, unknown> = { jwk: key.export({ format: 'jwk' }) };
	for (const type of typesFor) for (const format of ['pem', 'der']) out[`${format}-${type}`] = hexBytes(key.export({ format, type }));
	return out;
}

describe('createPrivateKey / createPublicKey: every encoding round-trips byte-identical to Node', () => {
	for (const f of fixtures) {
		it(f.name, () => {
			const nodePrivateRaw = nodeEncodings(f.pair.privateKey, f.privateTypes);
			const nodePublicRaw = nodeEncodings(f.pair.publicKey, f.publicTypes);
			const nodePrivate = hexed(nodePrivateRaw);
			const nodePublic = hexed(nodePublicRaw);
			for (const [label, input] of inputs(nodePrivateRaw)) {
				const key = createPrivateKey(input);
				expect(key.type).toBe('private');
				expect(lifoEncodings(key, f.privateTypes), `private from ${label}`).toEqual(nodePrivate);
				// The public key derived from a private one, through createPublicKey(input) and createPublicKey(KeyObject).
				expect(lifoEncodings(createPublicKey(input), f.publicTypes), `public derived from ${label}`).toEqual(nodePublic);
				expect(lifoEncodings(createPublicKey(key), f.publicTypes), `public from private KeyObject (${label})`).toEqual(nodePublic);
			}
			for (const [label, input] of inputs(nodePublicRaw)) {
				const key = createPublicKey(input);
				expect(key.type).toBe('public');
				expect(lifoEncodings(key, f.publicTypes), `public from ${label}`).toEqual(nodePublic);
			}
		});
	}

	it('Node reads back what lifo writes', () => {
		for (const f of fixtures) {
			const key = createPrivateKey(f.pair.privateKey.export({ format: 'pem', type: 'pkcs8' }));
			for (const type of f.privateTypes) {
				const pem = key.export({ format: 'pem', type }) as string;
				expect(real.createPrivateKey(pem).equals(f.pair.privateKey), `${f.name} ${type}`).toBe(true);
			}
			const jwk = key.export({ format: 'jwk' }) as real.JsonWebKey;
			expect(real.createPrivateKey({ key: jwk, format: 'jwk' }).equals(f.pair.privateKey)).toBe(true);
		}
	});

	it('JWK member order matches Node exactly', () => {
		for (const f of fixtures) {
			const priv = createPrivateKey(f.pair.privateKey.export({ format: 'pem', type: 'pkcs8' }));
			expect(Object.keys(priv.export({ format: 'jwk' }) as object), f.name).toEqual(Object.keys(f.pair.privateKey.export({ format: 'jwk' })));
			expect(Object.keys(createPublicKey(priv).export({ format: 'jwk' }) as object), f.name).toEqual(
				Object.keys(f.pair.publicKey.export({ format: 'jwk' })),
			);
		}
	});
});

describe('KeyObject asymmetric properties', () => {
	it('asymmetricKeyType and asymmetricKeyDetails equal Node, symmetricKeySize is undefined', () => {
		for (const f of fixtures) {
			for (const nodeKey of [f.pair.privateKey, f.pair.publicKey]) {
				const key =
					nodeKey.type === 'private'
						? createPrivateKey(nodeKey.export({ format: 'pem', type: 'pkcs8' }))
						: createPublicKey(nodeKey.export({ format: 'pem', type: 'spki' }));
				expect(key.asymmetricKeyType, f.name).toBe(nodeKey.asymmetricKeyType);
				expect(key.asymmetricKeyDetails, f.name).toEqual(nodeKey.asymmetricKeyDetails);
				expect(key.symmetricKeySize).toBeUndefined();
			}
		}
	});

	it('has Node class shape: instanceof, class names, isKeyObject, toStringTag, no own keys', () => {
		const f = fixtures[6];
		const priv = createPrivateKey(f.pair.privateKey.export({ format: 'pem', type: 'pkcs8' }));
		const pub = createPublicKey(priv);
		for (const [mine, theirs] of [
			[priv, f.pair.privateKey],
			[pub, f.pair.publicKey],
		] as const) {
			expect(mine).toBeInstanceOf(KeyObject);
			expect(mine.constructor.name).toBe(theirs.constructor.name);
			expect(Object.getPrototypeOf(Object.getPrototypeOf(mine)).constructor.name).toBe(
				Object.getPrototypeOf(Object.getPrototypeOf(theirs)).constructor.name,
			);
			expect(Object.prototype.toString.call(mine)).toBe(Object.prototype.toString.call(theirs));
			expect(Object.keys(mine)).toEqual(Object.keys(theirs));
			expect(types.isKeyObject(mine)).toBe(true);
		}
	});

	it('equals compares key material the way Node does', () => {
		const a = fixtures[6].pair;
		const b = fixtures[7].pair;
		const ed = fixtures[9].pair;
		const lifoKey = (k: real.KeyObject) =>
			k.type === 'private' ? createPrivateKey(k.export({ format: 'pem', type: 'pkcs8' })) : createPublicKey(k.export({ format: 'pem', type: 'spki' }));
		const pairs: [real.KeyObject, real.KeyObject][] = [
			[a.privateKey, a.privateKey],
			[a.publicKey, a.publicKey],
			[a.privateKey, a.publicKey],
			[a.publicKey, b.publicKey],
			[a.privateKey, b.privateKey],
			[ed.privateKey, ed.privateKey],
			[ed.publicKey, a.publicKey],
			[fixtures[0].pair.privateKey, fixtures[0].pair.privateKey],
			[fixtures[0].pair.publicKey, fixtures[1].pair.publicKey],
		];
		for (const [x, y] of pairs) {
			// Node's equals() across key types returns false but leaves an OpenSSL error queued that a
			// later Node call then throws, so the oracle is only asked about keys of the same type.
			const want = x.asymmetricKeyType === y.asymmetricKeyType ? x.equals(y) : false;
			expect(lifoKey(x).equals(lifoKey(y))).toBe(want);
		}
		// The same key loaded from different encodings is equal.
		const fromJwk = createPrivateKey({ key: a.privateKey.export({ format: 'jwk' }), format: 'jwk' });
		const fromSec1 = createPrivateKey({ key: a.privateKey.export({ format: 'der', type: 'sec1' }), format: 'der', type: 'sec1' });
		expect(fromJwk.equals(fromSec1)).toBe(true);
		expect(fromJwk.equals(createSecretKey(Buffer.alloc(32)))).toBe(false);
		sameError(
			() => fromJwk.equals('x' as never),
			() => a.privateKey.equals('x' as never),
		);
	});
});

describe('key input forms', () => {
	const ec = fixtures[6].pair;
	const rsa = fixtures[1].pair;

	it('takes PEM as a string, a Buffer, a Uint8Array and { key, format: "pem" }, with text around it', () => {
		const pem = ec.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
		const want = ec.privateKey.export({ format: 'jwk' });
		const forms: unknown[] = [
			pem,
			Buffer.from(pem),
			new Uint8Array(Buffer.from(pem)),
			{ key: pem },
			{ key: pem, format: 'pem' },
			{ key: Buffer.from(pem), format: 'pem' },
			`Bag Attributes\n  friendlyName: test\n${pem}trailing text\n`,
			pem.replace(/\n/g, '\r\n'),
		];
		for (const form of forms) {
			expect(createPrivateKey(form).export({ format: 'jwk' })).toEqual(want);
			expect(nodeAny.createPrivateKey(form).export({ format: 'jwk' })).toEqual(want);
		}
	});

	it('takes DER as a hex or base64 string with an encoding', () => {
		const derBytes = rsa.publicKey.export({ format: 'der', type: 'spki' });
		for (const encoding of ['hex', 'base64'] as const) {
			const input = { key: derBytes.toString(encoding), format: 'der', type: 'spki', encoding };
			expect(createPublicKey(input).export({ format: 'jwk' })).toEqual(nodeAny.createPublicKey(input).export({ format: 'jwk' }));
		}
	});

	it('skips an EC PARAMETERS block in front of the key, as openssl ecparam -genkey writes', () => {
		const pem = `-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n${ec.privateKey.export({ format: 'pem', type: 'sec1' })}`;
		expect(createPrivateKey(pem).export({ format: 'jwk' })).toEqual(real.createPrivateKey(pem).export({ format: 'jwk' }));
	});

	it('createPublicKey reads private PEM, pkcs1/pkcs8/sec1 DER and private JWK, deriving the public key', () => {
		for (const f of [fixtures[1], fixtures[7], fixtures[9]]) {
			const want = f.pair.publicKey.export({ format: 'jwk' });
			for (const type of f.privateTypes) {
				const input = { key: f.pair.privateKey.export({ format: 'der', type: type as 'pkcs8' }), format: 'der', type };
				expect(createPublicKey(input).export({ format: 'jwk' })).toEqual(want);
				expect(nodeAny.createPublicKey(input).export({ format: 'jwk' })).toEqual(want);
			}
			expect(createPublicKey({ key: f.pair.privateKey.export({ format: 'jwk' }), format: 'jwk' }).export({ format: 'jwk' })).toEqual(want);
		}
	});

	it('createPublicKey reads the key out of an X.509 certificate', () => {
		for (const f of [fixtures[1], fixtures[6], fixtures[8], fixtures[9]]) {
			const cert = selfSignedCertificate(f.pair);
			const want = f.pair.publicKey.export({ format: 'der', type: 'spki' });
			expect(new real.X509Certificate(cert).publicKey.export({ format: 'der', type: 'spki' }).equals(want), f.name).toBe(true);
			expect(Buffer.from(createPublicKey(cert).export({ format: 'der', type: 'spki' }) as Buffer).equals(want), f.name).toBe(true);
			expect(Buffer.from(real.createPublicKey(cert).export({ format: 'der', type: 'spki' })).equals(want)).toBe(true);
		}
	});

	it('keeps a compressed EC point compressed, as OpenSSL does', () => {
		for (const f of fixtures.filter((x) => x.name.startsWith('ec-'))) {
			const jwk = f.pair.publicKey.export({ format: 'jwk' });
			const x = Buffer.from(jwk.x!, 'base64url');
			const y = Buffer.from(jwk.y!, 'base64url');
			const point = Buffer.concat([Buffer.from([2 + (y[y.length - 1] & 1)]), x]);
			const curveOid = { 'ec-P-256': '1.2.840.10045.3.1.7', 'ec-P-384': '1.3.132.0.34', 'ec-P-521': '1.3.132.0.35' }[f.name]!;
			const compressed = Buffer.from(der.seq(der.seq(der.oid('1.2.840.10045.2.1'), der.oid(curveOid)), der.bits(point)));
			const input = { key: compressed, format: 'der', type: 'spki' } as const;
			const mine = createPublicKey(input);
			const theirs = real.createPublicKey(input);
			expect(Buffer.from(mine.export({ format: 'der', type: 'spki' }) as Buffer).equals(theirs.export({ format: 'der', type: 'spki' }))).toBe(true);
			expect(mine.export({ format: 'jwk' })).toEqual(theirs.export({ format: 'jwk' }));
			expect(mine.equals(createPublicKey(f.pair.publicKey.export({ format: 'pem', type: 'spki' })))).toBe(true);
		}
	});

	it('an EC private key without its optional public key is written back without it, as OpenSSL does', () => {
		for (const f of fixtures.filter((x) => x.name.startsWith('ec-'))) {
			const curveOid = { 'ec-P-256': '1.2.840.10045.3.1.7', 'ec-P-384': '1.3.132.0.34', 'ec-P-521': '1.3.132.0.35' }[f.name]!;
			const d = Buffer.from(f.pair.privateKey.export({ format: 'jwk' }).d!, 'base64url');
			const sec1 = Buffer.from(der.seq(der.uint(1n), der.octets(d), der.explicit(0, der.oid(curveOid))));
			const algId = der.seq(der.oid('1.2.840.10045.2.1'), der.oid(curveOid));
			const pkcs8 = Buffer.from(der.seq(der.uint(0n), algId, der.octets(der.seq(der.uint(1n), der.octets(d)))));
			for (const input of [
				{ key: sec1, format: 'der', type: 'sec1' },
				{ key: pkcs8, format: 'der', type: 'pkcs8' },
			] as const) {
				const mine = createPrivateKey(input);
				const theirs = real.createPrivateKey(input);
				for (const type of ['pkcs8', 'sec1'] as const) {
					const want = theirs.export({ format: 'der', type });
					expect(Buffer.from(mine.export({ format: 'der', type }) as Uint8Array).equals(want), `${f.name} ${input.type} -> ${type}`).toBe(true);
				}
				expect(mine.export({ format: 'jwk' })).toEqual(theirs.export({ format: 'jwk' }));
				expect(mine.equals(createPrivateKey(f.pair.privateKey.export({ format: 'pem', type: 'pkcs8' })))).toBe(true);
				expect(createPublicKey(mine).export({ format: 'pem', type: 'spki' })).toBe(f.pair.publicKey.export({ format: 'pem', type: 'spki' }));
			}
		}
	});

	it('reads an Ed25519 PKCS#8 v2 key (with its public key) and writes the v1 form, as Node does', () => {
		const pair = fixtures[9].pair;
		const jwk = pair.privateKey.export({ format: 'jwk' });
		const seed = Buffer.from(jwk.d!, 'base64url');
		const pub = Buffer.from(jwk.x!, 'base64url');
		const body = Buffer.concat([Buffer.from('020101300506032b657004220420', 'hex'), seed, Buffer.from('812100', 'hex'), pub]);
		const v2 = Buffer.concat([Buffer.from([0x30, body.length]), body]);
		const input = { key: v2, format: 'der', type: 'pkcs8' } as const;
		const want = real.createPrivateKey(input).export({ format: 'der', type: 'pkcs8' });
		expect(Buffer.from(createPrivateKey(input).export({ format: 'der', type: 'pkcs8' }) as Uint8Array).equals(want)).toBe(true);
	});

	it('Ed25519 JWK: d decides the public key; a JWK without x is refused as in Node', () => {
		const jwk = fixtures[9].pair.privateKey.export({ format: 'jwk' });
		const other = fixtures[9].pair.publicKey.export({ format: 'jwk' });
		const mismatched = { ...jwk, x: Buffer.alloc(32, 9).toString('base64url') };
		expect(createPrivateKey({ key: mismatched, format: 'jwk' }).export({ format: 'jwk' })).toEqual(
			real.createPrivateKey({ key: mismatched, format: 'jwk' }).export({ format: 'jwk' }),
		);
		expect(createPublicKey({ key: mismatched, format: 'jwk' }).export({ format: 'jwk' })).toEqual(other);
		const { x: _x, ...noX } = jwk;
		sameError(
			() => createPrivateKey({ key: noX, format: 'jwk' }),
			() => nodeAny.createPrivateKey({ key: noX, format: 'jwk' }),
		);
	});

	it('EC JWK with d: the public key is derived from d (lifo ignores a mismatched x/y)', () => {
		const a = fixtures[6].pair.privateKey.export({ format: 'jwk' });
		const b = fixtures[6].pair.publicKey.export({ format: 'jwk' });
		const otherPoint = real.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
		const key = createPrivateKey({ key: { ...a, x: otherPoint.x, y: otherPoint.y }, format: 'jwk' });
		expect(createPublicKey(key).export({ format: 'jwk' })).toEqual(b);
	});
});

/** A self-signed certificate around `pair`'s public key, built field by field and signed by Node. */
function selfSignedCertificate(pair: real.KeyPairKeyObjectResult): string {
	const name = der.seq(encodeDer(0x31, der.seq(der.oid('2.5.4.3'), encodeDer(0x0c, new TextEncoder().encode('lifo test')))));
	const time = (s: string) => encodeDer(0x17, new TextEncoder().encode(s));
	const kind = pair.privateKey.asymmetricKeyType;
	const sigAlg =
		kind === 'rsa'
			? der.seq(der.oid('1.2.840.113549.1.1.11'), der.null())
			: kind === 'ec'
				? der.seq(der.oid('1.2.840.10045.4.3.2'))
				: der.seq(der.oid('1.3.101.112'));
	const tbs = der.seq(
		der.explicit(0, der.uint(2n)),
		der.uint(0x1234n),
		sigAlg,
		name,
		der.seq(time('250101000000Z'), time('350101000000Z')),
		name,
		new Uint8Array(pair.publicKey.export({ format: 'der', type: 'spki' })),
	);
	const signature = real.sign(kind === 'ed25519' ? null : 'sha256', tbs, pair.privateKey);
	const cert = der.seq(tbs, sigAlg, der.bits(new Uint8Array(signature)));
	return `-----BEGIN CERTIFICATE-----\n${Buffer.from(cert).toString('base64').replace(/.{64}/g, '$&\n')}\n-----END CERTIFICATE-----\n`;
}

describe('export errors match Node', () => {
	const rsaPriv = fixtures[1].pair.privateKey;
	const ecPriv = fixtures[6].pair.privateKey;
	const edPriv = fixtures[9].pair.privateKey;
	const load = (k: real.KeyObject) => createPrivateKey(k.export({ format: 'pem', type: 'pkcs8' }));

	it('rejects bad options, unknown formats and types, and encodings that do not fit the key', () => {
		const cases: [real.KeyObject, unknown, boolean][] = [];
		for (const k of [rsaPriv, ecPriv, edPriv]) {
			for (const usePublic of [false, true]) {
				for (const options of [
					undefined,
					null,
					'pem',
					{},
					{ format: 'pem' },
					{ type: 'pkcs8' },
					{ format: 'foo', type: 'pkcs8' },
					{ format: 'pem', type: 'foo' },
					{ format: 'buffer' },
					{ format: 'pem', type: 'pkcs1' },
					{ format: 'der', type: 'sec1' },
					{ format: 'der', type: usePublic ? 'pkcs8' : 'spki' },
				]) {
					cases.push([k, options, usePublic]);
				}
			}
		}
		let checked = 0;
		for (const [k, options, usePublic] of cases) {
			const nodeKey = usePublic ? real.createPublicKey(k) : k;
			const lifoKey = usePublic ? createPublicKey(load(k)) : load(k);
			const nodeErr = caught(() => (nodeKey as any).export(options));
			const lifoErr = caught(() => (lifoKey as any).export(options));
			const label = `${k.asymmetricKeyType} ${usePublic ? 'public' : 'private'} ${JSON.stringify(options)}`;
			if (!nodeErr) {
				expect(lifoErr, label).toBeUndefined();
				continue;
			}
			checked++;
			expect(lifoErr, label).toBeDefined();
			expect(lifoErr!.code, `${label}: ${lifoErr!.message}`).toBe(nodeErr.code);
			expect(lifoErr!.constructor.name, label).toBe(nodeErr.constructor.name);
			expect(lifoErr!.message, label).toBe(nodeErr.message);
		}
		expect(checked).toBeGreaterThan(50);
	});

	it('refuses to encrypt an exported private key', () => {
		unsupportedError(() => load(rsaPriv).export({ format: 'pem', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: 'top secret' }), /Encrypting/);
	});
});

describe('createPrivateKey / createPublicKey errors match Node', () => {
	const ec = fixtures[6].pair;
	const rsa = fixtures[1].pair;
	const ed = fixtures[9].pair;
	const ecJwk = ec.privateKey.export({ format: 'jwk' });
	const rsaJwk = rsa.privateKey.export({ format: 'jwk' });
	const edJwk = ed.privateKey.export({ format: 'jwk' });
	const without = (o: object, k: string) => Object.fromEntries(Object.entries(o).filter(([name]) => name !== k));
	const pem = (k: real.KeyObject, type: string) => (k as any).export({ format: 'pem', type }) as string;
	const derOf = (k: real.KeyObject, type: string) => (k as any).export({ format: 'der', type }) as Buffer;

	const both: [string, unknown][] = [
		['no argument', undefined],
		['number', 5],
		['garbage PEM', '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n'],
		['not PEM', 'hello'],
		['empty string', ''],
		['truncated PEM', pem(ec.privateKey, 'pkcs8').slice(0, 100)],
		['bad format', { key: pem(ec.privateKey, 'pkcs8'), format: 'foo' }],
		['DER without type', { key: derOf(ec.privateKey, 'pkcs8'), format: 'der' }],
		['DER with bad type', { key: derOf(ec.privateKey, 'pkcs8'), format: 'der', type: 'foo' }],
		['JWK not an object', { key: 'x', format: 'jwk' }],
		['JWK without kty', { key: {}, format: 'jwk' }],
		['JWK kty oct', { key: { kty: 'oct', k: 'AAAA' }, format: 'jwk' }],
		['JWK kty foo', { key: { kty: 'foo' }, format: 'jwk' }],
		['EC JWK bad crv', { key: { ...ecJwk, crv: 'P-999' }, format: 'jwk' }],
		['EC JWK no y', { key: without(ecJwk, 'y'), format: 'jwk' }],
		['EC JWK y not a string', { key: { ...ecJwk, y: 5 }, format: 'jwk' }],
		['EC JWK short x', { key: { ...ecJwk, x: ecJwk.x!.slice(4) }, format: 'jwk' }],
		['EC JWK off-curve point', { key: without({ ...ecJwk, y: ecJwk.x }, 'd'), format: 'jwk' }],
		['OKP JWK bad crv', { key: { ...edJwk, crv: 'Ed1' }, format: 'jwk' }],
		['OKP JWK short x', { key: without({ ...edJwk, x: 'AAAA' }, 'd'), format: 'jwk' }],
		['RSA JWK no e', { key: without(rsaJwk, 'e'), format: 'jwk' }],
		['RSA JWK no n', { key: without(rsaJwk, 'n'), format: 'jwk' }],
	];

	it('null is refused (Node throws a plain TypeError from destructuring it; lifo names the argument)', () => {
		for (const f of [createPrivateKey, createPublicKey]) {
			const e = caught(() => f(null));
			expect(e).toBeInstanceOf(TypeError);
			expect(e!.code).toBe('ERR_INVALID_ARG_TYPE');
			expect(() => (f === createPrivateKey ? real.createPrivateKey : real.createPublicKey)(null as never)).toThrow(TypeError);
		}
	});

	it('createPrivateKey', () => {
		const privateOnly: [string, unknown][] = [
			['public PEM', pem(ec.publicKey, 'spki')],
			['public RSA PEM', pem(rsa.publicKey, 'pkcs1')],
			['DER typed spki', { key: derOf(ec.publicKey, 'spki'), format: 'der', type: 'spki' }],
			['public JWK', { key: ec.publicKey.export({ format: 'jwk' }), format: 'jwk' }],
			['RSA JWK no p', { key: without(rsaJwk, 'p'), format: 'jwk' }],
			['RSA JWK no qi', { key: without(rsaJwk, 'qi'), format: 'jwk' }],
			['OKP JWK short d', { key: { ...edJwk, d: 'AAAA' }, format: 'jwk' }],
			['KeyObject', ec.privateKey],
			['secret KeyObject', real.createSecretKey(Buffer.alloc(8))],
			['PEM of the wrong kind', pem(ec.privateKey, 'pkcs8').replace(/PRIVATE KEY/g, 'CERTIFICATE')],
		];
		for (const [label, input] of [...both, ...privateOnly]) {
			// lifo cannot be handed Node's own KeyObjects, so pass lifo's equivalents.
			const mine = input instanceof real.KeyObject ? (input.type === 'secret' ? createSecretKey(Buffer.alloc(8)) : createPrivateKey(pem(ec.privateKey, 'pkcs8'))) : input;
			sameError(
				() => createPrivateKey(mine),
				() => nodeAny.createPrivateKey(input),
				label,
			);
		}
	});

	it('createPublicKey', () => {
		const lifoSecret = createSecretKey(Buffer.alloc(8));
		const lifoPublic = createPublicKey(pem(ec.publicKey, 'spki'));
		sameError(
			() => createPublicKey(lifoSecret),
			() => real.createPublicKey(real.createSecretKey(Buffer.alloc(8)) as never),
		);
		sameError(
			() => createPublicKey(lifoPublic),
			() => real.createPublicKey(ec.publicKey),
		);
		const publicOnly: [string, unknown][] = [
			['DER spki typed pkcs1', { key: Buffer.from('3003020100', 'hex'), format: 'der', type: 'pkcs1' }],
		];
		for (const [label, input] of [...both, ...publicOnly]) {
			sameError(
				() => createPublicKey(input),
				() => nodeAny.createPublicKey(input),
				label,
			);
		}
	});

	it('a malformed DER key is refused, never misread', () => {
		// Flip each byte of a PKCS#8 EC key. Whatever lifo still accepts, Node accepts too, with the same
		// private scalar, and lifo's public key is the one that scalar makes (Node keeps the embedded
		// public key even when it no longer matches d; lifo derives it).
		const good = derOf(ec.privateKey, 'pkcs8');
		let accepted = 0;
		for (let i = 0; i < good.length; i++) {
			const bad = Buffer.from(good);
			bad[i] ^= 0xff;
			let mine: KeyObject | undefined;
			try {
				mine = createPrivateKey({ key: bad, format: 'der', type: 'pkcs8' });
			} catch (e) {
				expect((e as Err).code, `byte ${i}: ${(e as Err).message}`).toMatch(/^ERR_(OSSL_UNSUPPORTED|FEATURE_UNAVAILABLE_ON_PLATFORM)$/);
				continue;
			}
			accepted++;
			const theirs = real.createPrivateKey({ key: bad, format: 'der', type: 'pkcs8' }).export({ format: 'jwk' });
			const jwk = mine.export({ format: 'jwk' }) as real.JsonWebKey;
			expect(jwk.d, `byte ${i}`).toBe(theirs.d);
			const sig = lifo.sign('sha256', Buffer.from('m'), mine);
			expect(real.verify('sha256', Buffer.from('m'), { key: { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' }, sig), `byte ${i}`).toBe(true);
		}
		expect(accepted).toBeLessThan(good.length / 2);
		expect(() => createPublicKey({ key: good.subarray(0, good.length - 1), format: 'der', type: 'pkcs8' })).toThrow();
		expect(() => createPublicKey({ key: Buffer.concat([good, Buffer.from([0])]), format: 'der', type: 'pkcs8' })).toThrow();
	});
});

describe('what lifo does not support fails with a clear error', () => {
	it('encrypted private keys, in PKCS#8 and in traditional PEM', () => {
		const pair = fixtures[1].pair;
		const encrypted = [
			pair.privateKey.export({ format: 'pem', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: 'pw' }),
			pair.privateKey.export({ format: 'pem', type: 'pkcs1', cipher: 'aes-256-cbc', passphrase: 'pw' }),
		];
		for (const pem of encrypted) {
			unsupportedError(() => createPrivateKey(pem), /Encrypted private keys/);
			unsupportedError(() => createPrivateKey({ key: pem, passphrase: 'pw' }), /Encrypted private keys/);
			unsupportedError(() => createPublicKey(pem), /Encrypted private keys/);
			unsupportedError(() => lifo.sign('sha256', Buffer.from('x'), { key: pem, passphrase: 'pw' }), /Encrypted private keys/);
		}
	});

	it('key types other than RSA, EC on P-256/384/521 and Ed25519', () => {
		const others: [string, real.KeyPairKeyObjectResult, RegExp][] = [
			['x25519', real.generateKeyPairSync('x25519'), /X25519/],
			['x448', real.generateKeyPairSync('x448'), /X448/],
			['ed448', real.generateKeyPairSync('ed448'), /Ed448/],
			['dsa', real.generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 }), /DSA/],
			['rsa-pss', real.generateKeyPairSync('rsa-pss', { modulusLength: 1024 }), /RSA-PSS/],
			['secp256k1', real.generateKeyPairSync('ec', { namedCurve: 'secp256k1' }), /secp256k1/],
		];
		for (const [name, pair, mention] of others) {
			const privPem = pair.privateKey.export({ format: 'pem', type: 'pkcs8' });
			const pubPem = pair.publicKey.export({ format: 'pem', type: 'spki' });
			unsupportedError(() => createPrivateKey(privPem), mention);
			unsupportedError(() => createPublicKey(privPem), mention);
			unsupportedError(() => createPublicKey(pubPem), mention);
			unsupportedError(() => createPublicKey({ key: pair.publicKey.export({ format: 'der', type: 'spki' }), format: 'der', type: 'spki' }), mention);
			if (name !== 'dsa' && name !== 'rsa-pss') {
				unsupportedError(() => createPrivateKey({ key: pair.privateKey.export({ format: 'jwk' }), format: 'jwk' }), mention);
			}
		}
	});

	it('EC keys with explicit curve parameters', () => {
		// openssl ecparam -name prime256v1 -param_enc explicit: SEC1 with SpecifiedECDomain in [0].
		const pair = fixtures[6].pair;
		const sec1 = Buffer.from(pair.privateKey.export({ format: 'der', type: 'sec1' }));
		// Replace the named-curve OID inside [0] with an (abbreviated) SEQUENCE: lifo must refuse, not guess.
		const oid = Buffer.from('a00a06082a8648ce3d030107', 'hex');
		const at = sec1.indexOf(oid);
		expect(at).toBeGreaterThan(0);
		const explicitParams = Buffer.from(der.explicit(0, der.seq(der.uint(1n))));
		const inner = Buffer.concat([sec1.subarray(2, at), explicitParams, sec1.subarray(at + oid.length)]);
		const input = { key: Buffer.from(encodeDer(0x30, inner)), format: 'der', type: 'sec1' } as const;
		unsupportedError(() => createPrivateKey(input), /explicit curve parameters/);
	});

	it('key generation', () => {
		for (const name of ['generateKeyPair', 'generateKeyPairSync', 'generateKey', 'generateKeySync']) {
			unsupportedError(() => lifoAny[name]('ec', { namedCurve: 'P-256' }, () => {}), /key generation/);
		}
	});

	it('KeyObject.from(CryptoKey) and toCryptoKey', async () => {
		const ck = await globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
		const e = caught(() => KeyObject.from(ck.privateKey));
		expect(e?.code).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
		expect(e?.message).toMatch(/subtle\.exportKey/);
		expect(() => createPublicKey(ck.publicKey)).toThrow(/KeyObject\.from\(CryptoKey\)/);
		expect(() => lifo.sign('sha256', Buffer.from('x'), ck.privateKey)).toThrow(/KeyObject\.from\(CryptoKey\)/);
		// The supported path: export through Web Crypto, then load the key.
		const jwk = await globalThis.crypto.subtle.exportKey('jwk', ck.privateKey);
		const key = createPrivateKey({ key: jwk, format: 'jwk' });
		expect(key.asymmetricKeyDetails).toEqual({ namedCurve: 'prime256v1' });
	});
});
