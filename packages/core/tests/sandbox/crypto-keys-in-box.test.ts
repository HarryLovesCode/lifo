import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as real from 'node:crypto';
import { Sandbox } from '../../src/sandbox/Sandbox.js';

/**
 * node:crypto's KeyObject APIs as a program in a box sees them: through require('crypto'), the
 * default import of 'node:crypto' and named imports, with results checked against real Node.
 */
describe('crypto KeyObject APIs inside a box', () => {
	let box: Sandbox;
	beforeAll(async () => {
		box = await Sandbox.create();
	});
	afterAll(() => box?.destroy());

	const run = async (file: string, source: string) => {
		await box.fs.writeFile(`/home/user/${file}`, source);
		const r = await box.commands.run(`node /home/user/${file}`);
		expect(r.stderr).toBe('');
		expect(r.exitCode).toBe(0);
		return JSON.parse(r.stdout.trim()) as Record<string, unknown>;
	};

	const secretProgram = (preamble: string) => `${preamble}
const key = crypto.createSecretKey(Buffer.from('a-string-secret-at-least-256-bits-long'));
const out = {
  instanceOf: key instanceof crypto.KeyObject,
  namedSame: typeof KeyObjectNamed === 'undefined' ? true : KeyObjectNamed === crypto.KeyObject && key instanceof KeyObjectNamed,
  isKeyObject: util.types.isKeyObject(key),
  isKeyObjectPlain: util.types.isKeyObject({ type: 'secret' }),
  type: key.type,
  size: key.symmetricKeySize,
  jwk: key.export({ format: 'jwk' }),
  hs256: crypto.createHmac('sha256', key).update('header.payload').digest('base64url'),
  hs384: crypto.createHmac('sha384', key).update('header.payload').digest('hex'),
  sha384: crypto.createHash('SHA-384').update('abc').digest('hex'),
  equals: key.equals(crypto.createSecretKey('a-string-secret-at-least-256-bits-long', 'utf8')),
  hasWebcrypto: typeof crypto.webcrypto.subtle.importKey === 'function',
  pss: crypto.constants.RSA_PKCS1_PSS_PADDING,
};
console.log(JSON.stringify(out));
`;

	const expected = () => {
		const key = real.createSecretKey(Buffer.from('a-string-secret-at-least-256-bits-long'));
		return {
			instanceOf: true,
			namedSame: true,
			isKeyObject: true,
			isKeyObjectPlain: false,
			type: 'secret',
			size: 38,
			jwk: key.export({ format: 'jwk' }),
			hs256: real.createHmac('sha256', key).update('header.payload').digest('base64url'),
			hs384: real.createHmac('sha384', key).update('header.payload').digest('hex'),
			sha384: real.createHash('sha384').update('abc').digest('hex'),
			equals: true,
			hasWebcrypto: true,
			pss: 6,
		};
	};

	it("works through require('crypto')", async () => {
		const out = await run('secret.cjs', secretProgram("const crypto = require('crypto'); const util = require('util');"));
		expect(out).toEqual(expected());
	});

	it("works through import crypto from 'node:crypto' and named imports", async () => {
		const out = await run(
			'secret.mjs',
			secretProgram("import crypto from 'node:crypto'; import { KeyObject as KeyObjectNamed } from 'node:crypto'; import util from 'node:util';"),
		);
		expect(out).toEqual(expected());
	});

	it("works through import * as crypto and require('util/types')", async () => {
		const out = await run(
			'secret-ns.mjs',
			secretProgram("import * as crypto from 'node:crypto'; import { createRequire } from 'node:module'; const util = { types: createRequire(import.meta.url)('util/types') };"),
		);
		expect(out).toEqual(expected());
	});
	/**
	 * Asymmetric keys: the host writes key pairs, the box loads them, signs with each algorithm and
	 * reports exports and signatures; the host checks them with real Node, then hands the box Node's
	 * signatures to verify.
	 */
	const pairs = {
		rsa: real.generateKeyPairSync('rsa', { modulusLength: 2048 }),
		ec256: real.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
		ec384: real.generateKeyPairSync('ec', { namedCurve: 'P-384' }),
		ec521: real.generateKeyPairSync('ec', { namedCurve: 'P-521' }),
		ed: real.generateKeyPairSync('ed25519'),
	};
	const message = 'signed inside the box';
	const algorithms: Record<keyof typeof pairs, [string | null, Record<string, unknown>][]> = {
		rsa: [
			['sha256', {}],
			['sha512', { padding: real.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }],
		],
		ec256: [['sha256', {}], ['sha256', { dsaEncoding: 'ieee-p1363' }]],
		ec384: [['sha384', { dsaEncoding: 'ieee-p1363' }]],
		ec521: [['sha512', {}]],
		ed: [[null, {}]],
	};

	const asymmetricProgram = (preamble: string) => `${preamble}
const fs = require('fs');
const input = JSON.parse(fs.readFileSync('/home/user/keys.json', 'utf8'));
const out = {};
for (const [name, k] of Object.entries(input.keys)) {
  const priv = crypto.createPrivateKey(k.pkcs8);
  const pub = crypto.createPublicKey(priv);
  const fromJwk = crypto.createPublicKey({ key: k.jwk, format: 'jwk' });
  out[name] = {
    instanceOf: priv instanceof crypto.KeyObject && util.types.isKeyObject(pub),
    types: [priv.type, pub.type, priv.asymmetricKeyType],
    details: JSON.stringify(priv.asymmetricKeyDetails, (_, v) => (typeof v === 'bigint' ? v.toString() : v)),
    spki: pub.export({ format: 'pem', type: 'spki' }),
    pkcs8Der: priv.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    jwk: priv.export({ format: 'jwk' }),
    jwkEquals: fromJwk.equals(pub),
    sigs: input.algorithms[name].map(([alg, opts]) => crypto.sign(alg, Buffer.from(input.message), { key: priv, ...opts }).toString('base64')),
    verifies: input.algorithms[name].map(([alg, opts], i) => crypto.verify(alg, Buffer.from(input.message), { key: pub, ...opts }, Buffer.from(input.nodeSigs[name][i], 'base64'))),
    rejects: input.algorithms[name].map(([alg, opts], i) => crypto.verify(alg, Buffer.from(input.message + '!'), { key: pub, ...opts }, Buffer.from(input.nodeSigs[name][i], 'base64'))),
  };
}
const s = crypto.createSign('SHA256');
s.update(input.message);
out.streamSig = s.sign(crypto.createPrivateKey(input.keys.ec256.pkcs8), 'base64');
try { crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); } catch (e) { out.keygen = e.code; }
console.log(JSON.stringify(out));
`;

	const checkAsymmetric = async (file: string, preamble: string) => {
		const keys: Record<string, unknown> = {};
		const nodeSigs: Record<string, string[]> = {};
		for (const [name, p] of Object.entries(pairs)) {
			keys[name] = { pkcs8: p.privateKey.export({ format: 'pem', type: 'pkcs8' }), jwk: p.publicKey.export({ format: 'jwk' }) };
			nodeSigs[name] = algorithms[name as keyof typeof pairs].map(([alg, opts]) =>
				real.sign(alg, Buffer.from(message), { key: p.privateKey, ...opts } as real.SignKeyObjectInput).toString('base64'),
			);
		}
		await box.fs.writeFile('/home/user/keys.json', JSON.stringify({ keys, nodeSigs, algorithms, message }));
		const out = await run(file, asymmetricProgram(preamble));
		for (const [name, p] of Object.entries(pairs)) {
			const got = out[name] as Record<string, unknown>;
			expect(got.instanceOf, name).toBe(true);
			expect(got.types).toEqual(['private', 'public', p.privateKey.asymmetricKeyType]);
			expect(got.details).toBe(JSON.stringify(p.privateKey.asymmetricKeyDetails, (_, v) => (typeof v === 'bigint' ? v.toString() : v)));
			expect(got.spki, name).toBe(p.publicKey.export({ format: 'pem', type: 'spki' }));
			expect(got.pkcs8Der, name).toBe(p.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'));
			expect(got.jwk, name).toEqual(p.privateKey.export({ format: 'jwk' }));
			expect(got.jwkEquals, name).toBe(true);
			algorithms[name as keyof typeof pairs].forEach(([alg, opts], i) => {
				const sig = Buffer.from((got.sigs as string[])[i], 'base64');
				expect(real.verify(alg, Buffer.from(message), { key: p.publicKey, ...opts } as real.VerifyKeyObjectInput, sig), `${name} ${alg}`).toBe(true);
				// RSA PKCS#1 v1.5 and Ed25519 are deterministic: byte-identical to Node.
				if (name === 'ed' || (name === 'rsa' && i === 0)) expect(sig.toString('base64')).toBe(nodeSigs[name][i]);
			});
			expect(got.verifies, name).toEqual(algorithms[name as keyof typeof pairs].map(() => true));
			expect(got.rejects, name).toEqual(algorithms[name as keyof typeof pairs].map(() => false));
		}
		expect(real.verify('sha256', Buffer.from(message), pairs.ec256.publicKey, Buffer.from(out.streamSig as string, 'base64'))).toBe(true);
		expect(out.keygen).toBe('ERR_FEATURE_UNAVAILABLE_ON_PLATFORM');
	};

	it("RSA, ECDSA and Ed25519 keys and signatures through require('crypto')", { timeout: 60_000 }, async () => {
		await checkAsymmetric('asym.cjs', "const crypto = require('crypto'); const util = require('util');");
	});

	it("RSA, ECDSA and Ed25519 keys and signatures through import crypto from 'node:crypto'", { timeout: 60_000 }, async () => {
		await checkAsymmetric(
			'asym.mjs',
			"import crypto from 'node:crypto'; import util from 'node:util'; import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);",
		);
	});

	it('named imports of the new functions are the same functions as on the default export', async () => {
		const out = await run(
			'named.mjs',
			`import crypto, { sign, verify, createSign, createVerify, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
console.log(JSON.stringify([sign === crypto.sign, verify === crypto.verify, createSign === crypto.createSign, createVerify === crypto.createVerify,
  createPrivateKey === crypto.createPrivateKey, createPublicKey === crypto.createPublicKey, generateKeyPairSync === crypto.generateKeyPairSync,
  typeof sign]));`,
		);
		expect(out).toEqual([true, true, true, true, true, true, true, 'function']);
	});
});
