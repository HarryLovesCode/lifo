import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import * as real from 'node:crypto';
import { Sandbox } from '../../src/sandbox/Sandbox.js';
import { setCryptoBackendForTests, type CryptoBackend } from '../../src/node-compat/crypto-subtle.js';

/**
 * The callback forms of crypto.pbkdf2, crypto.sign and crypto.verify as a box program sees them.
 * On Web Crypto they finish after the program's last line has run, with nothing else pending,
 * so the run must wait for them, and the callback must run in the caller's async context.
 * (A throw in the callback is covered in tests/node-compat/crypto-callbacks.test.ts: in a box
 * it is an uncaught exception of the host page, as it was before Web Crypto backed these.)
 */
describe('crypto callback forms inside a box', () => {
	let box: Sandbox;
	beforeAll(async () => {
		box = await Sandbox.create();
	});
	afterAll(() => box?.destroy());
	afterEach(() => {
		setCryptoBackendForTests('auto');
	});

	const exec = async (file: string, source: string) => {
		await box.fs.writeFile(`/home/user/${file}`, source);
		return box.commands.run(`node /home/user/${file}`);
	};

	const ec = real.generateKeyPairSync('ec', { namedCurve: 'P-256' });
	const rsa = real.generateKeyPairSync('rsa', { modulusLength: 2048 });
	const ed = real.generateKeyPairSync('ed25519');
	const pem = (k: real.KeyObject) => JSON.stringify(k.export({ format: 'pem', type: 'pkcs8' }));
	const spki = (k: real.KeyObject) => JSON.stringify(k.export({ format: 'pem', type: 'spki' }));

	// Payload's setting: long enough that Web Crypto takes many event-loop turns.
	const want600k = real.pbkdf2Sync('correct horse', 'salt', 600_000, 32, 'sha256').toString('hex');

	const program = (preamble: string) => `${preamble}
pbkdf2('correct horse', 'salt', 600000, 32, 'sha256', (err, key) => {
  console.log('pbkdf2 ' + (err ? err.message : key.toString('hex')));
});
for (const [name, alg, priv, pub] of [
  ['es256', 'sha256', ${pem(ec.privateKey)}, ${spki(ec.publicKey)}],
  ['rs256', 'sha256', ${pem(rsa.privateKey)}, ${spki(rsa.publicKey)}],
  ['eddsa', null, ${pem(ed.privateKey)}, ${spki(ed.publicKey)}],
]) {
  sign(alg, Buffer.from('payload'), priv, (err, sig) => {
    if (err) return console.log(name + ' sign error ' + err.message);
    verify(alg, Buffer.from('payload'), pub, sig, (err2, ok) => {
      console.log(name + ' ' + (err2 ? err2.message : ok) + ' ' + sig.toString('base64'));
    });
  });
}
`;

	const preambles: [string, string, string][] = [
		['require', 'cb-require.js', "const { pbkdf2, sign, verify } = require('crypto');"],
		['default import', 'cb-default.mjs', "import crypto from 'node:crypto';\nconst { pbkdf2, sign, verify } = crypto;"],
		['named imports', 'cb-named.mjs', "import { pbkdf2, sign, verify } from 'node:crypto';"],
	];

	for (const backend of ['auto', 'js'] as CryptoBackend[]) {
		for (const [label, file, preamble] of preambles) {
			it(`a top-level callback with nothing else pending still runs (${label}, ${backend})`, { timeout: 60_000 }, async () => {
				setCryptoBackendForTests(backend);
				const r = await exec(file, program(preamble));
				expect(r.stderr).toBe('');
				expect(r.exitCode).toBe(0);
				const lines = r.stdout.trim().split('\n');
				expect(lines).toHaveLength(4);
				expect(lines).toContain(`pbkdf2 ${want600k}`);
				for (const name of ['es256', 'rs256', 'eddsa']) expect(lines.find((l) => l.startsWith(`${name} `))).toMatch(/^\w+ true \S+$/);
				// Node verifies what the box signed.
				const sigOf = (name: string) => Buffer.from(lines.find((l) => l.startsWith(name))!.split(' ')[2], 'base64');
				expect(real.verify('sha256', Buffer.from('payload'), ec.publicKey, sigOf('es256'))).toBe(true);
				expect(real.verify('sha256', Buffer.from('payload'), rsa.publicKey, sigOf('rs256'))).toBe(true);
				expect(real.verify(null, Buffer.from('payload'), ed.publicKey, sigOf('eddsa'))).toBe(true);
			});
		}
	}

	it('runs the callback in the async context of the call (AsyncLocalStorage)', async () => {
		const r = await exec(
			'cb-als.js',
			`const crypto = require('crypto');
const { AsyncLocalStorage } = require('async_hooks');
const als = new AsyncLocalStorage();
als.run('request-1', () => {
  crypto.pbkdf2('pw', 'salt', 100000, 32, 'sha256', () => console.log('pbkdf2 ' + als.getStore()));
});
als.run('request-2', () => {
  crypto.sign('sha256', Buffer.from('m'), ${pem(ec.privateKey)}, (err, sig) => {
    console.log('sign ' + als.getStore());
    als.run('request-3', () => {
      crypto.verify('sha256', Buffer.from('m'), ${spki(ec.publicKey)}, sig, (err2, ok) => console.log('verify ' + ok + ' ' + als.getStore()));
    });
  });
});
console.log('outside ' + als.getStore());
`,
		);
		expect(r.stderr).toBe('');
		expect(r.stdout.trim().split('\n').sort()).toEqual(['outside undefined', 'pbkdf2 request-1', 'sign request-2', 'verify true request-3']);
	});
});
